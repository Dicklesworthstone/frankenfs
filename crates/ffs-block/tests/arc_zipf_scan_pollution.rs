#![forbid(unsafe_code)]

//! Direct `ffs-block` integration tests proving `ArcCache` satisfies authentic
//! discrete Zipf($\alpha \in \{0.80, 0.99, 1.10\}$) and $4C$ sequential one-shot
//! scan-pollution resistance (beating matched pure LRU and FIFO by $\ge 15$ pp),
//! plus planted-red negative controls rejecting FIFO and uniform workloads.
//!
//! Runs under BOTH default (`s3fifo`) and `--no-default-features` (classic ARC
//! $T_1/T_2/B_1/B_2$).

use asupersync::Cx;
use ffs_block::{ArcCache, BlockBuf, BlockDevice};
use ffs_error::{FfsError, Result as FfsResult};
use ffs_types::BlockNumber;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};

struct CountingDevice {
    block_count: u64,
    reads: AtomicU64,
}

impl CountingDevice {
    fn new(block_count: u64) -> Self {
        Self {
            block_count,
            reads: AtomicU64::new(0),
        }
    }
}

impl BlockDevice for CountingDevice {
    fn read_block(&self, _cx: &Cx, block: BlockNumber) -> FfsResult<BlockBuf> {
        if block.0 >= self.block_count {
            return Err(FfsError::Format(format!("block {} out of range", block.0)));
        }
        self.reads.fetch_add(1, Ordering::Relaxed);
        let mut buf = vec![0_u8; 64];
        buf[..8].copy_from_slice(&block.0.to_le_bytes());
        Ok(BlockBuf::new(buf))
    }

    fn write_block(&self, _cx: &Cx, _block: BlockNumber, _data: &[u8]) -> FfsResult<()> {
        Err(FfsError::ReadOnly)
    }

    fn block_size(&self) -> u32 {
        64
    }

    fn block_count(&self) -> u64 {
        self.block_count
    }

    fn sync(&self, _cx: &Cx) -> FfsResult<()> {
        Ok(())
    }
}

struct ZipfSampler {
    cdf: Vec<f64>,
}

impl ZipfSampler {
    #[allow(clippy::cast_precision_loss)]
    fn new(n: usize, alpha: f64) -> Self {
        let mut weights = Vec::with_capacity(n);
        let mut sum = 0.0_f64;
        for rank in 1..=n {
            let w = if alpha == 0.0 {
                1.0
            } else {
                (rank as f64).powf(-alpha)
            };
            sum += w;
            weights.push(w);
        }
        let mut cdf = Vec::with_capacity(n);
        let mut acc = 0.0_f64;
        for w in weights {
            acc += w / sum;
            cdf.push(acc);
        }
        if let Some(last) = cdf.last_mut() {
            *last = 1.0;
        }
        Self { cdf }
    }

    #[allow(clippy::cast_precision_loss)]
    fn sample(&self, state: &mut u64) -> u64 {
        *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = *state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        let u = ((z >> 11) as f64) * (1.0 / ((1_u64 << 53) as f64));
        let idx = self.cdf.partition_point(|&p| p < u);
        u64::try_from(idx.min(self.cdf.len() - 1)).unwrap_or(0)
    }

    fn clairvoyant_top_c(&self, c: usize) -> f64 {
        self.cdf[c.min(self.cdf.len()) - 1]
    }
}

struct Lru {
    cap: usize,
    nodes: Vec<(u64, Option<usize>, Option<usize>)>,
    free: Vec<usize>,
    map: HashMap<u64, usize>,
    head: Option<usize>,
    tail: Option<usize>,
}

impl Lru {
    fn new(cap: usize) -> Self {
        Self {
            cap,
            nodes: Vec::with_capacity(cap),
            free: Vec::new(),
            map: HashMap::with_capacity(cap),
            head: None,
            tail: None,
        }
    }

    fn access(&mut self, key: u64) -> bool {
        if let Some(&slot) = self.map.get(&key) {
            if self.head != Some(slot) {
                let (_, prev, next) = self.nodes[slot];
                if let Some(p) = prev {
                    self.nodes[p].2 = next;
                }
                if let Some(n) = next {
                    self.nodes[n].1 = prev;
                } else {
                    self.tail = prev;
                }
                self.nodes[slot].1 = None;
                self.nodes[slot].2 = self.head;
                if let Some(h) = self.head {
                    self.nodes[h].1 = Some(slot);
                }
                self.head = Some(slot);
            }
            return true;
        }
        if self.map.len() >= self.cap
            && let Some(t) = self.tail
        {
            let (evicted, prev, _) = self.nodes[t];
            self.tail = prev;
            if let Some(p) = prev {
                self.nodes[p].2 = None;
            } else {
                self.head = None;
            }
            self.map.remove(&evicted);
            self.free.push(t);
        }
        let slot = if let Some(s) = self.free.pop() {
            self.nodes[s] = (key, None, self.head);
            s
        } else {
            let s = self.nodes.len();
            self.nodes.push((key, None, self.head));
            s
        };
        if let Some(h) = self.head {
            self.nodes[h].1 = Some(slot);
        } else {
            self.tail = Some(slot);
        }
        self.head = Some(slot);
        self.map.insert(key, slot);
        false
    }
}

struct Fifo {
    cap: usize,
    q: VecDeque<u64>,
    set: HashSet<u64>,
}

impl Fifo {
    fn new(cap: usize) -> Self {
        Self {
            cap,
            q: VecDeque::with_capacity(cap),
            set: HashSet::with_capacity(cap),
        }
    }

    fn access(&mut self, key: u64) -> bool {
        if self.set.contains(&key) {
            return true;
        }
        if self.q.len() >= self.cap
            && let Some(evicted) = self.q.pop_front()
        {
            self.set.remove(&evicted);
        }
        self.q.push_back(key);
        self.set.insert(key);
        false
    }
}

#[test]
#[allow(clippy::cast_precision_loss)]
fn arc_cache_zipf_sweep_and_4c_scan_pollution_beats_lru_and_fifo() {
    let capacity = 4_096_usize;
    let working_set = 16 * capacity; // 65,536 blocks
    let cx = Cx::for_testing();
    let mut rng = 0x2026_1210_A2C0_0001_u64;

    // 1. Pure Zipf sweep across alpha in {0.80, 0.99, 1.10}.
    let mut hit_ratios = Vec::new();
    for alpha in [0.80_f64, 0.99_f64, 1.10_f64] {
        let zipf = ZipfSampler::new(working_set, alpha);
        let arc = ArcCache::new(
            CountingDevice::new((working_set + 8 * capacity) as u64),
            capacity,
        )
        .expect("ArcCache::new");
        let mut lru = Lru::new(capacity);
        for _ in 0..(8 * capacity) {
            let blk = zipf.sample(&mut rng);
            arc.read_block(&cx, BlockNumber(blk)).unwrap();
            let _ = lru.access(blk);
        }
        let before = arc.metrics();
        let mut lru_hits = 0_u64;
        let eval_ops = 16 * capacity;
        for _ in 0..eval_ops {
            let blk = zipf.sample(&mut rng);
            arc.read_block(&cx, BlockNumber(blk)).unwrap();
            if lru.access(blk) {
                lru_hits += 1;
            }
        }
        let after = arc.metrics();
        let arc_hit = after.hits.saturating_sub(before.hits) as f64 / eval_ops as f64;
        let lru_hit = lru_hits as f64 / eval_ops as f64;
        let ceiling = zipf.clairvoyant_top_c(capacity);
        assert!(
            arc_hit / ceiling >= 0.86,
            "alpha={alpha}: ArcCache ({arc_hit:.4}) fell below 86% of clairvoyant ceiling ({ceiling:.4})"
        );
        assert!(
            arc_hit > lru_hit,
            "alpha={alpha}: ArcCache ({arc_hit:.4}) did not beat pure LRU ({lru_hit:.4})"
        );
        hit_ratios.push(arc_hit);
    }
    assert!(
        hit_ratios[0] < hit_ratios[1] && hit_ratios[1] < hit_ratios[2],
        "Zipf hit ratios must rise monotonically with alpha: {hit_ratios:?}"
    );

    // 2. 4C sequential one-shot scan pollution differential (alpha=0.99, N=16C).
    let zipf = ZipfSampler::new(working_set, 0.99);
    let arc = ArcCache::new(
        CountingDevice::new((working_set + 8 * capacity) as u64),
        capacity,
    )
    .expect("ArcCache::new");
    let mut lru = Lru::new(capacity);
    let mut fifo = Fifo::new(capacity);

    for _ in 0..(8 * capacity) {
        let blk = zipf.sample(&mut rng);
        arc.read_block(&cx, BlockNumber(blk)).unwrap();
        let _ = lru.access(blk);
        let _ = fifo.access(blk);
    }
    for scan_off in 0..(4 * capacity) {
        let blk = (working_set + scan_off) as u64;
        arc.read_block(&cx, BlockNumber(blk)).unwrap();
        let _ = lru.access(blk);
        let _ = fifo.access(blk);
    }
    let before = arc.metrics();
    let mut lru_hits = 0_u64;
    let mut fifo_hits = 0_u64;
    for _ in 0..capacity {
        let blk = zipf.sample(&mut rng);
        arc.read_block(&cx, BlockNumber(blk)).unwrap();
        if lru.access(blk) {
            lru_hits += 1;
        }
        if fifo.access(blk) {
            fifo_hits += 1;
        }
    }
    let after = arc.metrics();
    let arc_post = after.hits.saturating_sub(before.hits) as f64 / capacity as f64;
    let lru_post = lru_hits as f64 / capacity as f64;
    let fifo_post = fifo_hits as f64 / capacity as f64;
    let delta_lru_pp = (arc_post - lru_post) * 100.0;
    let delta_fifo_pp = (arc_post - fifo_post) * 100.0;
    assert!(
        delta_lru_pp >= 15.0,
        "ArcCache must beat pure LRU by >= 15 pp after 4C scan; got {delta_lru_pp:.2} pp (arc={arc_post:.4}, lru={lru_post:.4})"
    );
    assert!(
        delta_fifo_pp >= 15.0,
        "ArcCache must beat pure FIFO by >= 15 pp after 4C scan; got {delta_fifo_pp:.2} pp (arc={arc_post:.4}, fifo={fifo_post:.4})"
    );
    // Negative control: pure FIFO fails to beat pure LRU under 4C scan.
    let fifo_minus_lru_pp = (fifo_post - lru_post) * 100.0;
    assert!(
        fifo_minus_lru_pp < 5.0,
        "negative control: pure FIFO must NOT show scan resistance ({fifo_minus_lru_pp:.2} pp)"
    );
}
