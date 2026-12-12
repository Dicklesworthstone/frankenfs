#!/usr/bin/env bash
set -euo pipefail

# End-to-end sharded MVCC + JBD2 verification (bd-rc-2026-12-10-bridge-w3vk5.4).
#
# Verifies:
# 1. INV-MVCC-1: Single vs Sharded WAL replay proptest bit-identical across crash cuts.
# 2. INV-MVCC-2, INV-MVCC-3, INV-MVCC-5: asupersync::LabRuntime DPOR tests covering
#    linearizable prefix visibility, cross-shard Cahill SSI write-skew detection, and
#    GC watermark pinning across in-flight durability epochs + WAL crash truncation.
# 3. INV-MVCC-4: Zero silent single-lock downgrade on JBD2 attach and non-empty WAL reopen.
# 4. 8-thread concurrent ext4 JBD2 RW stress + clean `e2fsck -fn` + structured JSONL report.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
RUN_ID="$(date -u +%Y%m%d_%H%M%S)"
REPORT_DIR="${ROOT_DIR}/artifacts/e2e/${RUN_ID}_sharded_jbd2_mvcc"
REPORT_JSONL="${REPORT_DIR}/report.jsonl"
mkdir -p "${REPORT_DIR}"

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/ffs_sharded_jbd2_mvcc_e2e.XXXXXX")"
cleanup() {
    rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

echo "=== [1/2] Running ffs-mvcc sharded WAL replay proptests & LabRuntime DPOR suite ==="
if command -v rch >/dev/null 2>&1; then
    rch exec -- cargo test --locked -p ffs-mvcc --test sharded_wal_and_dpor -- --nocapture
else
    cargo test --locked -p ffs-mvcc --test sharded_wal_and_dpor -- --nocapture
fi

echo "=== [2/2] Running ffs-core INV-MVCC-4 + 8-thread ext4 JBD2 stress & e2fsck oracle ==="
SUITE_LOG="${TMP_DIR}/sharded_jbd2_mvcc_integration.log"
if command -v rch >/dev/null 2>&1; then
    rch exec -- cargo test --locked -p ffs-core --test sharded_jbd2_mvcc_integration -- --nocapture \
        2>&1 | tee "${SUITE_LOG}"
else
    cargo test --locked -p ffs-core --test sharded_jbd2_mvcc_integration -- --nocapture \
        2>&1 | tee "${SUITE_LOG}"
fi

grep -E '^\{"store_mode":' "${SUITE_LOG}" >> "${REPORT_JSONL}"
grep -q '"store_mode":"sharded"' "${REPORT_JSONL}"
grep -q '"snapshot_shards":32' "${REPORT_JSONL}"
grep -q '"e2fsck_exit":0' "${REPORT_JSONL}"

echo "PASS: ffs_sharded_jbd2_mvcc_e2e.sh completed (report: ${REPORT_JSONL})"
