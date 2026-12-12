#!/usr/bin/env bash
set -euo pipefail

# Authentic PLAN_TO_PORT §9.5 performance baselines & negative-control E2E gate
# (bd-rc-2026-12-10-bridge-w3vk5.5).
#
# Executes on ONE current release ELF:
# 1. Planted-red negative controls & discrete Zipf(0.80/0.99/1.10) + 4C scan-pollution
#    unit suites in `ffs-harness::section95` and `ffs-block::arc_zipf_scan_pollution`.
# 2. Live mounted `/dev/fuse` vs Linux kernel `ext4` (symmetric `--fuse-transport loop`)
#    `O_DIRECT` seq-read + FUSE-crossing 4K rand-read + `ATTR_TTL=0` FUSE-crossing getattr
#    + disk-backed 128 MiB production striped RaptorQ encode/decode + live TUI idle CPU.
# 3. Independently validates every negative-control counter and proof-class tag in
#    `artifacts/section95/<head-short>/section95_report.json` and emits JSONL rows.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
HEAD_SHORT="$(git -C "${ROOT_DIR}" rev-parse --short HEAD 2>/dev/null || echo 'unknown')"
REPORT_DIR="${ROOT_DIR}/artifacts/section95/${HEAD_SHORT}"
REPORT_JSON="${FFS_SECTION95_REPORT_PATH:-${REPORT_DIR}/section95_report.json}"
SUMMARY_JSONL="${REPORT_DIR}/summary.jsonl"
mkdir -p "$(dirname "${REPORT_JSON}")" "${REPORT_DIR}"

echo "=== [1/3] Running planted-red negative controls & real ArcCache Zipf+scan suites ==="
if command -v rch >/dev/null 2>&1 && [[ "${FFS_SECTION95_LOCAL_ONLY:-0}" != "1" ]]; then
    rch exec -- cargo test --locked -p ffs-harness --lib section95 -- --nocapture
    rch exec -- cargo test --locked -p ffs-block --test arc_zipf_scan_pollution -- --nocapture
else
    cargo test --locked -p ffs-harness --lib section95 -- --nocapture
    cargo test --locked -p ffs-block --test arc_zipf_scan_pollution -- --nocapture
fi

echo "=== [2/3] Running live mounted §9.5 authentic gate on ONE release ELF ==="
if [[ ! -e /dev/fuse ]]; then
    echo "ERROR: /dev/fuse is required for live mounted §9.5 gates" >&2
    exit 1
fi
if ! sudo -n true 2>/dev/null; then
    echo "ERROR: passwordless sudo is required for symmetric loop + kernel ext4 incumbent" >&2
    exit 1
fi

ELF_DIR="${REPORT_DIR}/elf"
mkdir -p "${ELF_DIR}"
if [[ -n "${FFS_SECTION95_CLI_E2E_BIN:-}" && -n "${FFS_CLI_BIN:-}" ]]; then
    FFS_SECTION95_REPORT_PATH="${REPORT_JSON}" \
        "${FFS_SECTION95_CLI_E2E_BIN}" \
            measure_and_verify_section_9_5_performance_baselines_vkibu \
            --ignored --exact --nocapture
elif command -v rch >/dev/null 2>&1 && [[ "${FFS_SECTION95_LOCAL_ONLY:-0}" != "1" ]]; then
    rch exec --job --result-dir "artifacts/section95/${HEAD_SHORT}/elf" -- \
        sh -c '
            set -euo pipefail
            mkdir -p "artifacts/section95/'"${HEAD_SHORT}"'/elf"
            CARGO_PROFILE_RELEASE_OPT_LEVEL=3 \
            CARGO_PROFILE_RELEASE_PANIC=unwind \
            CARGO_PROFILE_RELEASE_LTO=thin \
            CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 \
            cargo test --release --locked -p ffs-cli --test cli_e2e --no-run --message-format=json > /tmp/ffs_sec95_build.jsonl
            python3 - <<PY
import json, pathlib, shutil
cli_bin = test_bin = None
for line in pathlib.Path("/tmp/ffs_sec95_build.jsonl").read_text().splitlines():
    if not line.startswith("{"): continue
    msg = json.loads(line)
    if msg.get("reason") != "compiler-artifact" or not msg.get("executable"): continue
    t = msg.get("target", {})
    if t.get("name") == "ffs-cli" and "bin" in t.get("kind", []):
        cli_bin = msg["executable"]
    elif t.get("name") == "cli_e2e" and "test" in t.get("kind", []):
        test_bin = msg["executable"]
assert cli_bin and test_bin, f"missing binaries: {cli_bin=} {test_bin=}"
shutil.copy2(cli_bin, "artifacts/section95/'"${HEAD_SHORT}"'/elf/ffs-cli")
shutil.copy2(test_bin, "artifacts/section95/'"${HEAD_SHORT}"'/elf/cli_e2e")
PY
        '
    FFS_CLI_BIN="${ELF_DIR}/ffs-cli" \
    FFS_SECTION95_REPORT_PATH="${REPORT_JSON}" \
        "${ELF_DIR}/cli_e2e" \
            measure_and_verify_section_9_5_performance_baselines_vkibu \
            --ignored --exact --nocapture
else
    FFS_SECTION95_REPORT_PATH="${REPORT_JSON}" \
    CARGO_PROFILE_RELEASE_OPT_LEVEL=3 \
    CARGO_PROFILE_RELEASE_PANIC=unwind \
    CARGO_PROFILE_RELEASE_LTO=thin \
    CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 \
        cargo test --release --locked -p ffs-cli --test cli_e2e \
            measure_and_verify_section_9_5_performance_baselines_vkibu \
            -- --ignored --exact --nocapture
fi

echo "=== [3/3] Validating proof-class tags, negative-control counters, and emitting JSONL ==="
python3 - "${REPORT_JSON}" "${SUMMARY_JSONL}" <<'PY'
import json
import sys
from pathlib import Path

report_path = Path(sys.argv[1])
jsonl_path = Path(sys.argv[2])
report = json.loads(report_path.read_text(encoding="utf-8"))

assert report["incumbent_same_invocation"] is True, "incumbent_same_invocation must be true"
assert report["disk_backed_repair"] is True, "disk_backed_repair must be true"
assert len(report["elf_sha256"]) == 64, "elf_sha256 must be 64 hex chars"

dc = report["fuse_dispatch_counts"]
assert dc["seq_buffered_neg_ctrl_rejected"] is True, "buffered negative control must be rejected"
assert (
    dc["rand4k_direct_read_dispatch_count"] >= 0.99 * dc["rand4k_direct_issued_ops"]
), f"rand4k dispatch ratio too low: {dc}"
assert dc["getattr_ttl0_crossing_ratio"] >= 0.99, f"getattr crossing ratio too low: {dc}"
assert dc["getattr_ttl0_adaptive_spin_crossing_ratio"] >= 0.99, f"getattr adaptive-spin crossing ratio too low: {dc}"
assert "tmpfs" not in report["storage_device"].lower(), f"images must be on real disk, not tmpfs: {report['storage_device']}"

allowed_classes = {
    "live_mounted_incumbent_paired",
    "unit_arc_zipf_control",
    "disk_backed_production_repair",
    "live_tui_idle_cpu",
}
rows_by_num = {}
with jsonl_path.open("w", encoding="utf-8") as out:
    for row in report["rows"]:
        assert row["evidence_class"] in allowed_classes, f"invalid evidence_class: {row}"
        assert row["passed"] is True, f"row failed: {row}"
        rows_by_num[row["row"]] = row
        line = json.dumps(
            {
                "row": row["row"],
                "name": row["name"],
                "evidence_class": row["evidence_class"],
                "passed": row["passed"],
                "elf_sha256": report["elf_sha256"],
            },
            sort_keys=True,
        )
        print(line)
        out.write(line + "\n")

assert set(rows_by_num.keys()) == {1, 2, 3, 4, 5, 6, 7}, f"expected rows 1..7, got {sorted(rows_by_num)}"
arc_scan = rows_by_num[3]["metrics"]["arc_zipf_report"]["scan_pollution_4c_alpha_099"]
assert arc_scan["arc_minus_lru_post_scan_pp"] >= 15.0, f"ARC vs LRU post-scan delta < 15 pp: {arc_scan}"
assert arc_scan["arc_minus_lru_interleaved_pp"] >= 15.0, f"ARC vs LRU interleaved delta < 15 pp: {arc_scan}"
assert rows_by_num[5]["metrics"]["disk_backed"] is True
assert rows_by_num[6]["metrics"]["disk_backed"] is True
assert rows_by_num[6]["metrics"]["e2fsck_restored_ok"] is True
PY

echo "PASS: ffs_section_9_5_authentic_e2e.sh completed (report: ${REPORT_JSON}, summary: ${SUMMARY_JSONL})"
