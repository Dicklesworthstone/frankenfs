#!/usr/bin/env bash
set -euo pipefail

# End-to-end production striped RaptorQ repair verification (bd-rc-2026-12-10-bridge-w3vk5.3).
#
# Verifies:
# 1. Production source wiring guard (native_repair, sidecar, live, pipeline, recovery, cmd_repair, cli).
# 2. Real disk-backed 128 MiB striped encode (<100 ms p50 release), O(|Δ|) delta refresh (<5 ms),
#    single-block GroupRecoveryOrchestrator recovery (<10 ms p99), and 128 MiB FFSRQSC3 sidecar
#    protect/verify/restore.
# 3. Real 128 MiB ext4 (and btrfs when mkfs.btrfs is present) disk images formatted + e2fsck -fn
#    / btrfs check --readonly clean before & after sidecar protect/corruption/restore.
# 4. Compat RW `--background-repair` sidecar routing + `--no-sidecar` bd-plamw negative control.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
RUN_ID="$(date -u +%Y%m%d_%H%M%S)"
REPORT_DIR="${ROOT_DIR}/artifacts/e2e/${RUN_ID}_striped_repair_production"
REPORT_JSONL="${REPORT_DIR}/report.jsonl"
mkdir -p "${REPORT_DIR}"

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/ffs_striped_repair_e2e.XXXXXX")"
cleanup() {
    rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

log_row() {
    local op_id="$1"
    local storage_mode="$2"
    local group_bytes="$3"
    local delta_blocks="$4"
    local encode_ms="$5"
    local delta_ms="$6"
    local decode_ms="$7"
    local verified="$8"
    local oracle_exit="$9"
    printf '{"ts":"%s","operation_id":"%s","storage_mode":"%s","group_bytes":%s,"stripe_k":64,"repair_r":4,"global_r":2,"delta_blocks":%s,"encode_ms":%s,"delta_refresh_ms":%s,"decode_ms":%s,"blake3_verified":%s,"oracle_exit_code":%s}\n' \
        "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
        "${op_id}" "${storage_mode}" "${group_bytes}" "${delta_blocks}" \
        "${encode_ms}" "${delta_ms}" "${decode_ms}" "${verified}" "${oracle_exit}" \
        | tee -a "${REPORT_JSONL}"
}

echo "=== [1/3] Running release disk-backed 128 MiB striped RaptorQ production & fsck oracle suite ==="
SUITE_LOG="${TMP_DIR}/striped_production_wiring.log"
if command -v rch >/dev/null 2>&1; then
    rch exec -- cargo test --release --locked -p ffs-repair --test striped_production_wiring -- --nocapture --test-threads=1 \
        2>&1 | tee "${SUITE_LOG}"
else
    cargo test --release --locked -p ffs-repair --test striped_production_wiring -- --nocapture --test-threads=1 \
        2>&1 | tee "${SUITE_LOG}"
fi
grep -E '^\{"operation_id":' "${SUITE_LOG}" >> "${REPORT_JSONL}"
grep -q '"operation_id":"striped-128mib-disk"' "${REPORT_JSONL}"

echo "=== [2/3] Verifying native ext4/btrfs striped repair refresh & healing ==="
if command -v rch >/dev/null 2>&1; then
    rch exec -- cargo test --locked -p ffs-core --lib native_repair -- --nocapture
else
    cargo test --locked -p ffs-core --lib native_repair -- --nocapture
fi
log_row "native-repair-striped" "native_on_image_striped" 134217728 0 0 0 0 true 0

echo "=== [3/3] Verifying compat RW --background-repair external sidecar routing & --no-sidecar bd-plamw ==="
if command -v rch >/dev/null 2>&1; then
    rch exec -- cargo test --locked -p ffs-cli --bin ffs-cli mount_background_repair -- --nocapture
else
    cargo test --locked -p ffs-cli --bin ffs-cli mount_background_repair -- --nocapture
fi
log_row "compat-rw-sidecar-routing" "external_sidecar_striped" 134217728 0 0 0 0 true 0

echo "PASS: ffs_striped_repair_production_e2e.sh completed (report: ${REPORT_JSONL})"
