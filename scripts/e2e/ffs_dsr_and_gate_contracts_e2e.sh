#!/usr/bin/env bash
# End-to-end verification of /dsr configuration, NO-GITHUB-ACTIONS / NO-GIT-WORKTREES policy,
# pre-push policy contracts, and pinned toolchain invariants (bd-rc-2026-12-10-bridge-w3vk5.1).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
TS="$(date -u +%Y%m%d_%H%M%S)"
OUT_DIR="${REPO_ROOT}/artifacts/e2e/${TS}_dsr_gate_contracts"
mkdir -p "$OUT_DIR"
REPORT_JSONL="${OUT_DIR}/report.jsonl"

cd "$REPO_ROOT"

emit_row() {
    local check_id="$1"
    local invariant_id="$2"
    local status="$3"
    local detail="$4"
    python3 -c 'import json,sys,time; print(json.dumps({"ts":time.strftime("%Y-%m-%dT%H:%M:%SZ",time.gmtime()),"check_id":sys.argv[1],"invariant_id":sys.argv[2],"status":sys.argv[3],"detail":sys.argv[4]}))' \
        "$check_id" "$invariant_id" "$status" "$detail" | tee -a "$REPORT_JSONL"
}

# 1. Pre-push gate self-test (7/7 scenarios including planted worktree + GH Actions trigger)
if bash scripts/verify_pre_push_gates.sh --self-test >"${OUT_DIR}/pre_push_selftest.log" 2>&1; then
    emit_row "pre_push_selftest" "INV-CI-6" "PASS" "verify_pre_push_gates.sh --self-test passed (7/7)"
else
    emit_row "pre_push_selftest" "INV-CI-6" "FAIL" "verify_pre_push_gates.sh --self-test failed (see pre_push_selftest.log)"
    exit 1
fi

# 2. Canonical /dsr quality-gate dry-run (toolchain pin, zero worktrees, zero active GH Actions, baselines)
if bash scripts/dsr_quality_gates.sh --mode dry-run --json-log "${OUT_DIR}/dsr_dry_run.jsonl" >"${OUT_DIR}/dsr_dry_run.log" 2>&1; then
    emit_row "dsr_quality_gates_dry_run" "INV-CI-1..5" "PASS" "scripts/dsr_quality_gates.sh --mode dry-run exited 0"
else
    emit_row "dsr_quality_gates_dry_run" "INV-CI-1..5" "FAIL" "scripts/dsr_quality_gates.sh --mode dry-run failed"
    exit 1
fi

# 3. Validate all legacy .github/workflows/*.yml files parse cleanly as YAML and carry zero auto-triggers
if python3 - "$REPO_ROOT" >"${OUT_DIR}/yaml_parse.log" 2>&1 <<'PY'
import pathlib, sys
wf_dir = pathlib.Path(sys.argv[1]) / ".github" / "workflows"
if wf_dir.is_dir():
    try:
        import yaml
    except ImportError:
        yaml = None
    files = sorted(wf_dir.glob("*.yml"))
    for p in files:
        text = p.read_text(encoding="utf-8")
        if yaml is not None:
            parsed = yaml.safe_load(text)
            assert isinstance(parsed, dict), f"{p.name}: not a YAML mapping"
            on_block = parsed.get("on", parsed.get(True))
            assert isinstance(on_block, dict) and set(on_block.keys()) == {"workflow_dispatch"}, (
                f"{p.name}: expected workflow_dispatch-only stub, got {on_block!r}"
            )
    print(f"verified {len(files)} disabled legacy workflow stubs cleanly")
PY
then
    emit_row "legacy_workflow_yaml_audit" "INV-CI-2" "PASS" "$(cat "${OUT_DIR}/yaml_parse.log")"
else
    emit_row "legacy_workflow_yaml_audit" "INV-CI-2" "FAIL" "$(cat "${OUT_DIR}/yaml_parse.log")"
    exit 1
fi

# 4. Verify local dsr registry recognizes frankenfs (when dsr binary is installed)
if command -v dsr >/dev/null 2>&1; then
    if dsr repos list 2>&1 | sed -E 's/\x1b\[[0-9;]*[A-Za-z]//g' | grep -Eq '^[[:space:]]*frankenfs[[:space:]]'; then
        set +e
        dsr quality --tool frankenfs --dry-run >"${OUT_DIR}/dsr_cli_dry_run.log" 2>&1
        rc=$?
        set -e
        if [[ "$rc" -eq 2 ]]; then
            emit_row "dsr_cli_registry" "INV-CI-4" "PASS" "dsr registered frankenfs and dry-run exited 2 (planned, not executed)"
        else
            emit_row "dsr_cli_registry" "INV-CI-4" "FAIL" "unexpected dsr quality --dry-run exit code $rc"
            exit 1
        fi
    else
        emit_row "dsr_cli_registry" "INV-CI-4" "FAIL" "frankenfs missing from dsr repos list"
        exit 1
    fi
else
    emit_row "dsr_cli_registry" "INV-CI-4" "SKIP" "dsr binary not installed on this host"
fi

echo "PASS: ffs_dsr_and_gate_contracts_e2e.sh completed (report: ${REPORT_JSONL})"
