#!/usr/bin/env bash
# RCH-aware pre-push verification gate for FrankenFS
# (bd-fix-c7fc0ddc4-clippy-red-main-fj1rz, bd-ys3wb).
#
# Fails closed on formatting, whitespace, workspace check, or
# clippy --all-targets -D warnings errors before pushing to main.
#
# Documented emergency bypass (both required; audited in JSON receipt):
#   1. Commit message must include a trailer line:
#        Gate-Bypass: <non-empty reason, >= 8 chars>
#   2. Push environment must explicitly opt in:
#        FFS_PRE_PUSH_BYPASS=1 git push ...
#      (Optionally set FFS_PRE_PUSH_BYPASS_REASON="<exact reason>" to pin exact match.)
set -euo pipefail

SCRIPT_PATH="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")"
REPO_ROOT="${FFS_PRE_PUSH_REPO_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
RCH_BIN="${FFS_PRE_PUSH_RCH_BIN:-rch}"
CARGO_BIN="${FFS_PRE_PUSH_CARGO_BIN:-cargo}"
SBH_BIN="${FFS_PRE_PUSH_SBH_BIN:-sbh}"
GIT_BIN="${FFS_PRE_PUSH_GIT_BIN:-git}"
RCH_WORKERS="${FFS_PRE_PUSH_RCH_WORKERS:-auto hz4 vmi1227854 hz3 vmi1149989 vmi1152480}"
RECEIPT_PATH="${FFS_PRE_PUSH_RECEIPT:-}"
ZERO_OID="0000000000000000000000000000000000000000"

now_ms() {
    python3 -c 'import time; print(int(time.monotonic() * 1000))'
}

json_escape() {
    python3 -c 'import json,re,sys; s=re.sub(r"\x1b\[[0-9;]*m","",sys.stdin.read()).strip(); print(json.dumps(s))'
}

emit_receipt() {
    local gate_name="$1"
    local worker_id="$2"
    local exit_code="$3"
    local duration_ms="$4"
    local diag="$5"

    local git_head="unknown"
    local dirty_tree="false"
    if "$GIT_BIN" -C "$REPO_ROOT" rev-parse --verify HEAD >/dev/null 2>&1; then
        git_head="$("$GIT_BIN" -C "$REPO_ROOT" rev-parse HEAD)"
    fi
    if [[ -n "$("$GIT_BIN" -C "$REPO_ROOT" status --porcelain --untracked-files=no 2>/dev/null || true)" ]]; then
        dirty_tree="true"
    fi

    local escaped_diag
    escaped_diag="$(printf '%s' "$diag" | json_escape)"
    local payload
    payload="$(printf '{"git_head":"%s","dirty_tree":%s,"worker_id":"%s","gate_name":"%s","exit_code":%d,"duration_ms":%d,"first_diagnostic":%s}' \
        "$git_head" "$dirty_tree" "$worker_id" "$gate_name" "$exit_code" "$duration_ms" "$escaped_diag")"

    if [[ -n "$RECEIPT_PATH" ]]; then
        mkdir -p "$(dirname "$RECEIPT_PATH")"
        printf '%s\n' "$payload" >>"$RECEIPT_PATH"
    fi
    printf '%s\n' "$payload"
}

run_local_gate() {
    local gate_name="$1"
    shift
    local start_ms end_ms rc out first_diag
    start_ms="$(now_ms)"
    set +e
    out="$("$@" 2>&1)"
    rc=$?
    set -e
    end_ms="$(now_ms)"
    first_diag="$(printf '%s\n' "$out" | grep -E 'error|FAIL|refused|Diff in' | head -n 1 || true)"
    if [[ -z "$first_diag" && "$rc" -ne 0 ]]; then
        first_diag="$(printf '%s\n' "$out" | head -n 1 || true)"
    fi
    emit_receipt "$gate_name" "local" "$rc" "$((end_ms - start_ms))" "$first_diag"
    if [[ "$rc" -ne 0 ]]; then
        printf '%s\n' "$out" >&2
        return "$rc"
    fi
}

run_local_cargo_lock_gate() {
    local gate_name="$1"
    local manifest_path="$2"
    local start_ms end_ms rc err_out first_diag
    start_ms="$(now_ms)"
    set +e
    err_out="$("$CARGO_BIN" metadata --manifest-path "$manifest_path" --locked --format-version 1 2>&1 >/dev/null)"
    rc=$?
    set -e
    end_ms="$(now_ms)"
    first_diag="$(extract_first_cargo_diag "$err_out" "$rc")"
    emit_receipt "$gate_name" "local" "$rc" "$((end_ms - start_ms))" "$first_diag"
    if [[ "$rc" -ne 0 ]]; then
        printf '%s\n' "$err_out" >&2
        return "$rc"
    fi
}

run_local_policy_gate() {
    local start_ms end_ms rc out first_diag
    start_ms="$(now_ms)"
    set +e
    out="$(python3 - "$REPO_ROOT" <<'PY' 2>&1
import pathlib, re, sys

root = pathlib.Path(sys.argv[1])
violations = []
worktree_re = re.compile(r"\bgit\s+worktree\b")
allowed_guard_paths = {
    "scripts/verify_pre_push_gates.sh",
    "scripts/dsr_quality_gates.sh",
    "scripts/e2e/ffs_dsr_and_gate_contracts_e2e.sh",
}

for rel_dir in ("scripts", ".github/workflows"):
    base = root / rel_dir
    if not base.exists():
        continue
    for path in sorted(base.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(root).as_posix()
        if rel in allowed_guard_paths or rel.startswith("scripts/tests/"):
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for lineno, line in enumerate(text.splitlines(), 1):
            if line.strip().startswith("#"):
                continue
            if worktree_re.search(line):
                violations.append(f"error: {rel}:{lineno}: forbidden git worktree command")

wf_dir = root / ".github" / "workflows"
if wf_dir.exists():
    for path in sorted(wf_dir.glob("*.yml")):
        rel = path.relative_to(root).as_posix()
        text = path.read_text(encoding="utf-8")
        if "git hash-object" in text:
            violations.append(f"error: {rel}: forbidden git hash-object assertion")
        if "PATCH_SHA" in text:
            violations.append(f"error: {rel}: forbidden PATCH_SHA pin")
        if re.search(r"permissions:\s*\n\s*contents:\s*write", text):
            violations.append(f"error: {rel}: forbidden contents: write permission")
        in_on = False
        for lineno, line in enumerate(text.splitlines(), 1):
            if re.match(r"^on:\s*$", line):
                in_on = True
                continue
            if in_on and line and not line.startswith(" "):
                in_on = False
            if in_on and re.match(r"^\s+(push|pull_request|schedule|workflow_run)\s*:", line):
                violations.append(
                    f"error: {rel}:{lineno}: active GitHub Actions trigger forbidden (ONLY /dsr)"
                )

if violations:
    print("\n".join(violations))
    sys.exit(1)
PY
)"
    rc=$?
    set -e
    end_ms="$(now_ms)"
    first_diag="$(printf '%s\n' "$out" | head -n 1 || true)"
    emit_receipt "repo_policy_contracts" "local" "$rc" "$((end_ms - start_ms))" "$first_diag"
    if [[ "$rc" -ne 0 ]]; then
        printf '%s\n' "$out" >&2
        return "$rc"
    fi
}

extract_first_cargo_diag() {
    local raw_out="$1"
    local rc="$2"
    if [[ "$rc" -eq 0 ]]; then
        printf ''
        return 0
    fi
    python3 - "$raw_out" <<'PY'
import re, sys

ansi_re = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
lines = [ansi_re.sub("", line).rstrip("\r") for line in sys.argv[1].splitlines()]
non_empty = [line.strip() for line in lines if line.strip()]
for line in non_empty:
    if re.match(r"^error(\[[A-Z0-9]+\])?:", line) and not line.startswith("error: could not compile"):
        print(line)
        sys.exit(0)
for line in non_empty:
    if re.match(r"^error(\[[A-Z0-9]+\])?:", line):
        print(line)
        sys.exit(0)
print(non_empty[-1] if non_empty else "")
PY
}

run_rch_cargo_gate() {
    local gate_name="$1"
    shift
    local start_ms end_ms rc out first_diag
    local -a workers
    read -r -a workers <<<"$RCH_WORKERS"

    if [[ "$RCH_BIN" == "none" ]] || ! command -v "$RCH_BIN" >/dev/null 2>&1; then
        start_ms="$(now_ms)"
        set +e
        out="$("$CARGO_BIN" "$@" 2>&1)"
        rc=$?
        set -e
        end_ms="$(now_ms)"
        first_diag="$(extract_first_cargo_diag "$out" "$rc")"
        emit_receipt "$gate_name" "local-cargo" "$rc" "$((end_ms - start_ms))" "$first_diag"
        if [[ "$rc" -ne 0 ]]; then
            printf '%s\n' "$out" >&2
            return "$rc"
        fi
        return 0
    fi

    local last_rc=1
    local last_out=""
    local last_worker="none"
    for worker in "${workers[@]}"; do
        last_worker="$worker"
        start_ms="$(now_ms)"
        set +e
        if [[ "$worker" == "auto" ]]; then
            out="$("$RCH_BIN" exec -- "$CARGO_BIN" "$@" 2>&1)"
        else
            out="$("$RCH_BIN" exec --worker "$worker" -- "$CARGO_BIN" "$@" 2>&1)"
        fi
        rc=$?
        set -e
        end_ms="$(now_ms)"
        last_rc="$rc"
        last_out="$out"

        if [[ "$rc" -eq 0 ]]; then
            emit_receipt "$gate_name" "$worker" 0 "$((end_ms - start_ms))" ""
            return 0
        fi

        # Retry next worker ONLY on RCH admission/capacity refusal (e.g. RCH-E330 disk headroom or RCH-I001 queue_timeout / expired probe).
        if printf '%s\n' "$out" | grep -qE 'RCH-E330|RCH-E32|RCH-I001|no admissible workers|queue_timeout|disk reservation|no healthy workers|slots remaining: 0|requires a probe'; then
            if printf '%s\n' "$out" | grep -qE 'requires a probe|capacity sample expired'; then
                if [[ "$worker" == "auto" ]]; then
                    "$RCH_BIN" workers probe --all >/dev/null 2>&1 || true
                else
                    "$RCH_BIN" workers probe "$worker" >/dev/null 2>&1 || true
                fi
            fi
            first_diag="$(printf '%s\n' "$out" | grep -E 'RCH-(E|I)[0-9]+|no admissible workers|disk reservation|refused' | head -n 1 || true)"
            emit_receipt "${gate_name}_admission_retry" "$worker" "$rc" "$((end_ms - start_ms))" "$first_diag"
            continue
        fi

        first_diag="$(extract_first_cargo_diag "$out" "$rc")"
        emit_receipt "$gate_name" "$worker" "$rc" "$((end_ms - start_ms))" "$first_diag"
        printf '%s\n' "$out" >&2
        return "$rc"
    done

    first_diag="$(printf '%s\n' "$last_out" | grep -E 'RCH-E[0-9]+|error' | head -n 1 || true)"
    emit_receipt "$gate_name" "$last_worker" "$last_rc" 0 "${first_diag:-all_rch_workers_refused_admission}"
    printf '%s\n' "$last_out" >&2
    return "${last_rc:-1}"
}

extract_bypass_trailer() {
    local commit_ref="$1"
    local msg
    msg="$("$GIT_BIN" -C "$REPO_ROOT" log -1 --format=%B "$commit_ref" 2>/dev/null || true)"
    python3 - "$msg" <<'PY'
import re, sys

msg = sys.argv[1]
matches = []
for raw_line in msg.splitlines():
    m = re.match(r"^Gate-Bypass:\s*(.+?)\s*$", raw_line)
    if m:
        matches.append(m.group(1))
if not matches:
    sys.exit(1)
reason = matches[-1]
if len(reason) < 8 or reason.lower() in {"todo", "tbd", "none", "n/a", "bypass"}:
    sys.exit(2)
print(reason)
PY
}

check_bypass_if_requested() {
    local -a target_oids=("$@")
    local bypass_flag="${FFS_PRE_PUSH_BYPASS:-0}"
    local pinned_reason="${FFS_PRE_PUSH_BYPASS_REASON:-}"

    if [[ "$bypass_flag" != "1" && "$bypass_flag" != "true" && -z "$pinned_reason" ]]; then
        return 1
    fi

    if [[ "${#target_oids[@]}" -eq 0 ]]; then
        target_oids=("HEAD")
    fi

    local first_reason=""
    local oid trailer_reason rc
    for oid in "${target_oids[@]}"; do
        set +e
        trailer_reason="$(extract_bypass_trailer "$oid")"
        rc=$?
        set -e
        if [[ "$rc" -ne 0 ]]; then
            local diag="pre-push bypass refused: commit $oid lacks a valid 'Gate-Bypass: <reason (>=8 chars)>' trailer"
            emit_receipt "gate_bypass_refused" "local" 1 0 "$diag"
            printf '%s\n' "$diag" >&2
            exit 1
        fi
        if [[ -n "$pinned_reason" && "$trailer_reason" != "$pinned_reason" ]]; then
            local diag="pre-push bypass refused: commit $oid trailer '$trailer_reason' != FFS_PRE_PUSH_BYPASS_REASON '$pinned_reason'"
            emit_receipt "gate_bypass_refused" "local" 1 0 "$diag"
            printf '%s\n' "$diag" >&2
            exit 1
        fi
        if [[ -z "$first_reason" ]]; then
            first_reason="$trailer_reason"
        fi
    done

    emit_receipt "gate_bypass_authorized" "local" 0 0 "Gate-Bypass: $first_reason"
    printf 'WARN: pre-push gate bypassed via documented commit trailer (Gate-Bypass: %s)\n' "$first_reason" >&2
    return 0
}

install_hook() {
    local target_repo="${1:-$REPO_ROOT}"
    local hook_rel
    hook_rel="$("$GIT_BIN" -C "$target_repo" rev-parse --git-path hooks/pre-push)"
    local hook_path
    if [[ "$hook_rel" == /* ]]; then
        hook_path="$hook_rel"
    else
        hook_path="$target_repo/$hook_rel"
    fi
    mkdir -p "$(dirname "$hook_path")"
    cat >"$hook_path" <<HOOK
#!/usr/bin/env bash
set -euo pipefail
REPO_ROOT="\$(git rev-parse --show-toplevel)"
export FFS_PRE_PUSH_REPO_ROOT="\$REPO_ROOT"
export FFS_PRE_PUSH_FROM_GIT_HOOK=1
GATE_SCRIPT="\$REPO_ROOT/scripts/verify_pre_push_gates.sh"
if [[ ! -x "\$GATE_SCRIPT" ]]; then
    GATE_SCRIPT="$SCRIPT_PATH"
fi
exec "\$GATE_SCRIPT" "\$@"
HOOK
    chmod +x "$hook_path"
    printf 'Installed pre-push gate hook at %s\n' "$hook_path"
}

run_self_test() {
    local tmpdir
    tmpdir="$(mktemp -d "${TMPDIR:-/tmp}/ffs-pre-push-selftest.XXXXXX")"

    cat >"$tmpdir/mock_sbh" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
    cat >"$tmpdir/mock_cargo" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
    cat >"$tmpdir/mock_git_no_trailer" <<'EOF'
#!/usr/bin/env bash
if [[ "${3:-}" == "rev-parse" ]]; then
    echo "c7fc0ddc48fd09e3699b793a2317d511995d427a"
    exit 0
fi
if [[ "${3:-}" == "log" ]]; then
    printf 'chore: normal commit without bypass trailer\n'
    exit 0
fi
exit 0
EOF
    cat >"$tmpdir/mock_git_with_trailer" <<'EOF'
#!/usr/bin/env bash
if [[ "${3:-}" == "rev-parse" ]]; then
    echo "c7fc0ddc48fd09e3699b793a2317d511995d427a"
    exit 0
fi
if [[ "${3:-}" == "log" ]]; then
    printf 'fix: emergency rollback\n\nGate-Bypass: emergency-rollback-bd-ys3wb\n'
    exit 0
fi
exit 0
EOF
    chmod +x "$tmpdir/mock_sbh" "$tmpdir/mock_cargo" "$tmpdir/mock_git_no_trailer" "$tmpdir/mock_git_with_trailer"

    # Case 1: Worker 1 returns RCH-E330 (exit 120), worker 2 succeeds (exit 0) -> overall PASS + valid JSON receipts.
    cat >"$tmpdir/mock_rch_retry_ok" <<'EOF'
#!/usr/bin/env bash
if [[ "${2:-}" == "--worker" && "${3:-}" == "w1" ]]; then
    echo "RCH-E330: disk reservation refused on worker w1" >&2
    exit 120
fi
exit 0
EOF
    chmod +x "$tmpdir/mock_rch_retry_ok"

    FFS_PRE_PUSH_SBH_BIN="$tmpdir/mock_sbh" \
    FFS_PRE_PUSH_CARGO_BIN="$tmpdir/mock_cargo" \
    FFS_PRE_PUSH_GIT_BIN="$tmpdir/mock_git_no_trailer" \
    FFS_PRE_PUSH_RCH_BIN="$tmpdir/mock_rch_retry_ok" \
    FFS_PRE_PUSH_RCH_WORKERS="w1 w2" \
    FFS_PRE_PUSH_RECEIPT="$tmpdir/pass_receipts.jsonl" \
        "$0" >/dev/null

    python3 - "$tmpdir/pass_receipts.jsonl" <<'PY'
import json, sys
rows = [json.loads(line) for line in open(sys.argv[1], encoding="utf-8") if line.strip()]
assert any(r["gate_name"] == "cargo_check_admission_retry" and r["worker_id"] == "w1" for r in rows), rows
assert any(r["gate_name"] == "cargo_clippy" and r["worker_id"] == "w2" and r["exit_code"] == 0 for r in rows), rows
PY

    # Case 2: Simulated clippy failure (exit 101) MUST fail closed and capture first_diagnostic.
    cat >"$tmpdir/mock_rch_clippy_fail" <<'EOF'
#!/usr/bin/env bash
for arg in "$@"; do
    if [[ "$arg" == "clippy" ]]; then
        echo "error: used \`assert!\` to check that a value is empty" >&2
        exit 101
    fi
done
exit 0
EOF
    chmod +x "$tmpdir/mock_rch_clippy_fail"

    set +e
    FFS_PRE_PUSH_SBH_BIN="$tmpdir/mock_sbh" \
    FFS_PRE_PUSH_CARGO_BIN="$tmpdir/mock_cargo" \
    FFS_PRE_PUSH_GIT_BIN="$tmpdir/mock_git_no_trailer" \
    FFS_PRE_PUSH_RCH_BIN="$tmpdir/mock_rch_clippy_fail" \
    FFS_PRE_PUSH_RCH_WORKERS="w1" \
    FFS_PRE_PUSH_RECEIPT="$tmpdir/fail_clippy.jsonl" \
        "$0" >/dev/null 2>&1
    local rc_clippy=$?
    set -e
    if [[ "$rc_clippy" -ne 101 ]]; then
        echo "self-test failed: expected clippy failure rc=101, got $rc_clippy" >&2
        exit 1
    fi
    python3 - "$tmpdir/fail_clippy.jsonl" <<'PY'
import json, sys
rows = [json.loads(line) for line in open(sys.argv[1], encoding="utf-8") if line.strip()]
clippy_rows = [r for r in rows if r["gate_name"] == "cargo_clippy"]
assert len(clippy_rows) == 1 and clippy_rows[0]["exit_code"] == 101, rows
assert "used `assert!` to check that a value is empty" in clippy_rows[0]["first_diagnostic"], clippy_rows
PY

    # Case 3: All workers refuse admission with RCH-E330 -> MUST fail closed (nonzero exit).
    cat >"$tmpdir/mock_rch_all_refuse" <<'EOF'
#!/usr/bin/env bash
echo "RCH-E330: disk reservation refused on worker" >&2
exit 120
EOF
    chmod +x "$tmpdir/mock_rch_all_refuse"

    set +e
    FFS_PRE_PUSH_SBH_BIN="$tmpdir/mock_sbh" \
    FFS_PRE_PUSH_CARGO_BIN="$tmpdir/mock_cargo" \
    FFS_PRE_PUSH_GIT_BIN="$tmpdir/mock_git_no_trailer" \
    FFS_PRE_PUSH_RCH_BIN="$tmpdir/mock_rch_all_refuse" \
    FFS_PRE_PUSH_RCH_WORKERS="w1 w2" \
    FFS_PRE_PUSH_RECEIPT="$tmpdir/fail_admission.jsonl" \
        "$0" >/dev/null 2>&1
    local rc_adm=$?
    set -e
    if [[ "$rc_adm" -eq 0 ]]; then
        echo "self-test failed: expected nonzero exit when all RCH workers refuse admission" >&2
        exit 1
    fi

    # Case 4: Bypass requested without Gate-Bypass commit trailer -> MUST fail closed (rc=1).
    set +e
    FFS_PRE_PUSH_BYPASS=1 \
    FFS_PRE_PUSH_SBH_BIN="$tmpdir/mock_sbh" \
    FFS_PRE_PUSH_CARGO_BIN="$tmpdir/mock_cargo" \
    FFS_PRE_PUSH_GIT_BIN="$tmpdir/mock_git_no_trailer" \
    FFS_PRE_PUSH_RCH_BIN="$tmpdir/mock_rch_all_refuse" \
    FFS_PRE_PUSH_RECEIPT="$tmpdir/fail_bypass.jsonl" \
        "$0" >/dev/null 2>&1
    local rc_bypass_refused=$?
    set -e
    if [[ "$rc_bypass_refused" -eq 0 ]]; then
        echo "self-test failed: expected bypass without trailer to fail closed" >&2
        exit 1
    fi
    python3 - "$tmpdir/fail_bypass.jsonl" <<'PY'
import json, sys
rows = [json.loads(line) for line in open(sys.argv[1], encoding="utf-8") if line.strip()]
assert len(rows) == 1 and rows[0]["gate_name"] == "gate_bypass_refused" and rows[0]["exit_code"] == 1, rows
PY

    # Case 5: Bypass requested WITH valid Gate-Bypass commit trailer -> succeeds and logs audit receipt.
    FFS_PRE_PUSH_BYPASS=1 \
    FFS_PRE_PUSH_SBH_BIN="$tmpdir/mock_sbh" \
    FFS_PRE_PUSH_CARGO_BIN="$tmpdir/mock_cargo" \
    FFS_PRE_PUSH_GIT_BIN="$tmpdir/mock_git_with_trailer" \
    FFS_PRE_PUSH_RCH_BIN="$tmpdir/mock_rch_all_refuse" \
    FFS_PRE_PUSH_RECEIPT="$tmpdir/pass_bypass.jsonl" \
        "$0" >/dev/null 2>&1
    python3 - "$tmpdir/pass_bypass.jsonl" <<'PY'
import json, sys
rows = [json.loads(line) for line in open(sys.argv[1], encoding="utf-8") if line.strip()]
assert len(rows) == 1 and rows[0]["gate_name"] == "gate_bypass_authorized" and rows[0]["exit_code"] == 0, rows
assert "Gate-Bypass: emergency-rollback-bd-ys3wb" in rows[0]["first_diagnostic"], rows
PY

    # Case 6: Stale Cargo.lock (--locked failure) -> MUST fail closed locally before RCH compile.
    cat >"$tmpdir/mock_cargo_stale_lock" <<'EOF'
#!/usr/bin/env bash
if [[ "${1:-}" == "metadata" ]]; then
    echo "error: cannot update the lock file /repo/Cargo.lock because --locked was passed to prevent this" >&2
    exit 101
fi
exit 0
EOF
    chmod +x "$tmpdir/mock_cargo_stale_lock"

    set +e
    FFS_PRE_PUSH_SBH_BIN="$tmpdir/mock_sbh" \
    FFS_PRE_PUSH_CARGO_BIN="$tmpdir/mock_cargo_stale_lock" \
    FFS_PRE_PUSH_GIT_BIN="$tmpdir/mock_git_no_trailer" \
    FFS_PRE_PUSH_RCH_BIN="$tmpdir/mock_rch_retry_ok" \
    FFS_PRE_PUSH_RCH_WORKERS="w1" \
    FFS_PRE_PUSH_RECEIPT="$tmpdir/fail_lock.jsonl" \
        "$0" >/dev/null 2>&1
    local rc_lock=$?
    set -e
    if [[ "$rc_lock" -ne 101 ]]; then
        echo "self-test failed: expected stale Cargo.lock rc=101, got $rc_lock" >&2
        exit 1
    fi
    python3 - "$tmpdir/fail_lock.jsonl" <<'PY'
import json, sys
rows = [json.loads(line) for line in open(sys.argv[1], encoding="utf-8") if line.strip()]
lock_rows = [r for r in rows if r["gate_name"] == "cargo_lock_check"]
assert len(lock_rows) == 1 and lock_rows[0]["exit_code"] == 101, rows
assert "cannot update the lock file" in lock_rows[0]["first_diagnostic"], lock_rows
PY

    # Case 7: Planted forbidden `git worktree` and active GitHub Actions trigger -> MUST fail closed locally.
    local bad_repo="$tmpdir/bad_policy_repo"
    mkdir -p "$bad_repo/.github/workflows" "$bad_repo/scripts"
    cat >"$bad_repo/.github/workflows/bad.yml" <<'EOF'
name: Bad
on:
  push:
    branches: [main]
jobs:
  x:
    runs-on: ubuntu-24.04
    steps:
      - run: git worktree add --detach /tmp/wt HEAD
EOF
    set +e
    FFS_PRE_PUSH_REPO_ROOT="$bad_repo" \
    FFS_PRE_PUSH_SBH_BIN="$tmpdir/mock_sbh" \
    FFS_PRE_PUSH_CARGO_BIN="$tmpdir/mock_cargo" \
    FFS_PRE_PUSH_GIT_BIN="$tmpdir/mock_git_no_trailer" \
    FFS_PRE_PUSH_RCH_BIN="$tmpdir/mock_rch_retry_ok" \
    FFS_PRE_PUSH_RCH_WORKERS="w1" \
    FFS_PRE_PUSH_RECEIPT="$tmpdir/fail_policy.jsonl" \
        "$0" >/dev/null 2>&1
    local rc_policy=$?
    set -e
    if [[ "$rc_policy" -eq 0 ]]; then
        echo "self-test failed: expected policy gate refusal on bad_policy_repo, got 0" >&2
        exit 1
    fi
    python3 - "$tmpdir/fail_policy.jsonl" <<'PY'
import json, sys
rows = [json.loads(line) for line in open(sys.argv[1], encoding="utf-8") if line.strip()]
pol_rows = [r for r in rows if r["gate_name"] == "repo_policy_contracts"]
assert len(pol_rows) == 1 and pol_rows[0]["exit_code"] != 0, rows
assert "forbidden" in pol_rows[0]["first_diagnostic"], pol_rows
PY

    echo "verify_pre_push_gates.sh --self-test: PASS (7/7 scenarios verified)"
}

case "${1:-}" in
    --self-test)
        run_self_test
        exit 0
        ;;
    --install-hook)
        shift
        target_repo="$REPO_ROOT"
        if [[ "${1:-}" == "--repo" && -n "${2:-}" ]]; then
            target_repo="$2"
        fi
        install_hook "$target_repo"
        exit 0
        ;;
esac

PUSHED_OIDS=()
SAW_REF_LINES=0
if [[ "${FFS_PRE_PUSH_FROM_GIT_HOOK:-0}" == "1" ]]; then
    while read -r _local_ref local_oid _remote_ref _remote_oid; do
        [[ -z "${local_oid:-}" ]] && continue
        SAW_REF_LINES=1
        if [[ "$local_oid" != "$ZERO_OID" ]]; then
            PUSHED_OIDS+=("$local_oid")
        fi
    done
    # Pure remote ref deletion lines carry no local commit OID to compile.
    if [[ "$SAW_REF_LINES" -eq 1 && "${#PUSHED_OIDS[@]}" -eq 0 ]]; then
        exit 0
    fi
fi
if [[ "${#PUSHED_OIDS[@]}" -eq 0 ]]; then
    PUSHED_OIDS=("HEAD")
fi

cd "$REPO_ROOT"
if check_bypass_if_requested "${PUSHED_OIDS[@]}"; then
    exit 0
fi

if [[ "${FFS_PRE_PUSH_SKIP_SBH:-0}" != "1" ]] && command -v "$SBH_BIN" >/dev/null 2>&1; then
    run_local_gate "sbh_check" "$SBH_BIN" check --need 20G
fi
run_local_gate "git_diff_check" "$GIT_BIN" diff --check
run_local_gate "git_diff_cached_check" "$GIT_BIN" diff --cached --check
run_local_policy_gate
run_local_gate "cargo_fmt_check" "$CARGO_BIN" fmt --check
run_local_cargo_lock_gate "cargo_lock_check" "$REPO_ROOT/Cargo.toml"
if [[ -f "$REPO_ROOT/fuzz/Cargo.toml" ]]; then
    run_local_cargo_lock_gate "fuzz_cargo_lock_check" "$REPO_ROOT/fuzz/Cargo.toml"
fi
run_rch_cargo_gate "cargo_check" check --workspace --all-targets --locked
if [[ "${FFS_PRE_PUSH_SKIP_CLIPPY:-0}" != "1" ]]; then
    run_rch_cargo_gate "cargo_clippy" clippy --workspace --all-targets --locked -- -D warnings
fi
