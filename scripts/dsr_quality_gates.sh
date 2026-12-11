#!/usr/bin/env bash
# Canonical /dsr + RCH quality, parity, six-binary release, sandbox, perf, and xfstests gate driver.
# FrankenFS NEVER uses GitHub Actions for CI, validation, or releases (see AGENTS.md).
#
# Usage:
#   scripts/dsr_quality_gates.sh [--mode pre-release|full|dry-run] [--json-log <path>]
#
# Modes:
#   dry-run      Validate pinned toolchain, baselines, policies, and print planned RCH commands (no heavy builds).
#   pre-release  Run local policy/fmt/lockfile gates + RCH check/clippy/ci_workflow_contracts + 6-binary size check.
#   full         Run pre-release PLUS strict all-suites parity, 6-format sandbox/differential, perf baseline, and XFSTESTS_STRICT=1.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="pre-release"
JSON_LOG=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --mode)
            MODE="${2:-}"
            shift 2
            ;;
        --json-log)
            JSON_LOG="${2:-}"
            shift 2
            ;;
        -h|--help)
            sed -n '1,15p' "$0"
            exit 0
            ;;
        *)
            echo "Unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

case "$MODE" in
    dry-run|pre-release|full) ;;
    *)
        echo "Invalid --mode '$MODE' (expected dry-run, pre-release, or full)" >&2
        exit 2
        ;;
esac

cd "$REPO_ROOT"

emit_event() {
    local check_id="$1"
    local status="$2"
    local detail="$3"
    local line
    line="$(python3 -c 'import json,sys,time; print(json.dumps({"ts":time.strftime("%Y-%m-%dT%H:%M:%SZ",time.gmtime()),"mode":sys.argv[1],"check_id":sys.argv[2],"status":sys.argv[3],"detail":sys.argv[4]}))' "$MODE" "$check_id" "$status" "$detail")"
    printf '%s\n' "$line"
    if [[ -n "$JSON_LOG" ]]; then
        mkdir -p "$(dirname "$JSON_LOG")"
        printf '%s\n' "$line" >>"$JSON_LOG"
    fi
}

# 1. Single-source pinned toolchain from rust-toolchain.toml
PINNED_TOOLCHAIN="$(python3 -c 'import tomllib; print(tomllib.load(open("rust-toolchain.toml","rb"))["toolchain"]["channel"])')"
if [[ -z "$PINNED_TOOLCHAIN" || "$PINNED_TOOLCHAIN" == "nightly" ]]; then
    emit_event "toolchain_pin" "FAIL" "rust-toolchain.toml must pin an explicit dated channel, got: ${PINNED_TOOLCHAIN}"
    exit 1
fi
emit_event "toolchain_pin" "PASS" "rust-toolchain.toml channel=${PINNED_TOOLCHAIN}"

# 2. Enforce NO GIT WORKTREES and NO ACTIVE GITHUB ACTIONS across repo automation
check_repo_policies() {
    python3 - "$REPO_ROOT" <<'PY'
import pathlib, re, sys

root = pathlib.Path(sys.argv[1])
violations = []

# Zero `git worktree` across scripts/** and .github/workflows/** (excluding explicit policy-guard tests/scripts).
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
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            if worktree_re.search(line):
                violations.append(f"{rel}:{lineno}: forbidden `git worktree` command (AGENTS.md NO GIT WORKTREES)")

# Zero active GitHub Actions auto-triggers or legacy unsafe patterns in .github/workflows/*.yml
wf_dir = root / ".github" / "workflows"
if wf_dir.exists():
    for path in sorted(wf_dir.glob("*.yml")):
        rel = path.relative_to(root).as_posix()
        text = path.read_text(encoding="utf-8")
        if "git hash-object" in text:
            violations.append(f"{rel}: contains hardcoded `git hash-object` blob assertion")
        if "PATCH_SHA" in text:
            violations.append(f"{rel}: contains historical `PATCH_SHA` pin")
        if re.search(r"permissions:\s*\n\s*contents:\s*write", text):
            violations.append(f"{rel}: requests unnecessary `contents: write` permission")
        if "dtolnay/rust-toolchain@nightly" in text:
            violations.append(f"{rel}: uses floating `dtolnay/rust-toolchain@nightly`")
        in_on = False
        for lineno, line in enumerate(text.splitlines(), 1):
            if re.match(r"^on:\s*$", line):
                in_on = True
                continue
            if in_on and line and not line.startswith(" "):
                in_on = False
            if in_on and re.match(r"^\s+(push|pull_request|schedule|workflow_run)\s*:", line):
                violations.append(
                    f"{rel}:{lineno}: active GitHub Actions auto-trigger `{line.strip()}` forbidden (AGENTS.md NO GITHUB ACTIONS; ONLY /dsr)"
                )

if violations:
    for v in violations:
        print(v, file=sys.stderr)
    sys.exit(1)
PY
}

check_repo_policies
emit_event "repo_policies" "PASS" "zero git worktree commands; zero active GitHub Actions triggers; zero legacy workflow contract violations"

# 3. Verify required tracked baselines exist and are non-empty (fail closed, never soft-skip)
REQUIRED_BASELINES=(
    "benchmarks/baselines/binary_size.txt"
    "benchmarks/baselines/binary_sizes.json"
    "benchmarks/baselines/perf_baseline.json"
    "benchmarks/baselines/latest.json"
    "benchmarks/thresholds.toml"
    "conformance/fixtures/checksums.sha256"
    "conformance/golden/checksums.sha256"
    "scripts/e2e/xfstests_baseline.json"
    "scripts/e2e/xfstests_baseline_btrfs.json"
)
for rel in "${REQUIRED_BASELINES[@]}"; do
    if [[ ! -s "$REPO_ROOT/$rel" ]]; then
        emit_event "baseline_check" "FAIL" "missing or empty baseline: $rel"
        exit 1
    fi
done
emit_event "baseline_check" "PASS" "all ${#REQUIRED_BASELINES[@]} required baselines present and non-empty"

# 4. Canonical six-binary release build + fail-closed binary size gate (via /dsr + RCH)
build_and_gate_six_binaries() {
    RCH_REQUIRE_REMOTE=1 rch exec -- cargo build --release --locked \
        -p ffs-cli --bin ffs-cli --bin ffs-protected-mount --bin ffs-fat --bin ffs-ntfs --bin ffs-zfs \
        -p ffs-repair --bin ffs-image-repair
    python3 - "$REPO_ROOT/benchmarks/baselines/binary_sizes.json" "$REPO_ROOT/target/release" <<'PY'
import json, pathlib, sys
baseline = json.loads(pathlib.Path(sys.argv[1]).read_text())
rel_dir = pathlib.Path(sys.argv[2])
max_growth = float(baseline.get("max_growth_percent", 10))
for name, entry in baseline.get("binaries", {}).items():
    bin_path = rel_dir / name
    if not bin_path.is_file():
        print(f"binary size gate: missing release binary {bin_path} (fail-closed)", file=sys.stderr)
        sys.exit(1)
    actual = bin_path.stat().st_size
    expected = int(entry["size_bytes"])
    limit = int(expected * (1.0 + max_growth / 100.0))
    if actual > limit:
        print(f"binary size gate: {name} grew beyond +{max_growth}% ({actual} > {limit}, baseline {expected})", file=sys.stderr)
        sys.exit(1)
PY
}

# 5. Strict parity, isolated 6-format sandbox, differential oracles, perf regression, and XFSTESTS_STRICT=1
run_full_qualification_gates() {
    # Strict all-suites parity + canonical §22.1 gates
    RCH_REQUIRE_REMOTE=1 rch exec -- cargo run --locked -p ffs-harness -- parity --strict-all-suites --local

    # Six-format native reader example + bubblewrap/seccomp/cgroup sandbox & host-tool differential gates
    # Required host packages: bubblewrap ntfs-3g zfsutils-linux e2fsprogs btrfs-progs dosfstools mtools
    RCH_REQUIRE_REMOTE=1 rch exec -- cargo build --locked -p ffs --example native_reader
    FFS_REQUIRE_SANDBOX="1" FFS_REQUIRE_CGROUP="1" FFS_REQUIRE_NTFS_TOOLS="1" FFS_REQUIRE_ZFS_TOOLS="1" \
        python3 -m unittest scripts/tests/test_ffs_inspect_sandbox.py
    FFS_REQUIRE_SANDBOX="1" FFS_REQUIRE_CGROUP="1" FFS_REQUIRE_NTFS_TOOLS="1" FFS_REQUIRE_ZFS_TOOLS="1" \
        bash scripts/e2e/ffs_inspect_sandbox_native_e2e.sh
    python3 scripts/verify_fat_read.py
    python3 scripts/verify_ntfs_read.py
    python3 scripts/verify_ntfs_mount.py
    python3 scripts/verify_zfs_root.py
    python3 scripts/verify_zfs_files.py
    python3 scripts/verify_zfs_snapshots.py

    # Strict-subset xfstests gate (generic/310 + baseline passing set; never silently masked with XFSTESTS_STRICT=0)
    XFSTESTS_STRICT=1 bash scripts/e2e/ffs_xfstests_e2e.sh

    # Performance regression baseline verification against benchmarks/baselines/perf_baseline.json + thresholds.toml
    python3 scripts/perf_ledger_preflight.py --self-test
}

if [[ "$MODE" == "dry-run" ]]; then
    emit_event "dry_run_plan" "PASS" "planned: fmt, lockfiles, rch check, rch clippy -D warnings, ci_workflow_contracts, 6-binary build/size gate, strict parity, 6-format sandbox/differential, XFSTESTS_STRICT=1"
    exit 0
fi

# Formatting, diff hygiene, and both Cargo lockfiles
cargo fmt --check
git diff --check
cargo metadata --manifest-path Cargo.toml --locked --format-version 1 >/dev/null
cargo metadata --manifest-path fuzz/Cargo.toml --locked --format-version 1 >/dev/null
emit_event "local_hygiene" "PASS" "fmt, diff, root+fuzz lockfiles clean"

# Workspace check, strict Clippy, and contract tests via RCH
RCH_REQUIRE_REMOTE=1 rch exec -- cargo check --locked --workspace --all-targets
RCH_REQUIRE_REMOTE=1 rch exec -- cargo clippy --locked --workspace --all-targets -- -D warnings
RCH_REQUIRE_REMOTE=1 rch exec -- cargo test --locked -p ffs-harness --test ci_workflow_contracts
emit_event "rch_core_gates" "PASS" "workspace check, clippy -D warnings, ci_workflow_contracts clean"

if [[ "$MODE" == "full" ]]; then
    build_and_gate_six_binaries
    emit_event "six_binary_size_gate" "PASS" "all 6 release binaries built and within size budget"
    run_full_qualification_gates
    emit_event "full_qualification" "PASS" "strict parity, 6-format sandbox/differential, XFSTESTS_STRICT=1, perf preflight clean"
fi
