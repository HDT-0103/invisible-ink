#!/usr/bin/env bash
# Chạy toàn bộ kiểm thử của Invisible Ink và lưu log vào project_02_test/logs/.
#   1. cargo build      — biên dịch workspace
#   2. cargo test       — 50 unit + integration test (Auth, AES, URL, E2EE)
#   3. cargo clippy     — lint, coi mọi warning là lỗi
#   4. e2e_cli.sh       — kịch bản đầu-cuối qua CLI và server thật (cần bash, curl, sqlite3)
#
# Chạy được cả trong repo (project_02_test/ nằm trong source) lẫn trong bản nộp
# (project_02_test/ nằm cạnh project_02_source/).
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ -f "$HERE/../Cargo.toml" ]]; then
    SRC="$(cd "$HERE/.." && pwd)"
elif [[ -f "$HERE/../project_02_source/Cargo.toml" ]]; then
    SRC="$(cd "$HERE/../project_02_source" && pwd)"
else
    echo "Không tìm thấy thư mục source (Cargo.toml)"; exit 1
fi
LOGS="$HERE/logs"
mkdir -p "$LOGS"
cd "$SRC"

{
    echo "Thời điểm : $(date '+%Y-%m-%d %H:%M:%S %z')"
    echo "Hệ điều hành: $(uname -srm)"
    echo "rustc     : $(rustc --version)"
    echo "cargo     : $(cargo --version)"
    echo "Source    : $SRC"
} | tee "$LOGS/environment.log"

declare -a NAMES=() RESULTS=()
step() {
    local name="$1" log="$2"; shift 2
    echo; echo "=== $name ==="
    if "$@" 2>&1 | tee "$LOGS/$log"; then
        RESULTS+=("PASS"); else RESULTS+=("FAIL"); fi
    NAMES+=("$name")
}

step "cargo build"  build.log  cargo build --workspace --all-targets
step "cargo test"   test.log   cargo test --workspace
step "cargo clippy" clippy.log cargo clippy --workspace --all-targets -- -D warnings
step "E2E CLI"      e2e_cli.log bash "$HERE/e2e_cli.sh" "$SRC"

echo; echo "=== Tổng kết ==="
FAILED=0
for i in "${!NAMES[@]}"; do
    printf '  %-14s %s\n' "${NAMES[$i]}" "${RESULTS[$i]}"
    [[ "${RESULTS[$i]}" == FAIL ]] && FAILED=1
done
grep -E '^test result' "$LOGS/test.log" | sed 's/^/  /'
tail -n 1 "$LOGS/e2e_cli.log" | sed 's/^/  /'
echo "Log: $LOGS"
exit $FAILED
