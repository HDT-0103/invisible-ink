#!/usr/bin/env bash
# Đóng gói bản nộp <MSSV1-MSSV2-MSSV3>.zip gồm 3 thư mục:
#   project_02_source/  mã nguồn tại commit HEAD (không có target/, .env, *.db)
#   project_02_report/  báo cáo PDF ghép từ docs/bao_cao_phan_*.md
#   project_02_test/    ma trận kịch bản, script và log của lần chạy trên chính bản nộp
# Sau đó giải nén ra thư mục mới và chạy `cargo build --release && cargo test` để xác nhận.
#
# Dùng: tools/package.sh 24127254-24127260-24127252
set -euo pipefail

IDS="${1:?cần chuỗi MSSV, ví dụ 24127254-24127260-24127252}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST="$ROOT/dist"
cd "$ROOT"

if [[ -n "$(git status --porcelain --untracked-files=no)" ]]; then
    echo "CẢNH BÁO: còn thay đổi chưa commit; bản nộp chỉ lấy nội dung tại HEAD ($(git rev-parse --short HEAD))"
fi

STAGE="$(mktemp -d)"; CHECK="$(mktemp -d)"
trap 'rm -rf "$STAGE" "$CHECK"' EXIT
mkdir -p "$STAGE"/{project_02_source,project_02_report,project_02_test} "$DIST"

echo "== 1. Mã nguồn tại HEAD =="
git archive HEAD -- . ':(exclude)project_02_test' | tar -x -C "$STAGE/project_02_source"
git archive HEAD -- project_02_test | tar -x -C "$STAGE"

echo "== 2. Báo cáo PDF =="
TEAM="Nhóm: ${IDS//-/ – }"
bash tools/build_report.sh "$STAGE/project_02_report/BaoCao_$IDS.pdf" "$TEAM"

echo "== 3. Chạy toàn bộ kiểm thử trên bản sao (tạo log) =="
bash "$STAGE/project_02_test/run_all_tests.sh"
rm -rf "$STAGE/project_02_source/target"

echo "== 4. Nén =="
ZIP="$DIST/$IDS.zip"
rm -f "$ZIP"
(cd "$STAGE" && zip -qr "$ZIP" project_02_source project_02_report project_02_test -x '*.DS_Store')

echo "== 5. Giải nén ra thư mục mới, build release và test =="
unzip -q "$ZIP" -d "$CHECK"
(cd "$CHECK/project_02_source" && cargo build --release --workspace && cargo test --workspace) \
    >"$CHECK/verify.log" 2>&1 || { tail -40 "$CHECK/verify.log"; echo "XÁC NHẬN THẤT BẠI"; exit 1; }
grep -E '^test result' "$CHECK/verify.log" | sed 's/^/  /'

echo
echo "Xong: $ZIP ($(du -h "$ZIP" | cut -f1))"
unzip -l "$ZIP" | awk 'NR>3 {print $4}' | grep -E '^project_02_[a-z]+/[^/]*$' | sed 's/^/  /'
