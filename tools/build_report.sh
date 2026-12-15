#!/usr/bin/env bash
# Ghép các phần báo cáo docs/bao_cao_phan_*.md (theo thứ tự tên tệp) thành một PDF.
# Sơ đồ Mermaid được vẽ thành SVG bằng mmdc. Cần: Node.js + @mermaid-js/mermaid-cli
#   npm install -g @mermaid-js/mermaid-cli
# Dùng: tools/build_report.sh <ra.pdf> [dòng thông tin nhóm trên trang bìa]
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="$(cd "$(dirname "${1:?cần đường dẫn PDF đầu ra}")" && pwd)/$(basename "$1")"
TEAM="${2:-}"
command -v mmdc >/dev/null || { echo "Thiếu mmdc: npm install -g @mermaid-js/mermaid-cli"; exit 1; }
MMDC_HOME="$(cd "$(dirname "$(readlink -f "$(command -v mmdc)")")/.." && pwd)"

shopt -s nullglob
PARTS=("$ROOT"/docs/bao_cao_phan_*.md)
[[ ${#PARTS[@]} -gt 0 ]] || { echo "Không có docs/bao_cao_phan_*.md"; exit 1; }
for n in 1 2 3; do
    compgen -G "$ROOT/docs/bao_cao_phan_${n}_*.md" >/dev/null || echo "CẢNH BÁO: chưa có Phần $n của báo cáo"
done

WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
{
    echo '<div class="cover">'
    echo
    echo '# Invisible Ink — Ứng dụng chia sẻ ghi chú bảo mật'
    echo
    echo 'Đồ án Lab 02 — Nhập môn Mã hoá Mật mã'
    echo
    [[ -n "$TEAM" ]] && { echo "$TEAM"; echo; }
    echo '</div>'
    echo
    for part in "${PARTS[@]}"; do cat "$part"; echo; echo; done
} > "$WORK/report.md"

# mmdc thay mỗi khối ```mermaid bằng ảnh SVG và ghi ra report.rendered.md
mmdc -q -i "$WORK/report.md" -o "$WORK/report.rendered.md" -e svg -b white
NODE_PATH="$MMDC_HOME/node_modules" node "$ROOT/tools/md2pdf.cjs" \
    "$WORK/report.rendered.md" "$OUT" "Invisible Ink — Báo cáo Lab 02"
echo "Đã tạo $OUT (${#PARTS[@]} phần)"
