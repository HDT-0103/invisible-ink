// Chuyển một tệp Markdown (sơ đồ Mermaid đã được mmdc đổi thành ảnh SVG) sang PDF.
// Dùng `marked` và `puppeteer` đi kèm @mermaid-js/mermaid-cli (build_report.sh đặt NODE_PATH).
// Dùng: node md2pdf.cjs <vào.md> <ra.pdf> "<tiêu đề>"
const fs = require("fs");
const path = require("path");
const { pathToFileURL } = require("url");
const { marked } = require("marked");
const puppeteer = require("puppeteer");

const [input, output, title = "Báo cáo"] = process.argv.slice(2);
const body = marked.parse(fs.readFileSync(input, "utf8"));
const html = `<!doctype html><html lang="vi"><head><meta charset="utf-8"><title>${title}</title>
<style>
  @page { size: A4; margin: 18mm 16mm; }
  body { font-family: "Times New Roman", "Noto Serif", serif; font-size: 12pt; line-height: 1.45; color: #111; }
  h1 { font-size: 18pt; border-bottom: 1px solid #999; padding-bottom: 4px; page-break-before: always; }
  h1:first-of-type { page-break-before: avoid; }
  h2 { font-size: 15pt; margin-top: 1.4em; } h3 { font-size: 13pt; }
  table { border-collapse: collapse; width: 100%; margin: .6em 0; font-size: 10.5pt; page-break-inside: auto; }
  th, td { border: 1px solid #888; padding: 4px 6px; vertical-align: top; text-align: left; }
  th { background: #eee; } tr { page-break-inside: avoid; }
  code { font-family: Menlo, Consolas, monospace; font-size: 9.5pt; background: #f3f3f3; padding: 0 2px; }
  pre { background: #f3f3f3; padding: 6px; overflow-wrap: anywhere; white-space: pre-wrap; }
  img { max-width: 100%; display: block; margin: .6em auto; page-break-inside: avoid; }
  .cover { text-align: center; margin-top: 30%; } .cover h1 { border: none; font-size: 24pt; }
</style></head><body>${body}</body></html>`;

const htmlPath = path.join(path.dirname(path.resolve(input)), "report.html");
fs.writeFileSync(htmlPath, html);

(async () => {
  const browser = await puppeteer.launch({ headless: true });
  const page = await browser.newPage();
  await page.goto(pathToFileURL(htmlPath).href, { waitUntil: "networkidle0" });
  await page.pdf({
    path: output, format: "A4", printBackground: true, displayHeaderFooter: true,
    headerTemplate: "<span></span>",
    footerTemplate: '<div style="font-size:9pt;width:100%;text-align:center;">' +
      '<span class="pageNumber"></span> / <span class="totalPages"></span></div>',
    margin: { top: "18mm", bottom: "18mm", left: "16mm", right: "16mm" },
  });
  await browser.close();
})().catch((e) => { console.error(e); process.exit(1); });
