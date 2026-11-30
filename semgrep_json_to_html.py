
import json
import html
from pathlib import Path
from datetime import datetime
from collections import Counter

# ==============================
# 配置文件路径
# ==============================

BASE_DIR = Path(__file__).parent

INPUT_FILE = BASE_DIR / "semgrep-report.json"
OUTPUT_FILE = BASE_DIR / "semgrep-report.html"


# ==============================
# 读取 JSON 报告
# ==============================

if not INPUT_FILE.exists():
    raise FileNotFoundError(
        f"未找到 Semgrep 报告文件：{INPUT_FILE}"
    )

with open(INPUT_FILE, "r", encoding="utf-8") as f:
    report = json.load(f)

results = report.get("results", [])
errors = report.get("errors", [])
version = report.get("version", "未知")


# ==============================
# 统计漏洞信息
# ==============================

severity_count = Counter()
rows = []

for index, item in enumerate(results, 1):

    extra = item.get("extra", {})

    severity = extra.get("severity", "INFO").upper()

    severity_count[severity] += 1

    check_id = item.get("check_id", "未知规则")
    path = item.get("path", "未知文件")

    start = item.get("start", {})
    end = item.get("end", {})

    line = start.get("line", 0)
    end_line = end.get("line", line)

    message = extra.get("message", "")
    metadata = extra.get("metadata", {})

    cwe = metadata.get("cwe", [])
    if isinstance(cwe, list):
        cwe = ", ".join(str(x) for x in cwe)

    references = metadata.get("references", [])
    if isinstance(references, list):
        references = " | ".join(str(x) for x in references)

    code = extra.get("lines", "")

    rows.append(f"""
    <tr>
        <td>{index}</td>
        <td><span class="severity {html.escape(severity.lower())}">
            {html.escape(severity)}
        </span></td>
        <td>{html.escape(str(check_id))}</td>
        <td>{html.escape(str(path))}</td>
        <td>{line} - {end_line}</td>
        <td>{html.escape(str(cwe))}</td>
        <td>{html.escape(str(message))}</td>
        <td><pre>{html.escape(str(code))}</pre></td>
        <td>{html.escape(str(references))}</td>
    </tr>
    """)


# ==============================
# 统计数据
# ==============================

total = len(results)

high = severity_count.get("ERROR", 0)
medium = severity_count.get("WARNING", 0)
low = severity_count.get("INFO", 0)

other = total - high - medium - low

scan_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")


# ==============================
# HTML 页面
# ==============================

html_content = f"""
<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">

<title>Semgrep 安全检测报告</title>

<style>

* {{
    box-sizing: border-box;
}}

body {{
    margin: 0;
    padding: 25px;
    background: #f3f5f9;
    font-family: Arial, "Microsoft YaHei", sans-serif;
    color: #263238;
}}

.container {{
    max-width: 1600px;
    margin: auto;
}}

.header {{
    background: #172b4d;
    color: white;
    padding: 25px;
    border-radius: 10px;
}}

.header h1 {{
    margin: 0 0 10px;
}}

.info {{
    font-size: 13px;
    color: #dce5f2;
}}

.cards {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
    gap: 18px;
    margin: 25px 0;
}}

.card {{
    background: white;
    padding: 22px;
    border-radius: 9px;
    box-shadow: 0 2px 8px rgba(0,0,0,0.05);
}}

.card h3 {{
    margin: 0;
    color: #667085;
    font-size: 14px;
}}

.card p {{
    font-size: 30px;
    font-weight: bold;
    margin: 15px 0 0;
}}

.high {{ color: #dc3545; }}
.medium {{ color: #e69500; }}
.low {{ color: #198754; }}

.section {{
    background: white;
    padding: 22px;
    border-radius: 9px;
    margin-bottom: 25px;
}}

.section h2 {{
    margin-top: 0;
}}

.search {{
    width: 100%;
    padding: 12px;
    margin-bottom: 15px;
    border: 1px solid #ddd;
    border-radius: 6px;
}}

.table-wrapper {{
    overflow-x: auto;
}}

table {{
    width: 100%;
    border-collapse: collapse;
    min-width: 1200px;
}}

th, td {{
    padding: 12px;
    border-bottom: 1px solid #eee;
    text-align: left;
    font-size: 13px;
    vertical-align: top;
}}

th {{
    background: #f5f7fa;
}}

.severity {{
    padding: 5px 10px;
    border-radius: 5px;
    font-weight: bold;
}}

.severity.error {{
    background: #fde2e2;
    color: #c62828;
}}

.severity.warning {{
    background: #fff0d5;
    color: #a65c00;
}}

.severity.info {{
    background: #dceeff;
    color: #1565c0;
}}

pre {{
    max-width: 350px;
    white-space: pre-wrap;
    word-break: break-all;
    background: #f4f4f4;
    padding: 10px;
    border-radius: 5px;
}}

.footer {{
    text-align: center;
    color: #999;
    font-size: 12px;
    margin-top: 30px;
}}

</style>

</head>

<body>

<div class="container">

<div class="header">
    <h1>Semgrep 安全检测报告</h1>
    <div class="info">
        扫描时间：{scan_time}<br>
        Semgrep 版本：{html.escape(str(version))}<br>
        检测结果总数：{total}
    </div>
</div>

<div class="cards">

    <div class="card">
        <h3>漏洞总数</h3>
        <p>{total}</p>
    </div>

    <div class="card">
        <h3>ERROR</h3>
        <p class="high">{high}</p>
    </div>

    <div class="card">
        <h3>WARNING</h3>
        <p class="medium">{medium}</p>
    </div>

    <div class="card">
        <h3>INFO</h3>
        <p class="low">{low}</p>
    </div>

    <div class="card">
        <h3>其他等级</h3>
        <p>{other}</p>
    </div>

</div>

<div class="section">

<h2>漏洞检测明细</h2>

<input
    type="text"
    class="search"
    id="searchInput"
    placeholder="输入规则名称、文件路径、漏洞等级或漏洞描述进行搜索..."
    onkeyup="filterTable()"
>

<div class="table-wrapper">

<table id="resultTable">

<thead>
<tr>
    <th>序号</th>
    <th>等级</th>
    <th>规则名称</th>
    <th>文件路径</th>
    <th>代码行号</th>
    <th>CWE</th>
    <th>漏洞描述</th>
    <th>问题代码</th>
    <th>参考链接</th>
</tr>
</thead>

<tbody>
{''.join(rows) if rows else '<tr><td colspan="9">暂无发现的安全问题</td></tr>'}
</tbody>

</table>

</div>

</div>

<div class="section">

<h2>扫描错误信息</h2>

<p>扫描过程中产生的错误数量：{len(errors)}</p>

<pre>{html.escape(json.dumps(errors, ensure_ascii=False, indent=2))}</pre>

</div>

<div class="footer">
    Semgrep Security Scan Report
</div>

</div>

<script>

function filterTable() {{

    let input = document.getElementById("searchInput");
    let filter = input.value.toLowerCase();

    let table = document.getElementById("resultTable");
    let rows = table.getElementsByTagName("tr");

    for (let i = 1; i < rows.length; i++) {{

        let text = rows[i].innerText.toLowerCase();

        rows[i].style.display =
            text.includes(filter) ? "" : "none";
    }}
}}

</script>

</body>
</html>
"""


# ==============================
# 输出 HTML 报告
# ==============================

with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
    f.write(html_content)

print("=" * 50)
print("Semgrep HTML 报告生成成功！")
print(f"漏洞总数：{total}")
print(f"ERROR：{high}")
print(f"WARNING：{medium}")
print(f"INFO：{low}")
print(f"报告位置：{OUTPUT_FILE}")
print("=" * 50)
