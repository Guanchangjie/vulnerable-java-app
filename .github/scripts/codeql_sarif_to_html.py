import json, html, collections, pathlib, re, os

# CI-friendly paths: defaults are repo-root codeql-report.sarif -> codeql-report.html
BASE_DIR = pathlib.Path(__file__).resolve().parent.parent.parent
SARIF = pathlib.Path(os.environ.get("CODEQL_SARIF", str(BASE_DIR / "codeql-report.sarif")))
if not SARIF.is_absolute():
    SARIF = BASE_DIR / SARIF
if not SARIF.exists():
    for cand in [BASE_DIR / "codeql-report.sarif", pathlib.Path("codeql-report.sarif"), pathlib.Path(r"C:\Users\Z0428\codeql-work\codeql-result.sarif")]:
        if cand.exists():
            SARIF = cand
            break
PLAIN = pathlib.Path(os.environ.get("CODEQL_SOURCE_ROOT", str(BASE_DIR)))
OUT = pathlib.Path(os.environ.get("CODEQL_HTML_OUT", str(BASE_DIR / "codeql-report.html")))
REPO_URL = "https://github.com/Guanchangjie/vulnerable-java-app"
COMMIT = os.environ.get("GITHUB_SHA", "0ee9f8379459cb477f2902cfc47ab69c4cd36a8d")

def esc(x): return html.escape("" if x is None else str(x), quote=True)

d = json.loads(SARIF.read_text(encoding="utf-8"))
run = d["runs"][0]
driver = run["tool"]["driver"]
rules = {r["id"]: r for r in driver.get("rules", [])}
results = run.get("results", [])

# file lines cache
lines_cache = {}
def get_lines(uri):
    if uri in lines_cache: return lines_cache[uri]
    p = PLAIN / uri
    try:
        lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
    except Exception:
        lines = []
    lines_cache[uri] = lines
    return lines

def cwes_of(rule):
    out = []
    for t in (rule.get("properties") or {}).get("tags") or []:
        m = re.match(r"external/cwe/cwe-(\d+)", t)
        if m: out.append("CWE-" + m.group(1))
    return out

def sev_of(rule):
    props = rule.get("properties") or {}
    s = props.get("security-severity")
    if s is None: return None
    try: return float(s)
    except: return None

def severity_label(score):
    if score is None: return ("—（质量/可维护性）", "quality")
    if score >= 9.0: return (f"严重 · {score:g}", "critical")
    if score >= 7.0: return (f"高 · {score:g}", "high")
    if score >= 4.0: return (f"中 · {score:g}", "medium")
    if score > 0: return (f"低 · {score:g}", "low")
    return (f"{score:g}", "low")

def loc_of(res):
    loc = (res.get("locations") or [{}])[0].get("physicalLocation", {})
    uri = (loc.get("artifactLocation") or {}).get("uri") or ""
    region = loc.get("region") or {}
    return uri, region

def gh_link(uri, line):
    return f"{REPO_URL}/blob/{COMMIT}/{uri}#L{line}" if uri and line else REPO_URL

def code_flow(res):
    steps = []
    for cf in res.get("codeFlows") or []:
        for tf in cf.get("threadFlows") or []:
            for l in tf.get("locations") or []:
                pl = (l.get("location") or {}).get("physicalLocation") or {}
                uri = (pl.get("artifactLocation") or {}).get("uri") or ""
                reg = pl.get("region") or {}
                msg = ((l.get("location") or {}).get("message") or {}).get("text") or ""
                steps.append((uri, reg.get("startLine"), reg.get("endLine"), msg))
    return steps

# sort: severity desc (None last), then file/line
def sort_key(res):
    rule = rules.get(res.get("ruleId"), {})
    s = sev_of(rule)
    uri, reg = loc_of(res)
    return (-(s if s is not None else -1), uri, reg.get("startLine") or 0)
results_sorted = sorted(results, key=sort_key)

sec_results = [r for r in results_sorted if "security" in ((rules.get(r.get("ruleId"), {}).get("properties") or {}).get("tags") or [])]
qual_results = [r for r in results_sorted if r not in sec_results]
sev_counts = collections.Counter()
for r in sec_results:
    sev_counts[severity_label(sev_of(rules.get(r.get("ruleId"), {})))[0].split(" ·")[0]] += 1
rule_counts = collections.Counter(r.get("ruleId") for r in results_sorted)
file_counts = collections.Counter(loc_of(r)[0] for r in results_sorted)
artifact_uris = [(a.get("location") or {}).get("uri", "") for a in (run.get("artifacts") or [])]
java_files = sorted(u for u in artifact_uris if u.endswith(".java"))
demo_files = [u for u in java_files if u.startswith("Semgrep-Vulnerability-Demo/")]
app_files = sorted(u for u in java_files if u.startswith("src/main/java/"))
other_java = [u for u in java_files if u not in demo_files and u not in app_files]

CSS = """
:root{color-scheme:light;--surface:#fff;--page:#f7f8fa;--ink:#191919;--ink2:#666;--border:#e2e4e8;--series:#257de0;--soft:#e8f1fc}
@media (prefers-color-scheme:dark){:root:not([data-theme=light]){color-scheme:dark;--surface:#191919;--page:#0b0b0b;--ink:#efefef;--ink2:#9c9c9c;--border:#303030;--series:#338ced;--soft:#1d2f45}}
:root[data-theme=dark]{color-scheme:dark;--surface:#191919;--page:#0b0b0b;--ink:#efefef;--ink2:#9c9c9c;--border:#303030;--series:#338ced;--soft:#1d2f45}
*{box-sizing:border-box}body{margin:0;background:var(--page);color:var(--ink);font:15px/1.55 system-ui,-apple-system,"Segoe UI","Microsoft YaHei",sans-serif}
main{max-width:1240px;margin:0 auto;padding:28px 20px 64px}h1{font-size:25px;margin:0 0 6px;word-break:break-all}h2{font-size:19px;margin:32px 0 12px;border-bottom:2px solid var(--series);padding-bottom:6px}h3{font-size:16px;margin:18px 0 8px}
.sub,.small{color:var(--ink2)}.small{font-size:13px}code,.mono{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:12.5px;word-break:break-all}
.card{background:var(--surface);border:1px solid var(--border);border-radius:10px;padding:16px 18px;margin:14px 0}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:16px 0}.tile{background:var(--surface);border:1px solid var(--border);border-radius:10px;padding:14px}.tile b{display:block;font-size:26px;line-height:1.2}.tile span{color:var(--ink2);font-size:13px}
table{border-collapse:collapse;width:100%;background:var(--surface)}th,td{border:1px solid var(--border);padding:7px 9px;text-align:left;vertical-align:top;font-size:13.5px}th{background:var(--soft)}td.num,th.num{text-align:right;font-variant-numeric:tabular-nums}
.b{display:inline-block;border-radius:20px;padding:1px 9px;font-size:12px;font-weight:600;border:1px solid var(--border);white-space:nowrap}
.critical{background:#dc3c3d;color:#fff;border-color:#dc3c3d}.high{background:#f18a59;color:#3d1c08;border-color:#dd7a45}.medium{background:#fbb315;color:#3d2c00;border-color:#e2a80f}.low{background:var(--soft);color:var(--ink)}.quality{background:var(--page);color:var(--ink2)}
.tag{display:inline-block;border:1px solid var(--border);background:var(--soft);border-radius:20px;padding:0 8px;margin:1px 2px;font-size:12px}
.bar-row{display:grid;grid-template-columns:300px 1fr 52px;gap:10px;align-items:center;margin:5px 0;font-size:13px}.bar-track{background:var(--page);border-radius:4px;height:18px;overflow:hidden;border:1px solid var(--border)}.bar-fill{background:var(--series);height:100%;min-width:2px}
@media(max-width:700px){.bar-row{grid-template-columns:160px 1fr 44px}}
.controls{display:flex;flex-wrap:wrap;gap:10px;align-items:center;margin:12px 0}.controls input[type=search]{flex:1 1 240px}
input,select,button{font:inherit;padding:7px 10px;border:1px solid var(--border);border-radius:7px;background:var(--surface);color:var(--ink)}button{cursor:pointer}button:hover{border-color:var(--series)}
tr.a:hover td{background:var(--soft)}.detail td{background:var(--page)}.detail dl{display:grid;grid-template-columns:150px 1fr;gap:2px 12px;margin:6px 0}.detail dt{color:var(--ink2)}.detail dd{margin:0}
.exp{padding:2px 9px;font-size:12px}pre.snip{background:var(--page);border:1px solid var(--border);border-radius:8px;padding:10px;overflow:auto;font-size:12.5px;margin:8px 0;white-space:pre}
pre.snip .hl{background:#fdecec;color:#8a1f1f;border-radius:3px;padding:0 2px}:root[data-theme=dark] pre.snip .hl{background:#3a1717;color:#f3a3a3}
@media (prefers-color-scheme:dark){:root:not([data-theme=light]) pre.snip .hl{background:#3a1717;color:#f3a3a3}}
.note{border-left:4px solid var(--series);background:var(--soft);border-radius:0 8px 8px 0;padding:10px 14px;margin:12px 0}
pre.raw{background:var(--page);border:1px solid var(--border);border-radius:8px;padding:12px;overflow:auto;font-size:12px;max-height:480px}
.toolbar{display:flex;gap:10px}.toolbar .sp{flex:1}a{color:var(--series)}.kv{display:grid;grid-template-columns:170px 1fr;gap:4px 14px}.kv dt{color:var(--ink2)}.kv dd{margin:0;word-break:break-all}
.flow{margin:8px 0}.flow li{margin:3px 0} .toolbar2{display:flex;gap:8px;flex-wrap:wrap}
@media print{.controls,.noprint{display:none}body{background:#fff}}
"""

def bar(items):
    if not items: return '<p class="sub">无</p>'
    mx = max(v for _, v in items)
    return "\n".join(f'<div class="bar-row" title="{esc(l)}: {n}"><span class="mono">{esc(l)}</span><div class="bar-track"><div class="bar-fill" style="width:{n/mx*100:.1f}%"></div></div><span class="num">{n}</span></div>' for l, n in items)

parts = []
parts.append(f"""<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>CodeQL 报告 — vulnerable-java-app</title><style>{CSS}</style></head><body><main>
<div class="toolbar"><div class="sp"></div><button class="noprint" onclick="document.documentElement.dataset.theme=document.documentElement.dataset.theme==='dark'?'light':'dark'">浅/深主题</button><button class="noprint" onclick="window.print()">打印</button></div>
<h1>CodeQL 扫描报告</h1>
<p class="sub"><a href="{esc(REPO_URL)}" target="_blank" rel="noopener noreferrer">{esc(REPO_URL)}</a> · commit <span class="mono">{esc(COMMIT[:7])}</span> · Java（{len(java_files)} 个源文件：主源码 {len(app_files)} + Demo {len(demo_files)}）</p>
""")

tiles = [("告警总数", len(results)), ("安全告警", len(sec_results)), ("严重 (9.x)", sev_counts.get("严重", 0)), ("高 (7.x)", sev_counts.get("高", 0)), ("质量类", len(qual_results)), ("涉及规则", len(rule_counts))]
parts.append('<div class="tiles">' + "".join(f'<div class="tile"><b>{esc(v)}</b><span>{esc(k)}</span></div>' for k, v in tiles) + "</div>")

hit_files_html = "、".join(f'<span class="mono">{esc(u)}</span>（{file_counts[u]} 条）' for u, _ in file_counts.most_common())
parts.append(f"""<div class="card note"><b>先说结论：</b>共 <b>{len(results)} 条告警</b>，其中安全类 {len(sec_results)} 条（含严重 9.x 共 {sev_counts.get('严重',0)} 条）。该项目本身就是故意写漏洞的教学应用，故命中密集属预期。另有 {len(qual_results)} 条质量类。告警命中 {len(file_counts)} 个文件：{hit_files_html}。</div>""")

parts.append('<h2>扫描元数据</h2><div class="card"><dl class="kv">')
for k, v in [("仓库", REPO_URL), ("Commit", COMMIT),
             ("CodeQL 版本", (driver.get("semanticVersion") or "?") + f"（{esc(driver.get('name') or '')}）"),
             ("查询套件", "codeql/java-queries:codeql-suites/java-security-and-quality.qls"),
             ("语言", "java-kotlin（实际仅 Java，无 Kotlin 源码）"),
             ("扫描文件", f"Java 共 {len(java_files)} 个（主源码 {len(app_files)} + Semgrep-Vulnerability-Demo/ {len(demo_files)}" + (f" + 其它 {len(other_java)}" if other_java else "") + "）：" + "、".join(java_files)),
             ("原始结果", str(SARIF))]:
    parts.append(f"<dt>{esc(k)}</dt><dd class='mono'>{esc(v)}</dd>")
parts.append("</dl></div>")

parts.append('<h2>1. 按规则分布</h2><div class="card">' + bar(rule_counts.most_common()) + "</div>")

parts.append('<h2>2. 按文件分布</h2><div class="card">' + bar(file_counts.most_common()) + '<p class="small">报告由 CI 中的同一脚本生成（SARIF → HTML），源码片段取自当前 checkout，行号与仓库一致。</p></div>')

# detail table
rule_ids = sorted(rule_counts.keys())
parts.append('<h2>3. 告警明细</h2>')
parts.append("""<div class="controls noprint">
<input type="search" id="q" placeholder="搜索规则 / 文件 / 行号 / 消息…" aria-label="搜索告警">
<select id="f-rule" aria-label="按规则筛选"><option value="">全部规则</option>""" + "".join(f"<option>{esc(r)}</option>" for r in rule_ids) + """</select>
<select id="f-cat" aria-label="按类别筛选"><option value="">全部类别</option><option value="security">仅安全</option><option value="quality">仅质量</option></select>
<button id="btn-csv" type="button">导出当前筛选 (CSV)</button><span class="small" id="count"></span></div>""")

parts.append('<div style="overflow-x:auto"><table id="atab"><thead><tr><th></th><th>严重程度</th><th>规则</th><th>位置</th><th>消息</th><th>CWE</th></tr></thead><tbody>')
for res in results_sorted:
    rule = rules.get(res.get("ruleId"), {})
    props = rule.get("properties") or {}
    is_sec = "security" in (props.get("tags") or [])
    lab, cls = severity_label(sev_of(rule))
    uri, reg = loc_of(res)
    line = reg.get("startLine"); col = reg.get("startColumn")
    loc_txt = f"{uri}:{line}" if line else uri
    cwes = cwes_of(rule)
    cwe_html = "".join(f'<span class="tag">{esc(c)}</span>' for c in cwes) or "—"
    search = f"{res.get('ruleId') or ''} {uri} {line or ''} {((res.get('message') or {}).get('text') or '')} {' '.join(cwes)}".lower()
    parts.append(
        f'<tr class="a" data-search="{esc(search)}" data-rule="{esc(res.get("ruleId") or "")}" data-cat="{"security" if is_sec else "quality"}" '
        f'data-csv="{esc(chr(124).join([res.get("ruleId") or "", lab, uri, str(line or ""), (res.get("message") or {}).get("text",""), ",".join(cwes)]))}">'
        f'<td><button type="button" class="exp" aria-label="展开">+</button></td>'
        f'<td><span class="b {esc(cls)}">{esc(lab)}</span></td>'
        f'<td class="mono">{esc(res.get("ruleId"))}<br><span class="small">{esc((rule.get("shortDescription") or {}).get("text") or "")}</span></td>'
        f'<td class="mono"><a href="{esc(gh_link(uri, line))}" target="_blank" rel="noopener noreferrer">{esc(loc_txt)}</a></td>'
        f'<td>{esc((res.get("message") or {}).get("text") or "")}</td><td>{cwe_html}</td></tr>'
    )
    # detail: snippet + flow + help
    lines = get_lines(uri)
    snip = ""
    if lines and line:
        lo = max(1, line - 3); hi = min(len(lines), line + 3)
        buf = []
        for ln in range(lo, hi + 1):
            txt = esc(lines[ln - 1])
            if ln == line:
                txt = f'<span class="hl">{txt}</span>'
            buf.append(f"{ln:4d} | {txt}")
        snip = '<pre class="snip">' + "\n".join(buf) + "</pre>"
    flow = code_flow(res)
    flow_html = ""
    if flow:
        items = "".join(f"<li><span class='mono'>{esc(u)}:{esc(s or '')}</span> — {esc(m)}</li>" for u, s, e, m in flow)
        flow_html = f"<h3>数据流（源 → 汇）</h3><ol class='flow'>{items}</ol>"
    help_txt = (rule.get("help") or {}).get("text") or (rule.get("fullDescription") or {}).get("text") or ""
    parts.append(
        f'<tr class="detail" hidden><td colspan="6"><dl>'
        f"<dt>规则说明</dt><dd>{esc((rule.get('shortDescription') or {}).get('text') or '')}。{esc(help_txt)}</dd>"
        f"<dt>精度 / 标签</dt><dd>precision: {esc(props.get('precision') or '—')} · tags: {esc(', '.join(props.get('tags') or []))}</dd>"
        f"<dt>GitHub 位置</dt><dd><a href='{esc(gh_link(uri, line))}' target='_blank' rel='noopener noreferrer'>{esc(loc_txt)}</a></dd>"
        f"</dl>{snip}{flow_html}</td></tr>"
    )
parts.append("</tbody></table></div>")

raw = SARIF.read_text(encoding="utf-8")
parts.append(f'<h2>4. 原始 SARIF（节选）</h2><div class="card"><details><summary>展开查看原始 SARIF（完整文件 {esc(str(SARIF))}，约 {SARIF.stat().st_size//1024} KB）</summary><pre class="raw">{esc(raw[:90000])}</pre></details></div>')

parts.append(f"""
<p class="small">扫描命令：<span class="mono">codeql database create</span>（明文源码 + <span class="mono">mvn -s .github/ci-settings.xml compile</span>）→ <span class="mono">codeql database analyze ... java-security-and-quality.qls --format=sarif-latest</span> · CodeQL {esc(driver.get('semanticVersion') or '')} · commit {esc(COMMIT[:7])}。</p>
<script>
(function(){{
  var q=document.getElementById('q'),fr=document.getElementById('f-rule'),fc=document.getElementById('f-cat'),cnt=document.getElementById('count');
  var rows=[].slice.call(document.querySelectorAll('tr.a'));
  function apply(){{
    var n=q.value.trim().toLowerCase(),r=fr.value,c=fc.value,k=0;
    rows.forEach(function(x){{
      var ok=true;
      if(n&&x.dataset.search.indexOf(n)===-1)ok=false;
      if(r&&x.dataset.rule!==r)ok=false;
      if(c&&x.dataset.cat!==c)ok=false;
      x.style.display=ok?'':'none';
      var d=x.nextElementSibling; if(d&&d.classList.contains('detail'))d.style.display=(ok&&!d.hidden)?'':'none';
      if(ok)k++;
    }});
    cnt.textContent='显示 '+k+' / '+rows.length+' 条';
  }}
  [q,fr,fc].forEach(function(e){{e.addEventListener('input',apply);e.addEventListener('change',apply);}});
  document.querySelectorAll('tr.a .exp').forEach(function(b){{b.addEventListener('click',function(){{var d=b.closest('tr').nextElementSibling,o=d.hidden;d.hidden=!o;d.style.display=o?'':'none';b.textContent=o?'\\u2212':'+';}});}});
  document.getElementById('btn-csv').addEventListener('click',function(){{
    var lines=[['ruleId','severity','file','line','message','cwe'].join(',')];
    rows.forEach(function(x){{if(x.style.display!=='none')lines.push(x.dataset.csv.split('|').map(function(v){{return '"'+String(v).replace(/"/g,'""')+'"';}}).join(','));}});
    var a=document.createElement('a');a.href=URL.createObjectURL(new Blob(['\\ufeff'+lines.join('\\r\\n')],{{type:'text/csv;charset=utf-8'}}));a.download='codeql-alerts.csv';a.click();URL.revokeObjectURL(a.href);
  }});
  apply();
}})();
</script></body></html>
""")

OUT.write_text("\n".join(parts), encoding="utf-8")
print(f"WROTE {OUT} {OUT.stat().st_size} bytes alerts={len(results)} sec={len(sec_results)} qual={len(qual_results)}")
