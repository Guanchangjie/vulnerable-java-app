# -*- coding: utf-8 -*-
"""把聚合看板注入 Trivy 的 sca-report.html 本身。

效果：打开报告后右下角出现「聚合看板」按钮，点击打开看板；
看板不是预生成的数据，而是每次打开时从当前报告的漏洞表格实时解析、聚合。
用法:
  py -3 inject_trivy_dashboard.py [输入报告.html] [输出.html]
"""
import sys, os, re, stat

DEFAULT_IN = r"C:\Users\Z0428\AppData\Local\Temp\a2a7d11b-001e-44c4-bd00-4e7e90b85e7d_trivy-sca-reports (3).zip.e7d\sca-report.html"
DEFAULT_OUT = r"C:\Users\Z0428\Desktop\sca-report-带聚合看板.html"

IN = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_IN
OUT = sys.argv[2] if len(sys.argv) > 2 else DEFAULT_OUT

MARKER = "<!-- TRIVY-DASHBOARD-INJECTED -->"

CSS = r"""
#trivy-dashboard-launch {
  position: fixed; right: 22px; bottom: 22px; z-index: 2147482999;
  display: inline-flex; align-items: center; gap: 8px;
  padding: 11px 17px; border: 1px solid rgba(255,255,255,.18); border-radius: 999px;
  background: #1f4e78; color: #fff; cursor: pointer;
  font: 600 13px/1 system-ui, -apple-system, "Segoe UI", "Microsoft YaHei", sans-serif;
  box-shadow: 0 8px 28px rgba(0,0,0,.22);
  transition: transform .12s ease, background .15s ease;
}
#trivy-dashboard-launch:hover { background: #256394; transform: translateY(-1px); }
#trivy-dashboard-launch:focus-visible { outline: 3px solid #84b9f3; outline-offset: 3px; }
#trivy-dashboard-launch .tdb-launch-icon { font-size: 15px; line-height: 1; }

#trivy-dashboard-root {
  --tdb-page: #f9f9f9;
  --tdb-surface: #ffffff;
  --tdb-surface-2: #f4f6f8;
  --tdb-text: #191919;
  --tdb-text-2: #666666;
  --tdb-text-3: #8a8a8a;
  --tdb-grid: #e7e7e7;
  --tdb-axis: #c2c2c2;
  --tdb-ring: rgba(11, 11, 11, .10);
  --tdb-shadow: 0 1px 2px rgba(11, 11, 11, .04), 0 8px 24px rgba(11, 11, 11, .05);
  --tdb-accent: #257de0;
  --tdb-critical: #dc3c3d;
  --tdb-high: #f18a59;
  --tdb-medium: #fbb315;
  --tdb-low: #0aac23;
  --tdb-unknown: #9ca3af;
  --tdb-mark: #fff1a8;
  --tdb-hover: #f3f7fd;
  display: none;
  position: fixed; inset: 0; z-index: 2147483000;
  overflow: auto;
  background: var(--tdb-page); color: var(--tdb-text);
  font-family: system-ui, -apple-system, "Segoe UI", "Microsoft YaHei", "PingFang SC", sans-serif;
  font-size: 14px; line-height: 1.55;
  -webkit-font-smoothing: antialiased;
}
#trivy-dashboard-root.tdb-open { display: block; }
#trivy-dashboard-root * { box-sizing: border-box; }
#trivy-dashboard-root button,
#trivy-dashboard-root input,
#trivy-dashboard-root select { font: inherit; color: inherit; }
#trivy-dashboard-root mark { background: var(--tdb-mark); color: inherit; border-radius: 3px; padding: 0 1px; }
#trivy-dashboard-root .tdb-topbar {
  position: sticky; top: 0; z-index: 20;
  display: flex; align-items: center; justify-content: space-between; gap: 16px;
  padding: 12px 28px;
  background: var(--tdb-surface);
  border-bottom: 1px solid var(--tdb-ring);
}
#trivy-dashboard-root .tdb-brand { display: flex; align-items: center; gap: 10px; font-weight: 650; letter-spacing: .01em; }
#trivy-dashboard-root .tdb-brand-mark {
  width: 30px; height: 30px; border-radius: 8px; display: grid; place-items: center;
  background: var(--tdb-accent); color: #fff; font-size: 13px; font-weight: 700;
}
#trivy-dashboard-root .tdb-brand small { color: var(--tdb-text-2); font-weight: 450; }
#trivy-dashboard-root .tdb-actions { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
#trivy-dashboard-root .tdb-btn {
  display: inline-flex; align-items: center; justify-content: center; gap: 7px;
  min-height: 34px; padding: 6px 12px;
  border: 1px solid var(--tdb-ring); border-radius: 8px;
  background: var(--tdb-surface); color: var(--tdb-text);
  cursor: pointer; white-space: nowrap;
}
#trivy-dashboard-root .tdb-btn:hover { background: var(--tdb-hover); border-color: var(--tdb-axis); }
#trivy-dashboard-root .tdb-btn:active { transform: translateY(1px); }
#trivy-dashboard-root .tdb-btn:focus-visible,
#trivy-dashboard-root input:focus-visible,
#trivy-dashboard-root select:focus-visible,
#trivy-dashboard-root tr.tdb-pkg-row:focus-visible { outline: 2px solid var(--tdb-accent); outline-offset: 2px; }
#trivy-dashboard-root .tdb-btn-primary { background: var(--tdb-accent); border-color: var(--tdb-accent); color: #fff; }

#trivy-dashboard-root .tdb-page { max-width: 1280px; margin: 0 auto; padding: 24px 28px 40px; }
#trivy-dashboard-root .tdb-hero { display: flex; align-items: flex-end; justify-content: space-between; gap: 24px; padding: 8px 0 20px; }
#trivy-dashboard-root .tdb-eyebrow { margin: 0 0 6px; color: var(--tdb-accent); font-size: 11px; font-weight: 700; letter-spacing: .16em; text-transform: uppercase; }
#trivy-dashboard-root h1 { margin: 0; font-size: clamp(24px, 3.2vw, 34px); line-height: 1.2; letter-spacing: -.02em; }
#trivy-dashboard-root .tdb-sub { margin: 8px 0 0; color: var(--tdb-text-2); font-size: 12.5px; max-width: 760px; }
#trivy-dashboard-root .tdb-hero-total { text-align: right; flex: none; }
#trivy-dashboard-root .tdb-hero-total .tdb-num { display: block; font-size: clamp(40px, 6vw, 64px); font-weight: 700; line-height: 1; letter-spacing: -.04em; }
#trivy-dashboard-root .tdb-hero-total .tdb-cap { color: var(--tdb-text-2); font-size: 12px; }

#trivy-dashboard-root .tdb-kpis { display: grid; grid-template-columns: repeat(5, minmax(0, 1fr)); gap: 12px; margin-bottom: 16px; }
#trivy-dashboard-root .tdb-kpi {
  background: var(--tdb-surface); border: 1px solid var(--tdb-ring); border-radius: 12px;
  padding: 14px 16px; box-shadow: var(--tdb-shadow); min-width: 0;
  border-top: 3px solid var(--tdb-kpi-color, var(--tdb-accent));
}
#trivy-dashboard-root .tdb-kpi-label { color: var(--tdb-text-2); font-size: 11.5px; display: flex; align-items: center; gap: 6px; }
#trivy-dashboard-root .tdb-kpi-value { margin-top: 4px; font-size: 27px; font-weight: 700; line-height: 1.15; letter-spacing: -.02em; }
#trivy-dashboard-root .tdb-kpi-sub { color: var(--tdb-text-3); font-size: 11px; margin-top: 2px; }
#trivy-dashboard-root .tdb-dot { width: 7px; height: 7px; border-radius: 50%; background: var(--tdb-kpi-color, var(--tdb-accent)); flex: none; display: inline-block; }

#trivy-dashboard-root .tdb-card { background: var(--tdb-surface); border: 1px solid var(--tdb-ring); border-radius: 12px; box-shadow: var(--tdb-shadow); }
#trivy-dashboard-root .tdb-controls { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; padding: 12px; margin-bottom: 16px; }
#trivy-dashboard-root .tdb-search-wrap { position: relative; flex: 1 1 340px; min-width: 220px; }
#trivy-dashboard-root .tdb-search-wrap .tdb-icon { position: absolute; left: 12px; top: 50%; transform: translateY(-50%); color: var(--tdb-text-3); pointer-events: none; }
#trivy-dashboard-root #tdb-q {
  width: 100%; min-height: 38px; padding: 8px 38px 8px 36px;
  border: 1px solid var(--tdb-ring); border-radius: 9px; background: var(--tdb-surface-2);
}
#trivy-dashboard-root .tdb-clear {
  position: absolute; right: 6px; top: 50%; transform: translateY(-50%);
  width: 28px; height: 28px; border: 0; border-radius: 7px; background: transparent;
  color: var(--tdb-text-2); cursor: pointer; display: none;
}
#trivy-dashboard-root .tdb-clear:hover { background: var(--tdb-hover); color: var(--tdb-text); }
#trivy-dashboard-root .tdb-clear.tdb-show { display: grid; place-items: center; }
#trivy-dashboard-root .tdb-control-label { color: var(--tdb-text-2); font-size: 12px; white-space: nowrap; }
#trivy-dashboard-root select {
  min-height: 38px; padding: 7px 30px 7px 10px;
  border: 1px solid var(--tdb-ring); border-radius: 9px; background: var(--tdb-surface);
}
#trivy-dashboard-root .tdb-hint { color: var(--tdb-text-3); font-size: 11.5px; margin-left: auto; }

#trivy-dashboard-root .tdb-grid { display: grid; grid-template-columns: 1fr 1.15fr; gap: 16px; margin-bottom: 16px; }
#trivy-dashboard-root .tdb-card-head { display: flex; align-items: baseline; justify-content: space-between; gap: 12px; padding: 16px 18px 0; }
#trivy-dashboard-root .tdb-card h2 { margin: 0; font-size: 14.5px; letter-spacing: -.01em; }
#trivy-dashboard-root .tdb-card-sub { color: var(--tdb-text-2); font-size: 11.5px; }
#trivy-dashboard-root .tdb-card-body { padding: 14px 18px 18px; }

#trivy-dashboard-root .tdb-sev-bar { display: flex; width: 100%; height: 30px; gap: 2px; border-radius: 4px; }
#trivy-dashboard-root .tdb-seg { min-width: 2px; position: relative; }
#trivy-dashboard-root .tdb-seg:first-child { border-radius: 4px 0 0 4px; }
#trivy-dashboard-root .tdb-seg:last-child { border-radius: 0 4px 4px 0; }
#trivy-dashboard-root .tdb-seg[data-tip]:hover::after {
  content: attr(data-tip); position: absolute; left: 50%; bottom: calc(100% + 8px); transform: translateX(-50%);
  background: var(--tdb-text); color: var(--tdb-surface); padding: 5px 8px; border-radius: 6px;
  font-size: 11px; white-space: nowrap; pointer-events: none; z-index: 30; box-shadow: var(--tdb-shadow);
}
#trivy-dashboard-root .tdb-seg[data-tip]:hover::before {
  content: ""; position: absolute; left: 50%; bottom: calc(100% + 3px); transform: translateX(-50%);
  border: 4px solid transparent; border-top-color: var(--tdb-text); z-index: 30; pointer-events: none;
}
#trivy-dashboard-root .tdb-legend { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px 16px; margin-top: 14px; }
#trivy-dashboard-root .tdb-legend-item { display: grid; grid-template-columns: 10px 1fr auto auto; align-items: center; gap: 8px; font-size: 12px; }
#trivy-dashboard-root .tdb-legend-item .tdb-dot { width: 8px; height: 8px; border-radius: 50%; }
#trivy-dashboard-root .tdb-legend-name em { font-style: normal; color: var(--tdb-text-3); font-size: 10.5px; margin-left: 3px; }
#trivy-dashboard-root .tdb-legend-value { font-weight: 650; font-variant-numeric: tabular-nums; }
#trivy-dashboard-root .tdb-legend-pct { color: var(--tdb-text-2); font-size: 11px; min-width: 44px; text-align: right; font-variant-numeric: tabular-nums; }
#trivy-dashboard-root .tdb-legend-item.tdb-zero { opacity: .45; }

#trivy-dashboard-root .tdb-rank-legend { display: flex; flex-wrap: wrap; gap: 10px 16px; margin-bottom: 12px; color: var(--tdb-text-2); font-size: 11.5px; }
#trivy-dashboard-root .tdb-rank-legend .tdb-item { display: inline-flex; align-items: center; gap: 6px; }
#trivy-dashboard-root .tdb-rank-legend .tdb-swatch { width: 8px; height: 8px; border-radius: 2px; }
#trivy-dashboard-root .tdb-rank-row { display: grid; grid-template-columns: minmax(110px, .9fr) minmax(100px, 1.6fr) 36px; align-items: center; gap: 10px; padding: 5px 0; }
#trivy-dashboard-root .tdb-rank-name { font-size: 11.5px; color: var(--tdb-text-2); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
#trivy-dashboard-root .tdb-rank-track { height: 16px; background: var(--tdb-surface-2); border-radius: 4px; overflow: visible; }
#trivy-dashboard-root .tdb-rank-bar { height: 100%; display: flex; gap: 2px; min-width: 2px; }
#trivy-dashboard-root .tdb-rank-total { text-align: right; font-size: 12px; font-weight: 650; font-variant-numeric: tabular-nums; }

#trivy-dashboard-root .tdb-table-card { overflow: hidden; }
#trivy-dashboard-root .tdb-table-head { display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; padding: 15px 18px; border-bottom: 1px solid var(--tdb-ring); }
#trivy-dashboard-root .tdb-table-title { display: flex; align-items: baseline; gap: 12px; flex-wrap: wrap; }
#trivy-dashboard-root .tdb-status { color: var(--tdb-text-2); font-size: 12px; font-variant-numeric: tabular-nums; }
#trivy-dashboard-root .tdb-table-actions { display: flex; gap: 8px; flex-wrap: wrap; }
#trivy-dashboard-root .tdb-table-wrap { overflow: auto; max-height: 68vh; }
#trivy-dashboard-root table { width: 100%; border: 0; border-collapse: separate; border-spacing: 0; }
#trivy-dashboard-root thead th {
  position: sticky; top: 0; z-index: 2; background: var(--tdb-surface-2); color: var(--tdb-text-2);
  font-size: 11px; font-weight: 600; text-align: left; letter-spacing: .02em;
  padding: 9px 12px; border: 0; border-bottom: 1px solid var(--tdb-ring); white-space: nowrap;
}
#trivy-dashboard-root thead th.tdb-num, #trivy-dashboard-root tbody td.tdb-num { text-align: right; }
#trivy-dashboard-root tbody td { padding: 10px 12px; border: 0; border-bottom: 1px solid var(--tdb-grid); vertical-align: middle; }
#trivy-dashboard-root tbody tr.tdb-pkg-row { cursor: pointer; }
#trivy-dashboard-root tbody tr.tdb-pkg-row:hover td { background: var(--tdb-hover); }
#trivy-dashboard-root tbody tr.tdb-pkg-row.tdb-open td { background: #eef5ff; }
#trivy-dashboard-root[data-theme="dark"] tbody tr.tdb-pkg-row.tdb-open td { background: #223247; }
#trivy-dashboard-root .tdb-pkg-cell { display: flex; align-items: center; gap: 8px; min-width: 240px; }
#trivy-dashboard-root .tdb-caret { color: var(--tdb-text-3); transition: transform .15s ease; font-size: 10px; width: 10px; flex: none; }
#trivy-dashboard-root tr.tdb-open .tdb-caret { transform: rotate(90deg); }
#trivy-dashboard-root .tdb-pkg-name { font-weight: 550; overflow-wrap: anywhere; }
#trivy-dashboard-root .tdb-ver { color: var(--tdb-text-2); font-size: 11.5px; font-variant-numeric: tabular-nums; }
#trivy-dashboard-root .tdb-num { font-variant-numeric: tabular-nums; }
#trivy-dashboard-root .tdb-muted-num { color: var(--tdb-text-3); }
#trivy-dashboard-root .tdb-badge {
  display: inline-flex; align-items: center; gap: 6px;
  padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 600;
  background: var(--tdb-surface-2); border: 1px solid var(--tdb-ring); white-space: nowrap;
}
#trivy-dashboard-root .tdb-badge .tdb-dot { width: 7px; height: 7px; border-radius: 50%; }
#trivy-dashboard-root .tdb-view-btn {
  min-height: 28px; padding: 3px 8px; border: 1px solid var(--tdb-ring); border-radius: 7px;
  background: var(--tdb-surface); color: var(--tdb-text-2); cursor: pointer; white-space: nowrap; font-size: 11.5px;
}
#trivy-dashboard-root .tdb-view-btn:hover { background: var(--tdb-hover); color: var(--tdb-text); }
#trivy-dashboard-root .tdb-detail-row td { padding: 0; border: 0; background: var(--tdb-surface-2); }
#trivy-dashboard-root .tdb-detail-box { padding: 12px 14px 16px; }
#trivy-dashboard-root .tdb-detail-title { display: flex; align-items: baseline; justify-content: space-between; gap: 12px; margin-bottom: 8px; color: var(--tdb-text-2); font-size: 11.5px; }
#trivy-dashboard-root .tdb-detail-title strong { color: var(--tdb-text); font-size: 12px; }
#trivy-dashboard-root .tdb-cve-table { width: 100%; border: 0; border-collapse: collapse; font-size: 12px; }
#trivy-dashboard-root .tdb-cve-table th { position: static; background: transparent; color: var(--tdb-text-3); font-size: 10.5px; padding: 5px 8px; border: 0; border-bottom: 1px solid var(--tdb-ring); }
#trivy-dashboard-root .tdb-cve-table td { padding: 6px 8px; border: 0; border-bottom: 1px solid var(--tdb-grid); background: transparent; }
#trivy-dashboard-root .tdb-cve-table tr:last-child td { border-bottom: 0; }
#trivy-dashboard-root .tdb-cve-table tr.tdb-hit td { background: #fff7c9; }
#trivy-dashboard-root[data-theme="dark"] .tdb-cve-table tr.tdb-hit td { background: #4a4218; }
#trivy-dashboard-root .tdb-cve-id { font-family: ui-monospace, SFMono-Regular, Consolas, "Liberation Mono", monospace; font-size: 11.5px; }
#trivy-dashboard-root .tdb-cve-table .tdb-badge { padding: 1px 7px; font-size: 10.5px; }
#trivy-dashboard-root .tdb-empty { padding: 34px 18px; text-align: center; color: var(--tdb-text-2); }
#trivy-dashboard-root .tdb-empty strong { display: block; color: var(--tdb-text); margin-bottom: 4px; }
#trivy-dashboard-root .tdb-footer { max-width: 1280px; margin: 0 auto; padding: 0 28px 30px; color: var(--tdb-text-3); font-size: 11.5px; }

#trivy-dashboard-root[data-theme="dark"] {
  --tdb-page: #0b0b0b; --tdb-surface: #191919; --tdb-surface-2: #202020;
  --tdb-text: #efefef; --tdb-text-2: #9c9c9c; --tdb-text-3: #7d7d7d;
  --tdb-grid: #303030; --tdb-axis: #474747; --tdb-ring: rgba(255,255,255,.10);
  --tdb-shadow: 0 1px 2px rgba(0,0,0,.35), 0 10px 28px rgba(0,0,0,.30);
  --tdb-accent: #338ced; --tdb-mark: #5a4d12; --tdb-hover: #232323;
}
@media (prefers-color-scheme: dark) {
  #trivy-dashboard-root:not([data-theme="light"]) {
    --tdb-page: #0b0b0b; --tdb-surface: #191919; --tdb-surface-2: #202020;
    --tdb-text: #efefef; --tdb-text-2: #9c9c9c; --tdb-text-3: #7d7d7d;
    --tdb-grid: #303030; --tdb-axis: #474747; --tdb-ring: rgba(255,255,255,.10);
    --tdb-shadow: 0 1px 2px rgba(0,0,0,.35), 0 10px 28px rgba(0,0,0,.30);
    --tdb-accent: #338ced; --tdb-mark: #5a4d12; --tdb-hover: #232323;
  }
}
@media (max-width: 900px) {
  #trivy-dashboard-root .tdb-kpis { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  #trivy-dashboard-root .tdb-grid { grid-template-columns: 1fr; }
  #trivy-dashboard-root .tdb-hero { align-items: flex-start; }
  #trivy-dashboard-root .tdb-hero-total { text-align: left; }
  #trivy-dashboard-root .tdb-legend { grid-template-columns: 1fr; }
  #trivy-dashboard-root .tdb-hint { display: none; }
}
@media (max-width: 560px) {
  #trivy-dashboard-root .tdb-topbar { padding: 10px 14px; }
  #trivy-dashboard-root .tdb-page { padding: 18px 14px 30px; }
  #trivy-dashboard-root .tdb-footer { padding: 0 14px 24px; }
  #trivy-dashboard-root .tdb-kpis { gap: 8px; }
  #trivy-dashboard-root .tdb-kpi { padding: 12px; }
  #trivy-dashboard-root .tdb-kpi-value { font-size: 23px; }
  #trivy-dashboard-root .tdb-rank-row { grid-template-columns: minmax(84px, 1fr) minmax(80px, 1.4fr) 30px; gap: 7px; }
}
@media print {
  #trivy-dashboard-launch { display: none !important; }
}
"""

HTML = r"""
<button id="trivy-dashboard-launch" type="button" title="从当前报告实时聚合，打开看板">
  <span class="tdb-launch-icon">▦</span> 聚合看板
</button>

<div id="trivy-dashboard-root" role="dialog" aria-modal="true" aria-label="Trivy 依赖漏洞聚合看板">
  <div class="tdb-topbar">
    <div class="tdb-brand">
      <span class="tdb-brand-mark">T</span>
      <span>Trivy 依赖漏洞看板 <small>· 从当前报告实时聚合</small></span>
    </div>
    <div class="tdb-actions">
      <button class="tdb-btn" id="tdb-theme" type="button" title="切换浅色/深色主题">◐ 主题</button>
      <button class="tdb-btn" id="tdb-export-pkg" type="button">导出包统计 CSV</button>
      <button class="tdb-btn tdb-btn-primary" id="tdb-export-cve" type="button">导出 CVE 明细 CSV</button>
      <button class="tdb-btn" id="tdb-close" type="button">← 返回报告</button>
    </div>
  </div>

  <main class="tdb-page">
    <section class="tdb-hero">
      <div>
        <p class="tdb-eyebrow">Trivy SCA · Dependency Vulnerability Dashboard</p>
        <h1>依赖漏洞聚合看板</h1>
        <p class="tdb-sub">数据源：当前 Trivy 报告的漏洞表格（实时解析）<br>生成时间：<span id="tdb-generated">—</span>　·　一份报告看总量、看包、看 CVE；支持按包名或 CVE 检索。</p>
      </div>
      <div class="tdb-hero-total">
        <span class="tdb-num" id="tdb-hero-total">0</span>
        <span class="tdb-cap">个漏洞 · <span id="tdb-hero-pkgs">0</span> 个包</span>
      </div>
    </section>

    <section class="tdb-kpis" aria-label="关键指标">
      <div class="tdb-kpi" style="--tdb-kpi-color: var(--tdb-accent)">
        <div class="tdb-kpi-label">涉及依赖包</div>
        <div class="tdb-kpi-value" id="tdb-kpi-pkgs">0</div>
        <div class="tdb-kpi-sub">去重后的包数量</div>
      </div>
      <div class="tdb-kpi" style="--tdb-kpi-color: var(--tdb-critical)">
        <div class="tdb-kpi-label"><span class="tdb-dot"></span>CRITICAL 严重</div>
        <div class="tdb-kpi-value" id="tdb-kpi-crit">0</div>
        <div class="tdb-kpi-sub" id="tdb-kpi-crit-sub">占 0.0%</div>
      </div>
      <div class="tdb-kpi" style="--tdb-kpi-color: var(--tdb-high)">
        <div class="tdb-kpi-label"><span class="tdb-dot"></span>HIGH 高</div>
        <div class="tdb-kpi-value" id="tdb-kpi-high">0</div>
        <div class="tdb-kpi-sub" id="tdb-kpi-high-sub">占 0.0%</div>
      </div>
      <div class="tdb-kpi" style="--tdb-kpi-color: var(--tdb-medium)">
        <div class="tdb-kpi-label"><span class="tdb-dot"></span>MEDIUM 中</div>
        <div class="tdb-kpi-value" id="tdb-kpi-med">0</div>
        <div class="tdb-kpi-sub" id="tdb-kpi-med-sub">占 0.0%</div>
      </div>
      <div class="tdb-kpi" style="--tdb-kpi-color: var(--tdb-low)">
        <div class="tdb-kpi-label"><span class="tdb-dot"></span>LOW 低</div>
        <div class="tdb-kpi-value" id="tdb-kpi-low">0</div>
        <div class="tdb-kpi-sub" id="tdb-kpi-low-sub">占 0.0%</div>
      </div>
    </section>

    <section class="tdb-controls tdb-card" aria-label="筛选与排序">
      <div class="tdb-search-wrap">
        <span class="tdb-icon">⌕</span>
        <input id="tdb-q" type="search" list="tdb-pkg-list" autocomplete="off" spellcheck="false"
               placeholder="搜索包名或 CVE，例如 jackson、spring、log4j、CVE-2021-44228">
        <datalist id="tdb-pkg-list"></datalist>
        <button class="tdb-clear" id="tdb-clear" type="button" title="清空搜索" aria-label="清空搜索">×</button>
      </div>
      <label class="tdb-control-label" for="tdb-sort">排序</label>
      <select id="tdb-sort">
        <option value="total-desc">漏洞数从多到少</option>
        <option value="critical-desc">CRITICAL 从多到少</option>
        <option value="high-desc">HIGH 从多到少</option>
        <option value="name-asc">包名 A → Z</option>
        <option value="max-sev">最高级别优先</option>
      </select>
      <button class="tdb-btn" id="tdb-reset" type="button">重置</button>
      <span class="tdb-hint">点击表格行可展开该包的 CVE 明细</span>
    </section>

    <section class="tdb-grid">
      <div class="tdb-card">
        <div class="tdb-card-head">
          <h2>严重级别分布</h2>
          <span class="tdb-card-sub" id="tdb-sev-sub">全部 0 个漏洞</span>
        </div>
        <div class="tdb-card-body">
          <div class="tdb-sev-bar" id="tdb-sev-bar" role="img" aria-label="严重级别分布"></div>
          <div class="tdb-legend" id="tdb-sev-legend"></div>
        </div>
      </div>

      <div class="tdb-card">
        <div class="tdb-card-head">
          <h2>漏洞最多的依赖包</h2>
          <span class="tdb-card-sub">Top 10 · 按 CVE 数排序</span>
        </div>
        <div class="tdb-card-body">
          <div class="tdb-rank-legend" aria-hidden="true">
            <span class="tdb-item"><span class="tdb-swatch" style="background:var(--tdb-critical)"></span>严重</span>
            <span class="tdb-item"><span class="tdb-swatch" style="background:var(--tdb-high)"></span>高</span>
            <span class="tdb-item"><span class="tdb-swatch" style="background:var(--tdb-medium)"></span>中</span>
            <span class="tdb-item"><span class="tdb-swatch" style="background:var(--tdb-low)"></span>低</span>
          </div>
          <div id="tdb-top-chart"></div>
        </div>
      </div>
    </section>

    <section class="tdb-card tdb-table-card">
      <div class="tdb-table-head">
        <div class="tdb-table-title">
          <h2>依赖包明细</h2>
          <span class="tdb-status" id="tdb-status" aria-live="polite">显示 0 / 0 个包 · 0 / 0 个漏洞</span>
        </div>
        <div class="tdb-table-actions">
          <button class="tdb-btn" id="tdb-expand-all" type="button">展开全部</button>
          <button class="tdb-btn" id="tdb-collapse-all" type="button">收起全部</button>
        </div>
      </div>
      <div class="tdb-table-wrap">
        <table id="tdb-pkg-table">
          <thead>
            <tr>
              <th>依赖包</th>
              <th>安装版本</th>
              <th class="tdb-num">漏洞数</th>
              <th class="tdb-num">CRITICAL</th>
              <th class="tdb-num">HIGH</th>
              <th class="tdb-num">MEDIUM</th>
              <th class="tdb-num">LOW</th>
              <th>最高级别</th>
              <th>详情</th>
            </tr>
          </thead>
          <tbody id="tdb-tbody"></tbody>
        </table>
        <div class="tdb-empty" id="tdb-empty" hidden>
          <strong>没有匹配的依赖包</strong>
          试试包名片段（如 jackson、spring）或 CVE 编号。
        </div>
      </div>
    </section>
  </main>
  <footer class="tdb-footer">
    口径：Trivy 报告中一行对应一个 CVE；同一“包 + CVE”只计一次。严重级别沿用 Trivy 原始分级（CRITICAL / HIGH / MEDIUM / LOW / UNKNOWN）。
    看板数据在打开时从本报告表格实时解析，不读取外部文件。
  </footer>
</div>
"""

JS = r"""
(function () {
  "use strict";
  const root = document.getElementById("trivy-dashboard-root");
  if (!root) return;
  const launch = document.getElementById("trivy-dashboard-launch");
  const SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"];
  const SEV_LABEL = { CRITICAL: "严重", HIGH: "高", MEDIUM: "中", LOW: "低", UNKNOWN: "未知" };
  const SEV_COLOR = {
    CRITICAL: "var(--tdb-critical)", HIGH: "var(--tdb-high)",
    MEDIUM: "var(--tdb-medium)", LOW: "var(--tdb-low)", UNKNOWN: "var(--tdb-unknown)"
  };
  const SEV_RANK = Object.fromEntries(SEV_ORDER.map((s, i) => [s, i]));
  const $ = (sel) => root.querySelector(sel);
  const $$ = (sel) => Array.from(root.querySelectorAll(sel));
  const STATE = { q: "", sort: "total-desc", expanded: new Set() };
  let DATA = null;

  const norm = (s) => (s || "").toLowerCase();
  const pct = (n, d) => d ? (n / d * 100).toFixed(1) : "0.0";
  function esc(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
    }[c]));
  }
  function highlight(text, q) {
    const t = String(text == null ? "" : text);
    if (!q) return esc(t);
    const i = t.toLowerCase().indexOf(q);
    if (i < 0) return esc(t);
    return esc(t.slice(0, i)) + "<mark>" + esc(t.slice(i, i + q.length)) + "</mark>" + esc(t.slice(i + q.length));
  }
  function badge(sev) {
    return `<span class="tdb-badge"><span class="tdb-dot" style="background:${SEV_COLOR[sev] || SEV_COLOR.UNKNOWN}"></span>${esc(SEV_LABEL[sev] || sev)}</span>`;
  }

  function parseReport() {
    const rows = Array.from(document.querySelectorAll("tr[class^='severity-']"));
    const seen = new Set();
    const map = new Map();
    rows.forEach((tr) => {
      const pkg = (tr.querySelector(".pkg-name") || {}).textContent;
      const cve = (tr.children[1] || {}).textContent;
      if (!pkg || !cve) return;
      const p = pkg.trim();
      const c = cve.trim();
      if (!p || !c) return;
      const key = p + "|" + c;
      if (seen.has(key)) return;
      seen.add(key);
      const rawSev = ((tr.querySelector(".severity") || {}).textContent || "UNKNOWN").trim().toUpperCase();
      const sev = SEV_ORDER.includes(rawSev) ? rawSev : "UNKNOWN";
      const installed = ((tr.querySelector(".pkg-version") || {}).textContent || "-").trim() || "-";
      const fixed = ((tr.children[4] || {}).textContent || "-").trim() || "-";
      let item = map.get(p);
      if (!item) {
        item = { name: p, installedVersions: new Set(), cves: [], counts: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0 } };
        map.set(p, item);
      }
      item.installedVersions.add(installed);
      item.cves.push({ id: c, severity: sev, installed, fixed });
      item.counts[sev]++;
    });
    const packages = Array.from(map.values()).map((p) => {
      p.installed = Array.from(p.installedVersions).filter(Boolean).sort().join(" / ") || "-";
      delete p.installedVersions;
      p.total = Object.values(p.counts).reduce((a, b) => a + b, 0);
      p.maxSeverity = SEV_ORDER.find((s) => p.counts[s] > 0) || "UNKNOWN";
      p.cves.sort((a, b) => (SEV_RANK[a.severity] - SEV_RANK[b.severity]) || a.id.localeCompare(b.id));
      return p;
    }).sort((a, b) => (b.total - a.total) || a.name.localeCompare(b.name));
    const counts = Object.fromEntries(SEV_ORDER.map((s) => [s, 0]));
    packages.forEach((p) => SEV_ORDER.forEach((s) => { counts[s] += p.counts[s]; }));
    return { packages, counts, total: packages.reduce((n, p) => n + p.total, 0) };
  }

  function scoped() {
    const q = norm(STATE.q.trim());
    const list = DATA.packages.filter((p) => {
      if (!q) return true;
      if (norm(p.name).includes(q)) return true;
      return p.cves.some((c) => norm(c.id).includes(q));
    });
    const cveHits = q ? list.reduce((n, p) => n + p.cves.filter((c) => norm(c.id).includes(q)).length, 0) : 0;
    return { list, q, cveHits };
  }
  function sorted(list) {
    const arr = list.slice();
    switch (STATE.sort) {
      case "name-asc": arr.sort((a, b) => a.name.localeCompare(b.name)); break;
      case "critical-desc": arr.sort((a, b) => (b.counts.CRITICAL - a.counts.CRITICAL) || (b.total - a.total) || a.name.localeCompare(b.name)); break;
      case "high-desc": arr.sort((a, b) => (b.counts.HIGH - a.counts.HIGH) || (b.total - a.total) || a.name.localeCompare(b.name)); break;
      case "max-sev": arr.sort((a, b) => (SEV_RANK[a.maxSeverity] - SEV_RANK[b.maxSeverity]) || (b.total - a.total) || a.name.localeCompare(b.name)); break;
      default: arr.sort((a, b) => (b.total - a.total) || a.name.localeCompare(b.name));
    }
    return arr;
  }
  function countsOf(list) {
    const c = Object.fromEntries(SEV_ORDER.map((s) => [s, 0]));
    list.forEach((p) => SEV_ORDER.forEach((s) => { c[s] += p.counts[s] || 0; }));
    return c;
  }

  function renderKpis(list, counts, total) {
    $("#tdb-hero-total").textContent = total;
    $("#tdb-hero-pkgs").textContent = list.length;
    $("#tdb-kpi-pkgs").textContent = list.length;
    $("#tdb-kpi-crit").textContent = counts.CRITICAL;
    $("#tdb-kpi-high").textContent = counts.HIGH;
    $("#tdb-kpi-med").textContent = counts.MEDIUM;
    $("#tdb-kpi-low").textContent = counts.LOW;
    $("#tdb-kpi-crit-sub").textContent = "占 " + pct(counts.CRITICAL, total) + "%";
    $("#tdb-kpi-high-sub").textContent = "占 " + pct(counts.HIGH, total) + "%";
    $("#tdb-kpi-med-sub").textContent = "占 " + pct(counts.MEDIUM, total) + "%";
    $("#tdb-kpi-low-sub").textContent = "占 " + pct(counts.LOW, total) + "%";
  }
  function renderSeverity(counts, total) {
    $("#tdb-sev-bar").innerHTML = SEV_ORDER.map((s) => {
      const n = counts[s] || 0;
      if (!n) return "";
      return `<span class="tdb-seg" style="flex:${n} 1 0;background:${SEV_COLOR[s]}" data-tip="${esc(SEV_LABEL[s])}（${s}） ${n} 个 · ${pct(n, total)}%"></span>`;
    }).join("");
    $("#tdb-sev-bar").setAttribute("aria-label", "严重级别分布：" + SEV_ORDER.map((s) => `${SEV_LABEL[s]} ${counts[s] || 0}`).join("，"));
    $("#tdb-sev-legend").innerHTML = SEV_ORDER.map((s) => {
      const n = counts[s] || 0;
      return `<div class="tdb-legend-item${n ? "" : " tdb-zero"}">
        <span class="tdb-dot" style="background:${SEV_COLOR[s]}"></span>
        <span class="tdb-legend-name">${esc(SEV_LABEL[s])} <em>${s}</em></span>
        <span class="tdb-legend-value">${n}</span>
        <span class="tdb-legend-pct">${pct(n, total)}%</span>
      </div>`;
    }).join("");
    $("#tdb-sev-sub").textContent = STATE.q.trim() ? `筛选结果 · ${total} 个漏洞` : `全部 ${total} 个漏洞`;
  }
  function renderTop(list) {
    const top = list.slice().sort((a, b) => (b.total - a.total) || a.name.localeCompare(b.name)).slice(0, 10);
    const max = Math.max.apply(null, top.map((p) => p.total).concat([1]));
    $("#tdb-top-chart").innerHTML = top.length ? top.map((p) => {
      const segs = SEV_ORDER.map((s) => {
        const n = p.counts[s] || 0;
        if (!n) return "";
        return `<span class="tdb-seg" style="flex:${n} 1 0;background:${SEV_COLOR[s]}" data-tip="${esc(p.name)} · ${esc(SEV_LABEL[s])} ${n}"></span>`;
      }).join("");
      return `<div class="tdb-rank-row">
        <div class="tdb-rank-name" title="${esc(p.name)}">${esc(p.name)}</div>
        <div class="tdb-rank-track"><div class="tdb-rank-bar" style="width:${p.total / max * 100}%">${segs}</div></div>
        <div class="tdb-rank-total">${p.total}</div>
      </div>`;
    }).join("") : `<div class="tdb-empty" style="padding:18px 0">没有匹配的依赖包</div>`;
  }
  function detailHtml(p, q) {
    const qq = norm(q);
    const nameHit = qq && norm(p.name).includes(qq);
    const show = (!qq || nameHit) ? p.cves : p.cves.filter((c) => norm(c.id).includes(qq));
    const rows = (show.length ? show : p.cves).map((c) => {
      const hit = qq && norm(c.id).includes(qq) && !nameHit;
      return `<tr${hit ? ' class="tdb-hit"' : ""}>
        <td class="tdb-cve-id">${highlight(c.id, qq)}</td>
        <td>${badge(c.severity)}</td>
        <td class="tdb-num">${esc(c.installed || "-")}</td>
        <td class="tdb-num">${esc(c.fixed || "-")}</td>
      </tr>`;
    }).join("");
    return `<div class="tdb-detail-box">
      <div class="tdb-detail-title"><span><strong>${esc(p.name)}</strong> · 安装版本 ${esc(p.installed)} · 共 ${p.total} 个漏洞</span>
        <span>${qq && !nameHit ? `当前搜索命中 ${show.length} 条` : "该包的全部 CVE"}</span></div>
      <table class="tdb-cve-table">
        <thead><tr><th>CVE</th><th>级别</th><th>安装版本</th><th>修复版本</th></tr></thead>
        <tbody>${rows}</tbody>
      </table>
    </div>`;
  }
  function renderTable(list, q) {
    const tbody = $("#tdb-tbody");
    if (!list.length) {
      tbody.innerHTML = "";
      $("#tdb-empty").hidden = false;
      return;
    }
    $("#tdb-empty").hidden = true;
    if (q && !list.some((p) => norm(p.name).includes(q))) {
      list.forEach((p) => {
        if (p.cves.some((c) => norm(c.id).includes(q))) STATE.expanded.add(p.name);
      });
    }
    tbody.innerHTML = list.map((p) => {
      const open = STATE.expanded.has(p.name);
      const nameHit = !q || norm(p.name).includes(q);
      const cveHits = q ? p.cves.filter((c) => norm(c.id).includes(q)).length : 0;
      const num = (n, cls) => `<td class="tdb-num ${cls || ""}">${n}</td>`;
      return `<tr class="tdb-pkg-row${open ? " tdb-open" : ""}" data-pkg="${esc(p.name)}" tabindex="0" role="button" aria-expanded="${open}">
        <td><div class="tdb-pkg-cell"><span class="tdb-caret">▶</span><span class="tdb-pkg-name">${highlight(p.name, q)}</span>${q && !nameHit && cveHits ? `<span class="tdb-badge" style="font-size:10px">CVE 命中 ${cveHits}</span>` : ""}</div></td>
        <td class="tdb-ver">${esc(p.installed)}</td>
        ${num(p.total)}
        ${num(p.counts.CRITICAL, p.counts.CRITICAL ? "" : "tdb-muted-num")}
        ${num(p.counts.HIGH, p.counts.HIGH ? "" : "tdb-muted-num")}
        ${num(p.counts.MEDIUM, p.counts.MEDIUM ? "" : "tdb-muted-num")}
        ${num(p.counts.LOW, p.counts.LOW ? "" : "tdb-muted-num")}
        <td>${badge(p.maxSeverity)}</td>
        <td><button class="tdb-view-btn" type="button" tabindex="-1">${open ? "收起" : "查看 " + p.total}</button></td>
      </tr>
      <tr class="tdb-detail-row"${open ? "" : " hidden"}><td colspan="9">${open ? detailHtml(p, q) : ""}</td></tr>`;
    }).join("");
  }
  function render() {
    const s = scoped();
    const ordered = sorted(s.list);
    const counts = countsOf(s.list);
    const total = Object.values(counts).reduce((a, b) => a + b, 0);
    renderKpis(s.list, counts, total);
    renderSeverity(counts, total);
    renderTop(s.list);
    renderTable(ordered, s.q);
    const base = `显示 ${s.list.length} / ${DATA.packages.length} 个包 · ${total} / ${DATA.total} 个漏洞`;
    $("#tdb-status").textContent = s.q ? `${base} · CVE 命中 ${s.cveHits} 条` : base;
    $("#tdb-clear").classList.toggle("tdb-show", !!s.q);
  }
  function togglePkg(name) {
    if (STATE.expanded.has(name)) STATE.expanded.delete(name);
    else STATE.expanded.add(name);
    render();
  }
  function csvCell(v) {
    const s = String(v == null ? "" : v);
    return /[",\r\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
  }
  function downloadCsv(filename, rows) {
    const csv = "\ufeff" + rows.map((r) => r.map(csvCell).join(",")).join("\r\n");
    const blob = new Blob([csv], { type: "text/csv;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url; a.download = filename;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
  function exportPackages() {
    const rows = [["依赖包", "安装版本", "漏洞数", "CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN", "最高级别"]];
    sorted(scoped().list).forEach((p) => rows.push([p.name, p.installed, p.total, p.counts.CRITICAL, p.counts.HIGH, p.counts.MEDIUM, p.counts.LOW, p.counts.UNKNOWN, p.maxSeverity]));
    downloadCsv("trivy-packages.csv", rows);
  }
  function exportCves() {
    const rows = [["依赖包", "安装版本", "CVE", "级别", "修复版本"]];
    sorted(scoped().list).forEach((p) => p.cves.forEach((c) => rows.push([p.name, c.installed, c.id, c.severity, c.fixed])));
    downloadCsv("trivy-cves.csv", rows);
  }

  function open() {
    DATA = parseReport();
    $("#tdb-generated").textContent = new Date().toLocaleString();
    STATE.q = ""; STATE.sort = "total-desc"; STATE.expanded.clear();
    $("#tdb-q").value = ""; $("#tdb-sort").value = "total-desc";
    $("#tdb-pkg-list").innerHTML = DATA.packages.map((p) => `<option value="${esc(p.name)}"></option>`).join("");
    render();
    root.classList.add("tdb-open");
    document.body.style.overflow = "hidden";
    try { history.replaceState(null, "", "#trivy-dashboard"); } catch (e) {}
    setTimeout(() => { try { $("#tdb-q").focus(); } catch (e) {} }, 50);
  }
  function close() {
    root.classList.remove("tdb-open");
    document.body.style.overflow = "";
    try { history.replaceState(null, "", location.pathname + location.search); } catch (e) {}
  }

  launch.addEventListener("click", open);
  $("#tdb-close").addEventListener("click", close);
  $("#tdb-q").addEventListener("input", (e) => { STATE.q = e.target.value; render(); });
  $("#tdb-q").addEventListener("keydown", (e) => { if (e.key === "Escape") { e.target.value = ""; STATE.q = ""; render(); } });
  $("#tdb-sort").addEventListener("change", (e) => { STATE.sort = e.target.value; render(); });
  $("#tdb-clear").addEventListener("click", () => { $("#tdb-q").value = ""; STATE.q = ""; $("#tdb-q").focus(); render(); });
  $("#tdb-reset").addEventListener("click", () => { $("#tdb-q").value = ""; STATE.q = ""; STATE.sort = "total-desc"; $("#tdb-sort").value = "total-desc"; STATE.expanded.clear(); render(); });
  $("#tdb-expand-all").addEventListener("click", () => { scoped().list.forEach((p) => STATE.expanded.add(p.name)); render(); });
  $("#tdb-collapse-all").addEventListener("click", () => { STATE.expanded.clear(); render(); });
  $("#tdb-export-pkg").addEventListener("click", exportPackages);
  $("#tdb-export-cve").addEventListener("click", exportCves);
  $("#tdb-tbody").addEventListener("click", (e) => {
    const row = e.target.closest("tr.tdb-pkg-row");
    if (row) togglePkg(row.dataset.pkg);
  });
  $("#tdb-tbody").addEventListener("keydown", (e) => {
    if (e.key !== "Enter" && e.key !== " ") return;
    const row = e.target.closest("tr.tdb-pkg-row");
    if (row) { e.preventDefault(); togglePkg(row.dataset.pkg); }
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && root.classList.contains("tdb-open")) close();
  });

  const saved = localStorage.getItem("trivy-dashboard-inline-theme");
  if (saved) root.dataset.theme = saved;
  $("#tdb-theme").addEventListener("click", () => {
    const isDark = root.dataset.theme ? root.dataset.theme === "dark" : matchMedia("(prefers-color-scheme: dark)").matches;
    root.dataset.theme = isDark ? "light" : "dark";
    localStorage.setItem("trivy-dashboard-inline-theme", root.dataset.theme);
  });

  if (location.hash === "#trivy-dashboard") open();
})();
"""

INJECTION = (
    MARKER + "\n"
    + '<style id="trivy-dashboard-style">' + CSS + "</style>\n"
    + HTML + "\n"
    + '<script id="trivy-dashboard-script">' + JS + "</script>\n"
)

with open(IN, encoding="utf-8", errors="ignore") as f:
    src = f.read()
if MARKER in src:
    raise SystemExit("该报告已经注入过看板，未重复写入。")

if "</body>" in src.lower():
    idx = src.lower().rfind("</body>")
    out = src[:idx] + INJECTION + src[idx:]
else:
    out = src + INJECTION

if os.path.exists(OUT):
    try:
        os.chmod(OUT, stat.S_IWRITE | stat.S_IREAD)
    except OSError:
        pass

with open(OUT, "w", encoding="utf-8") as f:
    f.write(out)

print("saved:", OUT)
print("detected vulnerability rows:", len(re.findall(r'<tr class="severity-', src)))
print("input bytes:", len(src.encode("utf-8")), "output bytes:", len(out.encode("utf-8")))
