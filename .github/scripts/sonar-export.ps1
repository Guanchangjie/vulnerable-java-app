param(
    [Parameter(Mandatory = $true)][string]$ProjectKey,
    [string]$OutputPath = 'sonar-report.html'
)

$ErrorActionPreference = 'Stop'

$server = if ([string]::IsNullOrWhiteSpace($env:SONAR_HOST_URL)) { 'http://localhost:9000' } else { $env:SONAR_HOST_URL.TrimEnd('/') }
$token = $env:SONAR_TOKEN
if ([string]::IsNullOrWhiteSpace($token)) {
    throw '未找到 SONAR_TOKEN，无法调用 SonarQube API。'
}

$headers = @{ Authorization = "Bearer $token" }
$key = [uri]::EscapeDataString($ProjectKey)

function Invoke-SonarApi {
    param([string]$Path)
    Invoke-RestMethod -Uri ($server + $Path) -Headers $headers -Method Get -TimeoutSec 60
}

function ConvertTo-HtmlText {
    param([AllowNull()]$Value)
    if ($null -eq $Value) { return '' }
    return [System.Net.WebUtility]::HtmlEncode([string]$Value)
}

function Get-RatingLetter {
    param([AllowNull()]$Value)
    if ([string]::IsNullOrWhiteSpace([string]$Value)) { return '-' }
    switch ([int][math]::Round([double]$Value)) {
        1 { 'A' }
        2 { 'B' }
        3 { 'C' }
        4 { 'D' }
        5 { 'E' }
        default { '-' }
    }
}

Write-Host "读取 SonarQube 数据: $server (项目 $ProjectKey)"

# ---------- 未解决问题 ----------
$issues = New-Object System.Collections.ArrayList
$page = 1
$pageSize = 500
$total = 0
do {
    $resp = Invoke-SonarApi "/api/issues/search?componentKeys=$key&resolved=false&ps=$pageSize&p=$page"
    if ($null -eq $resp.issues) { break }
    $batch = @($resp.issues)
    if ($batch.Count -eq 0) { break }
    [void]$issues.AddRange($batch)
    $total = [int]$resp.total
    $page++
} while ($issues.Count -lt $total -and $page -le 100)

# ---------- 安全热点 ----------
$hotspots = @()
try {
    $hotspotList = New-Object System.Collections.ArrayList
    $page = 1
    $hotspotTotal = 0
    do {
        $resp = Invoke-SonarApi "/api/security_hotspots?projectKey=$key&ps=$pageSize&p=$page"
        if ($null -eq $resp.hotspots) { break }
        $batch = @($resp.hotspots)
        if ($batch.Count -eq 0) { break }
        [void]$hotspotList.AddRange($batch)
        $hotspotTotal = [int]$resp.total
        $page++
    } while ($hotspotList.Count -lt $hotspotTotal -and $page -le 100)
    $hotspots = @($hotspotList)
} catch {
    Write-Warning "安全热点读取失败: $($_.Exception.Message)"
}

# ---------- 度量 ----------
$metricKeys = 'bugs,vulnerabilities,code_smells,coverage,duplicated_lines_density,security_hotspots,ncloc,security_rating,reliability_rating,sqale_rating'
$measures = @{}
try {
    $measureResp = Invoke-SonarApi "/api/measures/component?component=$key&metricKeys=$metricKeys"
    if ($null -ne $measureResp.component.measures) {
        foreach ($item in @($measureResp.component.measures)) {
            $measures[$item.metric] = $item.value
        }
    }
} catch {
    Write-Warning "度量读取失败: $($_.Exception.Message)"
}

# ---------- 质量门禁 ----------
$gateStatus = 'NONE'
try {
    $gate = Invoke-SonarApi "/api/qualitygates/project_status?projectKey=$key"
    $gateStatus = [string]$gate.projectStatus.status
} catch {
    Write-Warning "质量门禁读取失败: $($_.Exception.Message)"
}

# ---------- 汇总 ----------
$sevText = @{ 'BLOCKER' = '阻断'; 'CRITICAL' = '严重'; 'MAJOR' = '主要'; 'MINOR' = '次要'; 'INFO' = '提示' }
$sevRank = @{ 'BLOCKER' = 1; 'CRITICAL' = 2; 'MAJOR' = 3; 'MINOR' = 4; 'INFO' = 5 }
$sevColor = @{ 'BLOCKER' = '#7f1d1d'; 'CRITICAL' = '#dc2626'; 'MAJOR' = '#d97706'; 'MINOR' = '#2563eb'; 'INFO' = '#6b7280' }
$typeText = @{ 'VULNERABILITY' = '漏洞'; 'BUG' = 'Bug'; 'CODE_SMELL' = '代码异味'; 'SECURITY_HOTSPOT' = '安全热点' }

function Get-MeasureValue {
    param([string]$Name, [string]$Fallback = '-')
    if ($measures.ContainsKey($Name) -and -not [string]::IsNullOrWhiteSpace([string]$measures[$Name])) {
        return [string]$measures[$Name]
    }
    return $Fallback
}

function Get-IssueCount {
    param([string]$Type, [string]$Metric)
    if ($measures.ContainsKey($Metric) -and -not [string]::IsNullOrWhiteSpace([string]$measures[$Metric])) {
        return [string]$measures[$Metric]
    }
    return [string]@($issues | Where-Object { [string]$_.type -eq $Type }).Count
}

$bugCount = Get-IssueCount 'BUG' 'bugs'
$vulnCount = Get-IssueCount 'VULNERABILITY' 'vulnerabilities'
$smellCount = Get-IssueCount 'CODE_SMELL' 'code_smells'
$coverage = Get-MeasureValue 'coverage'
$duplication = Get-MeasureValue 'duplicated_lines_density'
$ncloc = Get-MeasureValue 'ncloc'
$securityRating = Get-RatingLetter (Get-MeasureValue 'security_rating' '')
$reliabilityRating = Get-RatingLetter (Get-MeasureValue 'reliability_rating' '')
$maintainabilityRating = Get-RatingLetter (Get-MeasureValue 'sqale_rating' '')

if ($coverage -ne '-') { $coverage = "$coverage%" }
if ($duplication -ne '-') { $duplication = "$duplication%" }

$gateLabel = switch ($gateStatus) {
    'OK' { '通过' }
    'ERROR' { '失败' }
    'WARN' { '警告' }
    default { '未配置' }
}
$gateClass = if ($gateStatus -eq 'OK') { 'ok' } elseif ($gateStatus -eq 'ERROR') { 'bad' } else { '' }

$sortedIssues = @($issues | Sort-Object @{ Expression = { if ($sevRank.ContainsKey([string]$_.severity)) { $sevRank[[string]$_.severity] } else { 9 } } }, @{ Expression = { [string]$_.component } })

$issueRows = New-Object System.Text.StringBuilder
foreach ($issue in $sortedIssues) {
    $sev = [string]$issue.severity
    $color = if ($sevColor.ContainsKey($sev)) { $sevColor[$sev] } else { '#6b7280' }
    $sevLabel = if ($sevText.ContainsKey($sev)) { $sevText[$sev] } else { $sev }
    $typeLabel = if ($typeText.ContainsKey([string]$issue.type)) { $typeText[[string]$issue.type] } else { [string]$issue.type }
    $file = [string]$issue.component
    if ($file.StartsWith($ProjectKey + ':')) { $file = $file.Substring($ProjectKey.Length + 1) }
    $line = if ($null -ne $issue.line) { [string]$issue.line } elseif ($null -ne $issue.textRange -and $null -ne $issue.textRange.startLine) { [string]$issue.textRange.startLine } else { '-' }

    $row = '<tr><td><span class="sev" style="background:{0}">{1}</span></td><td>{2}</td><td>{3}</td><td class="file">{4}</td><td class="num">{5}</td><td>{6}</td></tr>' -f `
        $color, $sevLabel, (ConvertTo-HtmlText $typeLabel), (ConvertTo-HtmlText ([string]$issue.rule)), (ConvertTo-HtmlText $file), $line, (ConvertTo-HtmlText ([string]$issue.message))
    [void]$issueRows.AppendLine($row)
}

$hotspotRows = New-Object System.Text.StringBuilder
foreach ($hotspot in @($hotspots)) {
    $file = [string]$hotspot.component
    if ($file.StartsWith($ProjectKey + ':')) { $file = $file.Substring($ProjectKey.Length + 1) }
    $line = if ($null -ne $hotspot.line) { [string]$hotspot.line } elseif ($null -ne $hotspot.textRange -and $null -ne $hotspot.textRange.startLine) { [string]$hotspot.textRange.startLine } else { '-' }
    $probability = [string]$hotspot.vulnerabilityProbability
    $row = '<tr><td>{0}</td><td>{1}</td><td>{2}</td><td class="file">{3}</td><td class="num">{4}</td><td>{5}</td></tr>' -f `
        (ConvertTo-HtmlText $probability), (ConvertTo-HtmlText ([string]$hotspot.securityCategory)), (ConvertTo-HtmlText ([string]$hotspot.ruleKey)), (ConvertTo-HtmlText $file), $line, (ConvertTo-HtmlText ([string]$hotspot.message))
    [void]$hotspotRows.AppendLine($row)
}

$issuesSection = if ($sortedIssues.Count -eq 0) {
    '<p class="empty">没有未解决的问题。</p>'
} else {
    "<table><thead><tr><th>严重级别</th><th>类型</th><th>规则</th><th>文件</th><th>行</th><th>描述</th></tr></thead><tbody>$($issueRows.ToString())</tbody></table>"
}

$hotspotsSection = if (@($hotspots).Count -eq 0) {
    '<p class="empty">没有待处理的安全热点。</p>'
} else {
    "<table><thead><tr><th>风险概率</th><th>类别</th><th>规则</th><th>文件</th><th>行</th><th>描述</th></tr></thead><tbody>$($hotspotRows.ToString())</tbody></table>"
}

$generated = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
$safeProject = ConvertTo-HtmlText $ProjectKey
$safeServer = ConvertTo-HtmlText $server

$html = @"
<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SonarQube 检测报告 - $safeProject</title>
<style>
  :root { --bg:#f5f7fa; --card:#fff; --text:#1f2937; --muted:#6b7280; --line:#e5e7eb; }
  * { box-sizing:border-box; }
  body { margin:0; padding:32px; background:var(--bg); color:var(--text); font-family:"Segoe UI","Microsoft YaHei",system-ui,-apple-system,sans-serif; }
  .wrap { max-width:1280px; margin:0 auto; }
  h1 { margin:0 0 6px; font-size:24px; }
  .sub { color:var(--muted); font-size:13px; margin-bottom:24px; }
  .cards { display:grid; grid-template-columns:repeat(auto-fill,minmax(150px,1fr)); gap:14px; margin-bottom:8px; }
  .card { background:var(--card); border:1px solid var(--line); border-radius:10px; padding:16px; }
  .card .k { color:var(--muted); font-size:12px; margin-bottom:8px; }
  .card .v { font-size:24px; font-weight:600; }
  .ok { color:#15803d; } .bad { color:#b91c1c; }
  h2 { font-size:17px; margin:28px 0 12px; }
  h2 .count { color:var(--muted); font-weight:400; font-size:13px; margin-left:6px; }
  table { width:100%; border-collapse:collapse; background:var(--card); border:1px solid var(--line); border-radius:10px; overflow:hidden; }
  th,td { text-align:left; padding:10px 12px; border-bottom:1px solid var(--line); font-size:13px; vertical-align:top; }
  th { background:#f9fafb; color:var(--muted); font-weight:600; white-space:nowrap; }
  tr:last-child td { border-bottom:none; }
  .sev { display:inline-block; color:#fff; border-radius:999px; padding:2px 9px; font-size:12px; white-space:nowrap; }
  .file { word-break:break-all; font-family:Consolas,"Courier New",monospace; font-size:12px; }
  .num { text-align:right; color:var(--muted); white-space:nowrap; }
  .empty { background:var(--card); border:1px solid var(--line); border-radius:10px; padding:28px; text-align:center; color:var(--muted); }
  .foot { margin-top:28px; color:var(--muted); font-size:12px; line-height:1.7; }
</style>
</head>
<body>
<div class="wrap">
  <h1>SonarQube 检测报告</h1>
  <div class="sub">项目：$safeProject ｜ 生成时间：$generated ｜ 数据来源：$safeServer</div>

  <div class="cards">
    <div class="card"><div class="k">质量门禁</div><div class="v $gateClass">$gateLabel</div></div>
    <div class="card"><div class="k">漏洞</div><div class="v">$vulnCount</div></div>
    <div class="card"><div class="k">Bug</div><div class="v">$bugCount</div></div>
    <div class="card"><div class="k">代码异味</div><div class="v">$smellCount</div></div>
    <div class="card"><div class="k">安全热点</div><div class="v">$($hotspots.Count)</div></div>
    <div class="card"><div class="k">安全评级</div><div class="v">$securityRating</div></div>
    <div class="card"><div class="k">可靠性评级</div><div class="v">$reliabilityRating</div></div>
    <div class="card"><div class="k">可维护性评级</div><div class="v">$maintainabilityRating</div></div>
    <div class="card"><div class="k">覆盖率</div><div class="v">$coverage</div></div>
    <div class="card"><div class="k">重复率</div><div class="v">$duplication</div></div>
    <div class="card"><div class="k">代码行数 (NCLOC)</div><div class="v">$ncloc</div></div>
  </div>

  <h2>未解决问题<span class="count">共 $($sortedIssues.Count) 条</span></h2>
  $issuesSection

  <h2>安全热点<span class="count">共 $(@($hotspots).Count) 条</span></h2>
  $hotspotsSection

  <div class="foot">
    本报告由 CI 通过 SonarQube Web API 生成，仅包含未解决的问题与待处理的安全热点。<br>
    详细规则说明与修复建议请查看项目页面：<a href="$safeServer/dashboard?id=$safeProject">$safeServer/dashboard?id=$safeProject</a>
  </div>
</div>
</body>
</html>
"@

$fullPath = if ([System.IO.Path]::IsPathRooted($OutputPath)) { $OutputPath } else { Join-Path (Get-Location) $OutputPath }
[System.IO.File]::WriteAllText($fullPath, $html, [System.Text.UTF8Encoding]::new($false))
Write-Host "报告已生成: $fullPath"
