#Requires -RunAsAdministrator
param(
    [string]$Out = (Join-Path $env:TEMP 'xngel-smoke'),
    [switch]$Full,
    [string[]]$Path = @(),
    [switch]$Open
)
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$root = Split-Path $PSScriptRoot -Parent
New-Item -ItemType Directory -Force -Path $Out | Out-Null
Start-Transcript -Path (Join-Path $Out 'smoke.log') -Force | Out-Null
$failed = $false
try {
    cargo build --release --manifest-path (Join-Path $root 'Cargo.toml')
    if ($LASTEXITCODE -ne 0) { throw 'cargo build failed' }
    $exe = Join-Path $root 'target\release\xngel.exe'
    $scanArgs = @('scan', '--out', $Out)
    if (-not $Open) { $scanArgs += '--no-open' }
    if ($Full) { $scanArgs += '--full' }
    foreach ($item in $Path) { $scanArgs += '--path', $item }
    $started = Get-Date
    $time = Measure-Command { & $exe @scanArgs | Out-Host }
    $code = $LASTEXITCODE
    $json = Get-ChildItem -Path $Out -Filter '*.json' | Where-Object LastWriteTime -ge $started | Sort-Object LastWriteTime | Select-Object -Last 1
    if (-not $json) { throw "no JSON report in $Out" }
    $report = Get-Content -Path $json.FullName -Raw -Encoding UTF8 | ConvertFrom-Json
    $allowed = @('S-1-5-18', 'S-1-5-32-544')
    $dataDir = Join-Path $env:ProgramData 'Xngel'
    $acl = Get-Acl -Path $dataDir
    $sids = $acl.Access | ForEach-Object { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } | Sort-Object -Unique
    $reportSids = (Get-Acl -Path (Join-Path $dataDir 'reports')).Access | ForEach-Object { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value }
    $checks = [ordered]@{
        'exit code 0 or 1' = $code -in 0, 1
        'formatVersion 1' = $report.formatVersion -eq 1
        'rules current' = $report.rules.state -eq 'current'
        'files scanned' = $report.stats.scanned -gt 0
        'data dir only SYSTEM and Administrators' = $acl.AreAccessRulesProtected -and -not ($sids | Where-Object { $_ -notin $allowed })
        'data dir owned by Administrators' = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -eq 'S-1-5-32-544'
        'reports readable by signed-in users' = 'S-1-5-11' -in $reportSids
    }
    foreach ($check in $checks.GetEnumerator()) {
        Write-Output ('{0} {1}' -f $(if ($check.Value) { 'OK  ' } else { 'FAIL' }), $check.Key)
        if (-not $check.Value) { $failed = $true }
    }
    Write-Output ('mode={0} exit={1} seconds={2:N1} scanned={3} findings={4} unreadable={5} cloudOnly={6} skippedLarge={7} timedOut={8}' -f $report.mode, $code, $time.TotalSeconds, $report.stats.scanned, $report.findings.Count, $report.stats.unreadable, $report.stats.cloudOnly, $report.stats.skippedLarge, $report.stats.timedOut)
    Write-Output "report=$($json.FullName)"
} catch {
    Write-Output "FAIL $_"
    $failed = $true
} finally {
    Stop-Transcript | Out-Null
}
if ($failed) { exit 1 }