<#
.SYNOPSIS
  Full application security scan for a Node/Next.js project: secrets, dependencies, static analysis,
  runtime header checks and an OWASP ZAP scan against the locally running production build.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\Invoke-AppSecScan.ps1 -ProjectPath "C:\path\to\your-nextjs-project"

.NOTES
  ZAP attacks only http://localhost:<Port>, never an external host.
  Reports are written to <ProjectPath>\security-reports\<timestamp>\ (git-ignored).
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory)][ValidateScript({ Test-Path (Join-Path $_ 'package.json') })][string]$ProjectPath,
  [ValidateRange(1024, 65535)][int]$Port = 3010,
  [switch]$SkipZap,
  # Java 17+ is required by ZAP. Defaults to JAVA_HOME, then to 'java' on PATH.
  [string]$JavaPath = $(if ($env:JAVA_HOME) { Join-Path $env:JAVA_HOME 'bin\java.exe' } else { 'java' })
)

$ErrorActionPreference = 'Continue'
$Tools = $PSScriptRoot
$Semgrep = Join-Path $Tools '.venv\Scripts\semgrep.exe'
$Java = $JavaPath
$ZapJar = Join-Path $Tools 'zap\ZAP_2.17.0\zap-2.17.0.jar'
$Stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$Out = Join-Path $ProjectPath "security-reports\$Stamp"
$BaseUrl = "http://127.0.0.1:$Port"
$env:Path = [Environment]::GetEnvironmentVariable('Path', 'User') + ';' + $env:Path

New-Item -ItemType Directory -Force $Out | Out-Null
$summary = [System.Collections.Generic.List[object]]::new()
function Add-Result([string]$Step, [bool]$Ok, [string]$Detail) {
  $summary.Add([pscustomobject]@{ Step = $Step; Result = $(if ($Ok) { 'PASS' } else { 'FAIL' }); Detail = $Detail })
  Write-Host ("[{0}] {1} {2}" -f $(if ($Ok) { 'PASS' } else { 'FAIL' }), $Step, $Detail)
}

Push-Location $ProjectPath
$server = $null
try {
  & gitleaks dir . --config (Join-Path $Tools 'gitleaks.toml') --no-banner --redact --exit-code 1 `
    --report-format json --report-path "$Out\gitleaks.json" *> "$Out\gitleaks.log"
  $leakJson = if (Test-Path "$Out\gitleaks.json") { Get-Content "$Out\gitleaks.json" -Raw | ConvertFrom-Json } else { $null }
  $leaks = if ($null -eq $leakJson) { 0 } else { $leakJson.Count }
  Add-Result 'Secrets (gitleaks)' ($LASTEXITCODE -eq 0) "findings: $leaks, report: gitleaks.json"

  & npm audit --audit-level=low --json 2> "$Out\npm-audit.err.log" | Set-Content -Encoding utf8 "$Out\npm-audit.json"
  Add-Result 'Dependencies (npm audit)' ($LASTEXITCODE -eq 0) "report: npm-audit.json"
  & osv-scanner scan source --lockfile package-lock.json --format json --output "$Out\osv.json" *> "$Out\osv.log"
  Add-Result 'Dependencies (OSV-Scanner)' ($LASTEXITCODE -eq 0) "report: osv.json"

  & $Semgrep scan --metrics=off --quiet --error `
    --config p/typescript --config p/react --config p/nextjs --config p/owasp-top-ten --config p/secrets `
    --exclude node_modules --exclude .next --exclude security-reports `
    --json --output "$Out\semgrep.json" . *> "$Out\semgrep.log"
  $sgExit = $LASTEXITCODE
  $sgCount = if (Test-Path "$Out\semgrep.json") { @((Get-Content "$Out\semgrep.json" -Raw | ConvertFrom-Json).results).Count } else { -1 }
  Add-Result 'Static analysis (Semgrep)' ($sgExit -eq 0) "findings: $sgCount, exit: $sgExit, report: semgrep.json"

  & npm run build *> "$Out\build.log"
  if ($LASTEXITCODE -ne 0) { throw "Build failed, see $Out\build.log" }
  $server = Start-Process -FilePath 'npx.cmd' -ArgumentList @('next', 'start', '-H', '127.0.0.1', '-p', $Port) -PassThru -WindowStyle Hidden `
    -RedirectStandardOutput "$Out\server.log" -RedirectStandardError "$Out\server.err.log"
  $ready = $false
  foreach ($i in 1..30) {
    Start-Sleep -Seconds 1
    try { Invoke-WebRequest $BaseUrl -UseBasicParsing -TimeoutSec 2 | Out-Null; $ready = $true; break } catch {}
  }
  if (-not $ready) { throw "Server did not start on $BaseUrl" }

  & node scripts/security-check.mjs $BaseUrl *> "$Out\headers.txt"
  Add-Result 'Runtime security checks' ($LASTEXITCODE -eq 0) "report: headers.txt"

  if (-not $SkipZap) {
    $zapHome = Join-Path $Tools 'zap-home'
    & $Java -Xmx1g -jar $ZapJar -cmd -dir $zapHome -quickurl $BaseUrl -quickprogress -quickout "$Out\zap-report.html" *> "$Out\zap.log"
    $html = if (Test-Path "$Out\zap-report.html") { Get-Content "$Out\zap-report.html" -Raw } else { '' }
    $text = $html -replace '<script[\s\S]*?</script>', '' -replace '<style[\s\S]*?</style>', '' -replace '<[^>]+>', ' ' -replace '&nbsp;', ' ' -replace '\s+', ' '
    $m = [regex]::Match($text, 'Summary of Alerts.*?High\s+(\d+)\s+Medium\s+(\d+)\s+Low\s+(\d+)\s+Informational\s+(\d+)')
    if ($m.Success) {
      $high, $med, $low, $info = 1..4 | ForEach-Object { [int]$m.Groups[$_].Value }
      Add-Result 'Dynamic scan (OWASP ZAP)' ($high -eq 0 -and $med -eq 0) "high: $high, medium: $med, low: $low, info: $info, report: zap-report.html"
    }
    else {
      Add-Result 'Dynamic scan (OWASP ZAP)' $false "could not read ZAP summary, see zap.log"
    }
  }
}
catch {
  Add-Result 'Scan pipeline' $false $_.Exception.Message
}
finally {
  if ($server -and -not $server.HasExited) {
    Get-CimInstance Win32_Process -Filter "ParentProcessId=$($server.Id)" -ErrorAction SilentlyContinue |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    Stop-Process -Id $server.Id -Force -ErrorAction SilentlyContinue
  }
  Pop-Location
  $summary | Format-Table -AutoSize | Out-String | Tee-Object -FilePath "$Out\SUMMARY.txt"
  Write-Host "Reports: $Out"
}
if ($summary.Result -contains 'FAIL') { exit 1 } else { exit 0 }
