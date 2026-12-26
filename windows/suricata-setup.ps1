# suricata-setup.ps1 - set up Suricata on a Windows laptop the same way as in docs/11-suricata.md
#
# Before: install Npcap (https://npcap.com, default options) and the Suricata MSI (https://suricata.io/download/).
# Then, in PowerShell as Administrator (one line):
#   irm https://raw.githubusercontent.com/wbwojcik/wazuh-homelab/main/windows/suricata-setup.ps1 -OutFile $env:TEMP\ss.ps1; powershell -ExecutionPolicy Bypass -File $env:TEMP\ss.ps1
# After the restart, check it with -Check:
#   powershell -ExecutionPolicy Bypass -File $env:TEMP\ss.ps1 -Check
#
# What it does: adds Npcap to the system Path, downloads Emerging Threats Open rules for the installed
# Suricata version (drops file.magic rules), puts in suricata.yaml from this repo (only alerts, to
# log\alerts.json; no eve.json, fast.log or stats.log), tests it, and installs the Suricata service on
# the active Wi-Fi adapter (or the active cable adapter if there is no Wi-Fi). The old suricata.yaml is
# kept as suricata.yaml.orig. Safe to run again: it also updates the rules.
param([switch]$Check)

$ErrorActionPreference = 'Continue'
$ProgressPreference    = 'SilentlyContinue'
$Dir   = 'C:\Program Files\Suricata'
$Exe   = Join-Path $Dir 'suricata.exe'
$Yaml  = Join-Path $Dir 'suricata.yaml'
$Npcap = 'C:\Windows\System32\Npcap'
$Base  = 'https://raw.githubusercontent.com/wbwojcik/wazuh-homelab/main/windows'

function Ok($m)   { Write-Host "OK    $m" -ForegroundColor Green }
function Info($m) { Write-Host "      $m" }
function Stop-Here($m) { Write-Host "STOP  $m" -ForegroundColor Red; exit 1 }

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole('Administrators')
if (-not $admin) { Stop-Here 'Run PowerShell as Administrator (right-click > Run as administrator).' }

if ($Check) {
  $s = Get-Service Suricata -ErrorAction SilentlyContinue
  if ($s -and $s.Status -eq 'Running') { Ok 'Suricata service is Running' } else { Write-Host "FAIL  Suricata service: $($s.Status)" -ForegroundColor Red }
  $w = Get-Service WazuhSvc -ErrorAction SilentlyContinue
  if ($w -and $w.Status -eq 'Running') { Ok 'Wazuh agent (WazuhSvc) is Running' } else { Write-Host "FAIL  WazuhSvc: $($w.Status) - run: Start-Service WazuhSvc" -ForegroundColor Red }
  $a = Join-Path $Dir 'log\alerts.json'
  if (Test-Path $a) { Ok ("alerts.json exists, {0:N0} KB" -f ((Get-Item $a).Length / 1KB)) } else { Info 'alerts.json not there yet (it appears with the first alert; try: curl.exe -s http://testmyids.com)' }
  if (Test-Path (Join-Path $Dir 'log\stats.log')) { Write-Host 'WARN  stats.log exists: the old suricata.yaml is still in use' -ForegroundColor Yellow }
  Get-Content (Join-Path $Dir 'log\suricata.log') -Tail 3 -ErrorAction SilentlyContinue | ForEach-Object { Info $_ }
  exit 0
}

# 1. Npcap and Suricata installed?
if (-not (Test-Path (Join-Path $Npcap 'wpcap.dll'))) { Stop-Here 'Npcap is not installed. Install it from https://npcap.com (default options), then run this again.' }
Ok 'Npcap is installed'
if (-not (Test-Path $Exe)) { Stop-Here 'Suricata is not installed. Install the Windows MSI from https://suricata.io/download/ (default options), then run this again.' }
$v = (& $Exe -V 2>&1 | Out-String)
if ($v -notmatch 'version (\d+\.\d+\.\d+)') { Stop-Here "Could not read the Suricata version: $v" }
$Ver = $Matches[1]
Ok "Suricata $Ver is installed"

# 2. Npcap folder on the system Path (Suricata looks for wpcap.dll there)
$k = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
$p = (Get-Item $k).GetValue('Path', $null, 'DoNotExpandEnvironmentNames')
if ($p -notlike '*System32\Npcap*') {
  $p | Set-Content "$env:PUBLIC\path-backup.txt"
  Set-ItemProperty $k -Name Path -Value "$p;$Npcap" -Type ExpandString
  Ok "Npcap added to the system Path (old Path saved to $env:PUBLIC\path-backup.txt)"
} else { Ok 'Npcap is already on the system Path' }
if ($env:Path -notlike '*System32\Npcap*') { $env:Path += ";$Npcap" }

# 3. Emerging Threats Open rules for this version
$tmp = Join-Path $env:TEMP 'suricata-et'
Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory $tmp | Out-Null
$tgz = Join-Path $tmp 'et.tar.gz'
$got = $false
foreach ($u in "https://rules.emergingthreats.net/open/suricata-$Ver/emerging.rules.tar.gz",
               'https://rules.emergingthreats.net/open/suricata/emerging.rules.tar.gz') {
  try { Invoke-WebRequest $u -OutFile $tgz -UseBasicParsing -ErrorAction Stop; Info "Rules from $u"; $got = $true; break } catch { Info "Not available: $u" }
}
if (-not $got) { Stop-Here 'Could not download the Emerging Threats rules. Check the internet connection and run again.' }
tar -xzf $tgz -C $tmp
$files = Get-ChildItem (Join-Path $tmp 'rules') -Filter 'emerging-*.rules'
if (-not $files) { Stop-Here 'The rules download has no emerging-*.rules files.' }
$rules = Join-Path $Dir 'rules\suricata.rules'
if (Test-Path $rules) { Copy-Item $rules "$rules.old" -Force }
Get-Content $files.FullName | Where-Object { $_ -notmatch 'file\.magic|filemagic' } | Set-Content $rules
$n = (Select-String -Path $rules -Pattern '^(alert|drop|pass|reject)' | Measure-Object).Count
Ok "suricata.rules written: $n rules"

# 4. suricata.yaml from the repo
if (-not (Test-Path "$Yaml.orig")) { Copy-Item $Yaml "$Yaml.orig"; Info 'Old suricata.yaml saved as suricata.yaml.orig' }
$new = Join-Path $tmp 'suricata.yaml'
try { Invoke-WebRequest "$Base/suricata.yaml" -OutFile $new -UseBasicParsing -ErrorAction Stop } catch { Stop-Here "Could not download suricata.yaml from $Base" }
Copy-Item $new $Yaml -Force
$test = (& $Exe -T -c $Yaml 2>&1 | Out-String)
if ($LASTEXITCODE -ne 0 -or $test -notmatch 'successfully loaded') {
  Copy-Item "$Yaml.orig" $Yaml -Force
  Write-Host ($test -split "`n" | Select-Object -Last 8 | Out-String)
  Stop-Here 'Suricata config test failed (old suricata.yaml put back). Send the lines above to Claude.'
}
Ok 'Config test passed'

# 5. Service on the active Wi-Fi adapter (else the active cable adapter)
$nic = Get-NetAdapter -Physical | Where-Object Status -eq 'Up' |
       Sort-Object { if ($_.PhysicalMediaType -match '802\.11' -or $_.Name -match 'Wi-?Fi|WLAN') { 0 } else { 1 } } |
       Select-Object -First 1
if (-not $nic) { Stop-Here 'No connected network adapter found. Connect to Wi-Fi and run again.' }
Ok "Adapter: $($nic.Name) ($($nic.InterfaceDescription)) $($nic.InterfaceGuid)"
if (Get-Service Suricata -ErrorAction SilentlyContinue) {
  Stop-Service Suricata -Force -ErrorAction SilentlyContinue
  Push-Location $Dir; & $Exe --service-remove 2>&1 | Out-Null; Pop-Location
  Start-Sleep 2
}
Push-Location $Dir
& $Exe --service-install -c $Yaml -i "\Device\NPF_$($nic.InterfaceGuid)" 2>&1 | Out-Null
Pop-Location
if (-not (Get-Service Suricata -ErrorAction SilentlyContinue)) { Stop-Here 'Installing the Suricata service failed.' }
Set-Service Suricata -StartupType Automatic
Ok 'Suricata service installed (starts automatically)'

Write-Host ''
Write-Host 'DONE. Restart the laptop now, then run the -Check line from the top of this script.' -ForegroundColor Cyan
