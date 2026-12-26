# new-laptop-setup.ps1 - set up a family Windows laptop for the Wazuh homelab in one go.
# First used on the "Mama" laptop, 2026-12-26.
#
# What it does (each part is skipped if it is already done, so it is safe to run again):
#   1. Wazuh agent: installs (or upgrades) the agent and enrolls it with the enrollment password.
#      An old agent that never enrolled is removed first.
#   2. Windows audit settings + AutoPlay off (same as audit-settings.ps1).
#   3. Sysmon from Microsoft + the SwiftOnSecurity config (SHA256 checked), and the agent reads its log.
#   4. Home hardening: the 10 settings from home-hardening.ps1 -Apply (old values are backed up, -Undo restores).
#   5. Restarts the agent, checks it runs and is connected, and prints what is needed for the browser watch.
#
# Run in PowerShell as Administrator, as ONE line (put your server address after -Manager):
#   & ([scriptblock]::Create((irm https://raw.githubusercontent.com/wbwojcik/wazuh-homelab/main/windows/new-laptop-setup.ps1))) -AgentName Mama -Manager <server address>
#
# The enrollment password is asked for on screen (nothing shows while you paste). It is never written to the log.
# A log is saved on the Desktop: wazuh-setup-<AgentName>.txt

param(
  [Parameter(Mandatory = $true)][string]$AgentName,
  [Parameter(Mandatory = $true)][string]$Manager,
  [string]$WazuhVersion = '4.14.11-1',
  [string]$AgentGroup = 'default',
  [switch]$SkipSysmon,
  [switch]$SkipHardening
)

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
  Write-Host 'Please open PowerShell with "Run as administrator" and paste the line again.' -ForegroundColor Red
  return
}

[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
$ProgressPreference = 'SilentlyContinue'   # makes downloads much faster in Windows PowerShell 5.1

$AgentDir   = 'C:\Program Files (x86)\ossec-agent'
$KeysFile   = Join-Path $AgentDir 'client.keys'
$ConfFile   = Join-Path $AgentDir 'ossec.conf'
$AgentLog   = Join-Path $AgentDir 'ossec.log'
$PassFile   = Join-Path $AgentDir 'authd.pass'
$WorkDir    = 'C:\ProgramData\WazuhSetup'
$Results    = [ordered]@{}
New-Item -ItemType Directory -Path $WorkDir -Force | Out-Null

$log = Join-Path ([Environment]::GetFolderPath('Desktop')) "wazuh-setup-$AgentName.txt"
Start-Transcript -Path $log -Force | Out-Null

function Write-Step($text) { Write-Host ''; Write-Host "=== $text ===" -ForegroundColor Cyan }

function Get-WazuhProduct {
  $paths = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
           'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
  Get-ItemProperty $paths -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -like 'Wazuh Agent*' } | Select-Object -First 1
}

function Get-EnrolledName {
  if (-not (Test-Path $KeysFile)) { return $null }
  $line = Get-Content $KeysFile -ErrorAction SilentlyContinue | Where-Object { $_ -match '\S' } | Select-Object -First 1
  if (-not $line) { return $null }
  return ($line -split '\s+')[1]
}

function Get-ManagerInConf {
  if (-not (Test-Path $ConfFile)) { return $null }
  $m = Select-String -Path $ConfFile -Pattern '<address>\s*([^<\s]+)\s*</address>' | Select-Object -First 1
  if ($m) { return $m.Matches[0].Groups[1].Value } else { return $null }
}

function Start-Agent {
  # Restart-Service can time out and leave the agent Stopped, so stop, then start, then check.
  Stop-Service WazuhSvc -Force -ErrorAction SilentlyContinue
  Start-Sleep 5
  for ($i = 1; $i -le 3; $i++) {
    Start-Service WazuhSvc -ErrorAction SilentlyContinue
    Start-Sleep 10
    if ((Get-Service WazuhSvc -ErrorAction SilentlyContinue).Status -eq 'Running') { return $true }
  }
  return $false
}

function Wait-Connected($seconds, $skipLines) {
  # only looks at log lines written after $skipLines, so an old "Connected" line does not count
  $deadline = (Get-Date).AddSeconds($seconds)
  while ((Get-Date) -lt $deadline) {
    Start-Sleep 5
    if (Test-Path $AgentLog) {
      $hit = Get-Content $AgentLog | Select-Object -Skip $skipLines | Where-Object { $_ -match 'Connected to the server' } | Select-Object -Last 1
      if ($hit) { return $hit }
    }
  }
  return $null
}

# ---------------------------------------------------------------- 1. Wazuh agent
Write-Step '1. Wazuh agent'
try {
  $product   = Get-WazuhProduct
  $enrolled  = Get-EnrolledName
  $confMgr   = Get-ManagerInConf
  $wantVer   = ($WazuhVersion -split '-')[0]
  Write-Host ("Installed now: {0}   Enrolled as: {1}   Server in config: {2}" -f $(if ($product) { $product.DisplayVersion } else { 'nothing' }), $(if ($enrolled) { $enrolled } else { 'not enrolled' }), $(if ($confMgr) { $confMgr } else { '-' }))

  $goodEnrollment = $product -and $enrolled -and ($confMgr -eq $Manager)
  if ($goodEnrollment -and $enrolled -ne $AgentName) {
    throw "This laptop is already enrolled as '$enrolled', not '$AgentName'. Stopping the agent part - tell Claude."
  }

  $msi = Join-Path $WorkDir "wazuh-agent-$WazuhVersion.msi"
  $needMsi = (-not $goodEnrollment) -or ($product.DisplayVersion -notlike "$wantVer*")
  if ($needMsi) {
    Write-Host "Downloading Wazuh agent $WazuhVersion ..."
    Invoke-WebRequest -UseBasicParsing -Uri "https://packages.wazuh.com/4.x/windows/wazuh-agent-$WazuhVersion.msi" -OutFile $msi
    $sig = Get-AuthenticodeSignature $msi
    Write-Host "Installer signature: $($sig.Status) / $($sig.SignerCertificate.Subject)"
    if ($sig.Status -ne 'Valid') { throw 'The Wazuh installer has no valid signature - stopping the agent part.' }
  }

  if ($goodEnrollment) {
    if ($needMsi) {
      Write-Host "Already enrolled as $AgentName. Upgrading to $wantVer (keeps the key and settings) ..."
      $p = Start-Process msiexec.exe -ArgumentList "/i `"$msi`" /qn /norestart /l*v `"$WorkDir\msi-upgrade.log`"" -Wait -PassThru
      if ($p.ExitCode -notin 0, 3010) { throw "Upgrade failed (msiexec exit code $($p.ExitCode)), log: $WorkDir\msi-upgrade.log" }
    } else {
      Write-Host "Already enrolled as $AgentName on version $($product.DisplayVersion). Nothing to install."
    }
  } else {
    # Ask for the password first, so everything after it runs on its own.
    $plain = $null
    while (-not $plain) {
      Write-Host ''
      Write-Host 'Copy the password from your password manager entry "Wazuh / agent enrollment".' -ForegroundColor Yellow
      Write-Host 'Paste it ONCE (right-click pastes; nothing shows on screen), then press Enter.' -ForegroundColor Yellow
      $sec = Read-Host 'Enrollment password' -AsSecureString
      $try = [Net.NetworkCredential]::new('', $sec).Password
      Write-Host "You entered $($try.Length) characters." -ForegroundColor Yellow
      $ans = Read-Host 'Is that the same length as in the password manager? Type y or n'
      if ($ans -match '^\s*y') { $plain = $try } else { Write-Host 'OK, try again.' }
    }

    if ($product) {
      Write-Host "Removing the old agent $($product.DisplayVersion) (it never enrolled) ..."
      Stop-Service WazuhSvc -Force -ErrorAction SilentlyContinue
      $p = Start-Process msiexec.exe -ArgumentList "/x $($product.PSChildName) /qn /norestart /l*v `"$WorkDir\msi-remove.log`"" -Wait -PassThru
      if ($p.ExitCode -notin 0, 3010, 1605) { throw "Removing the old agent failed (msiexec exit code $($p.ExitCode)), log: $WorkDir\msi-remove.log" }
      Start-Sleep 3
    }
    if (Test-Path $AgentDir) {
      Rename-Item $AgentDir ("ossec-agent-old-{0}" -f (Get-Date -Format 'yyyyMMdd-HHmmss')) -ErrorAction SilentlyContinue
      if (Test-Path $AgentDir) { Remove-Item $AgentDir -Recurse -Force }
    }

    Write-Host "Installing Wazuh agent $wantVer as '$AgentName' (group $AgentGroup) ..."
    $msiArgs = "/i `"$msi`" /qn /norestart /l*v `"$WorkDir\msi-install.log`" WAZUH_MANAGER=`"$Manager`" WAZUH_AGENT_NAME=`"$AgentName`" WAZUH_AGENT_GROUP=`"$AgentGroup`""
    $p = Start-Process msiexec.exe -ArgumentList $msiArgs -Wait -PassThru
    if ($p.ExitCode -notin 0, 3010) { throw "Install failed (msiexec exit code $($p.ExitCode)), log: $WorkDir\msi-install.log" }

    # The agent reads the enrollment password from authd.pass when it starts (no quoting problems, never in a command line).
    Stop-Service WazuhSvc -Force -ErrorAction SilentlyContinue
    [IO.File]::WriteAllText($PassFile, $plain)
    $plain = $null; $try = $null; $sec = $null
    Write-Host 'Starting the agent and enrolling ...'
    Start-Agent | Out-Null
    $deadline = (Get-Date).AddSeconds(90)
    while (-not (Get-EnrolledName) -and (Get-Date) -lt $deadline) { Start-Sleep 5 }
    Remove-Item $PassFile -Force -ErrorAction SilentlyContinue   # not needed after enrollment, do not leave it on disk
    $enrolled = Get-EnrolledName
    if (-not $enrolled) {
      Write-Host 'Enrollment did NOT work. Last lines of the agent log:' -ForegroundColor Red
      Get-Content $AgentLog -Tail 20 -ErrorAction SilentlyContinue
      throw 'Agent not enrolled (wrong password, or the name is already used on the server) - tell Claude.'
    }
    Write-Host "Enrolled as: $enrolled" -ForegroundColor Green
  }
  $Results['Wazuh agent'] = "installed, enrolled as $(Get-EnrolledName)"
} catch {
  Write-Host "AGENT ERROR: $_" -ForegroundColor Red
  $Results['Wazuh agent'] = "ERROR: $_"
}

# ---------------------------------------------------------------- 2. Audit settings + AutoPlay
Write-Step '2. Windows audit settings + AutoPlay off'
try {
  # Subcategories by GUID so it works on any Windows language.
  $audit = @(
    @('{0CCE922F-69AE-11D9-BED3-505054503030}', '/failure:enable', 'Audit Policy Change (4719)'),
    @('{0CCE922B-69AE-11D9-BED3-505054503030}', '',                'Process Creation (4688)'),
    @('{0CCE9235-69AE-11D9-BED3-505054503030}', '/failure:enable', 'User Account Management (4720...)'),
    @('{0CCE9237-69AE-11D9-BED3-505054503030}', '',                'Security Group Management (4732)'),
    @('{0CCE9211-69AE-11D9-BED3-505054503030}', '',                'Security System Extension (4697)'),
    @('{0CCE9227-69AE-11D9-BED3-505054503030}', '',                'Other Object Access (4698)'),
    @('{0CCE9248-69AE-11D9-BED3-505054503030}', '',                'Plug and Play Events (6416, USB list in weekly email)')
  )
  $bad = 0
  foreach ($a in $audit) {
    $cmd = "auditpol /set /subcategory:`"$($a[0])`" /success:enable $($a[1])"
    cmd.exe /c $cmd | Out-Null
    if ($LASTEXITCODE -eq 0) { Write-Host "  on: $($a[2])" } else { Write-Host "  FAILED: $($a[2])" -ForegroundColor Red; $bad++ }
  }
  $reg = @(
    @('HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit', 'ProcessCreationIncludeCmdLine_Enabled', 1, 'Command line in 4688'),
    @('HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging', 'EnableScriptBlockLogging', 1, 'PowerShell script logging (4104)'),
    @('HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer', 'NoDriveTypeAutoRun', 255, 'AutoPlay off (all drives)'),
    @('HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer', 'NoAutorun', 1, 'Autorun off')
  )
  foreach ($r in $reg) {
    reg.exe add $r[0] /v $r[1] /t REG_DWORD /d $r[2] /f | Out-Null
    if ($LASTEXITCODE -eq 0) { Write-Host "  set: $($r[3])" } else { Write-Host "  FAILED: $($r[3])" -ForegroundColor Red; $bad++ }
  }
  $Results['Audit + AutoPlay'] = $(if ($bad) { "$bad item(s) FAILED" } else { 'OK (11 items)' })
} catch {
  Write-Host "AUDIT ERROR: $_" -ForegroundColor Red
  $Results['Audit + AutoPlay'] = "ERROR: $_"
}

# ---------------------------------------------------------------- 3. Sysmon
if ($SkipSysmon) {
  $Results['Sysmon'] = 'skipped'
} else {
  Write-Step '3. Sysmon'
  try {
    $sysDir = Join-Path $WorkDir 'sysmon'
    New-Item -ItemType Directory -Path $sysDir -Force | Out-Null
    $zip = Join-Path $sysDir 'Sysmon.zip'
    Invoke-WebRequest -UseBasicParsing -Uri 'https://download.sysinternals.com/files/Sysmon.zip' -OutFile $zip
    Expand-Archive -Path $zip -DestinationPath $sysDir -Force
    $exe = Join-Path $sysDir 'Sysmon64.exe'
    $sig = Get-AuthenticodeSignature $exe
    Write-Host "Sysmon signature: $($sig.Status) / $($sig.SignerCertificate.Subject)"
    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') { throw 'Sysmon64.exe is not signed by Microsoft - stopping the Sysmon part.' }

    $cfg = Join-Path $sysDir 'sysmonconfig.xml'
    Invoke-WebRequest -UseBasicParsing -Uri 'https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml' -OutFile $cfg
    $hash = (Get-FileHash $cfg -Algorithm SHA256).Hash
    Write-Host "Config SHA256: $hash"
    if ($hash -ne '055FEBC600E6D7448CDF3812307275912927A62B1F94D0D933B64B294BC87162') { throw 'The Sysmon config is not the expected one - stopping the Sysmon part, tell Claude.' }

    if (Get-Service Sysmon64 -ErrorAction SilentlyContinue) {
      Write-Host 'Sysmon is already installed, updating its config ...'
      & $exe -accepteula -c $cfg 2>&1 | Out-Null
    } else {
      Write-Host 'Installing Sysmon ...'
      & $exe -accepteula -i $cfg 2>&1 | Out-Null
    }
    Start-Sleep 3
    $sv = Get-Service Sysmon64 -ErrorAction SilentlyContinue
    if (-not $sv -or $sv.Status -ne 'Running') { throw 'Sysmon64 service is not running after install.' }
    Write-Host 'Sysmon64 is running.' -ForegroundColor Green

    if (Test-Path $ConfFile) {
      $text = [IO.File]::ReadAllText($ConfFile)
      if ($text -match 'Microsoft-Windows-Sysmon/Operational') {
        Write-Host 'Agent already reads the Sysmon log.'
      } else {
        Copy-Item $ConfFile "$ConfFile.bak-sysmon" -Force
        $block = "`r`n<ossec_config>`r`n  <localfile>`r`n    <location>Microsoft-Windows-Sysmon/Operational</location>`r`n    <log_format>eventchannel</log_format>`r`n  </localfile>`r`n</ossec_config>`r`n"
        [IO.File]::AppendAllText($ConfFile, $block)
        Write-Host "Agent now reads the Sysmon log (backup: ossec.conf.bak-sysmon)."
      }
      $Results['Sysmon'] = 'running, agent reads its log'
    } else {
      $Results['Sysmon'] = 'running, but NO agent config found (agent part failed?)'
    }
  } catch {
    Write-Host "SYSMON ERROR: $_" -ForegroundColor Red
    $Results['Sysmon'] = "ERROR: $_"
  }
}

# ---------------------------------------------------------------- 4. Home hardening
if ($SkipHardening) {
  $Results['Home hardening'] = 'skipped'
} else {
  Write-Step '4. Home hardening (10 settings, old values backed up)'
  try {
    $hhText = Invoke-RestMethod -UseBasicParsing -Uri 'https://raw.githubusercontent.com/wbwojcik/wazuh-homelab/main/windows/home-hardening.ps1'
    & ([scriptblock]::Create($hhText)) -Apply
    $Results['Home hardening'] = 'applied (undo: home-hardening.ps1 -Undo)'
  } catch {
    Write-Host "HARDENING ERROR: $_" -ForegroundColor Red
    $Results['Home hardening'] = "ERROR: $_"
  }
}

# ---------------------------------------------------------------- 5. Restart agent, check, info for Claude
Write-Step '5. Agent restart and check'
if (Get-Service WazuhSvc -ErrorAction SilentlyContinue) {
  $before = @(Get-Content $AgentLog -ErrorAction SilentlyContinue).Count
  $running = Start-Agent
  $conn = Wait-Connected 90 $before
  $Results['Agent running'] = $(if ($running) { 'yes' } else { 'NO - tell Claude' })
  $Results['Agent connected'] = $(if ($conn) { $conn.Substring(0, [Math]::Min(80, $conn.Length)) } else { 'not seen in the log yet - tell Claude' })
  $Results['Agent version'] = (Get-WazuhProduct).DisplayVersion
} else {
  $Results['Agent running'] = 'NO agent installed'
}

Write-Step 'Info for Claude (browser watch)'
Write-Host "Computer: $env:COMPUTERNAME   Windows: $((Get-CimInstance Win32_OperatingSystem).Caption) $((Get-CimInstance Win32_OperatingSystem).BuildNumber)"
Get-LocalUser | Where-Object Enabled | Format-Table Name, SID -AutoSize | Out-String | Write-Host
$browsers = [ordered]@{
  'Chrome'  = 'C:\Program Files\Google\Chrome\Application\chrome.exe'
  'Edge'    = 'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe'
  'Brave'   = 'C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe'
  'Firefox' = 'C:\Program Files\Mozilla Firefox\firefox.exe'
  'Opera'   = "$env:LOCALAPPDATA\Programs\Opera\opera.exe"
}
$found = @($browsers.Keys | Where-Object { Test-Path $browsers[$_] })
Write-Host "Browsers: $($found -join ', ')"
try { $mp = Get-MpComputerStatus; Write-Host "Defender real-time protection: $($mp.RealTimeProtectionEnabled)" } catch { Write-Host 'Defender status: not available (other antivirus?)' }

Write-Step 'SUMMARY'
$Results.GetEnumerator() | ForEach-Object { Write-Host ("{0,-17}: {1}" -f $_.Key, $_.Value) }
Write-Host ''
Write-Host 'Now RESTART the laptop so all settings take effect.' -ForegroundColor Green
Stop-Transcript | Out-Null
Write-Host "Log saved to $log"
