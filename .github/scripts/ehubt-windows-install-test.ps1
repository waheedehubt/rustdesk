# Installs, upgrades and uninstalls the real installer, and checks what happens to the access
# eHubt set up. Run it only on a throwaway machine.
param([Parameter(Mandatory)][string]$Installer)
$ErrorActionPreference = 'Stop'

$app = 'eHubtSupport'
$exe = "C:\Program Files\$app\$app.exe"
$serviceDir = "C:\Windows\ServiceProfiles\LocalService\AppData\Roaming\$app\config"
$userConfig = "$env:APPDATA\$app\config\$app.toml"
$config = "$serviceDir\$app.toml"
$state = "$serviceDir\${app}_ehubt.toml"

function Wait-Until([string]$what, [int]$seconds, [scriptblock]$check) {
  $end = (Get-Date).AddSeconds($seconds)
  while (-not (& $check)) {
    if ((Get-Date) -gt $end) { throw "Timed out waiting for: $what" }
    Start-Sleep -Seconds 1
  }
  Write-Host "  ok: $what"
}

function Assert([string]$what, [bool]$ok) {
  if (-not $ok) { throw "FAILED: $what" }
  Write-Host "  ok: $what"
}

function Test-Server {
  [bool](Get-CimInstance Win32_Process -Filter "Name='$app.exe'" | Where-Object CommandLine -match '--server')
}

function Get-StoredPassword([string]$file) {
  if (-not (Test-Path $file)) { return '' }
  if ((Get-Content $file -Raw) -match "(?m)^password = ['`"](.*?)['`"]\s*$") { return $Matches[1] }
  return ''
}

function Install-App {
  $process = Start-Process $Installer -ArgumentList '--silent-install' -PassThru
  if (-not $process.WaitForExit(240000)) { throw 'The installer did not finish' }
  Wait-Until 'installed and running' 90 { (Test-Path $exe) -and (Test-Server) }
}

function Stop-App {
  Stop-Service $app -ErrorAction SilentlyContinue
  Get-Process $app -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
  Wait-Until 'stopped' 30 { -not (Get-Process $app -ErrorAction SilentlyContinue) }
}

function Set-Password {
  # The server may still be opening its IPC channel.
  Wait-Until 'password set' 60 {
    & $exe --password 'CiOnly-NotARealPassword-1' | Out-Null
    [bool](Get-StoredPassword $config)
  }
}

# An older copy in the user's profile, newer on disk than the service's and without a password: an
# upgrade normally imports it.
function Set-OldUserCopy {
  New-Item -ItemType Directory -Force (Split-Path $userConfig) | Out-Null
  (Get-Content $config -Raw) -replace '(?m)^password = .*$', "password = ''" | Set-Content $userConfig -NoNewline
  (Get-Item $config).LastWriteTime = (Get-Date).AddDays(-1)
}

# A copy from when the PC still had its password.
function Set-UserCopyWithPassword([string]$content) {
  $content | Set-Content $userConfig -NoNewline
  (Get-Item $config).LastWriteTime = (Get-Date).AddDays(-1)
  Assert 'the user copy holds a password' ([bool](Get-StoredPassword $userConfig))
}

# The app writes the state file itself. With eHubt blocked the token goes nowhere.
function Send-Token {
  Wait-Until 'token taken' 60 {
    'CiOnlyNotARealToken' | & $exe --set-enrolment-token | Out-Null
    Test-Path $state
  }
}

function Uninstall-App {
  & $exe --uninstall | Out-Null
  Wait-Until 'uninstalled' 120 { -not (Test-Path $exe) }
  Wait-Until 'service removed' 30 { -not (Get-Service $app -ErrorAction SilentlyContinue) }
}

# Nothing here may reach, or register a device with, the real servers.
Add-Content "$env:windir\System32\drivers\etc\hosts" "`r`n127.0.0.1 app.ehubt.io`r`n127.0.0.1 remote.pkchip.com"

try {
  Write-Host 'A PC that was never enrolled'
  Install-App
  Set-Password
  Stop-App
  Set-OldUserCopy
  Install-App
  # Without this the checks on an enrolled PC below would prove nothing.
  Assert 'an upgrade does take over the older user copy here' (-not (Get-StoredPassword $config))
  Set-Password
  # What losing power can leave.
  New-Item -ItemType File $state | Out-Null
  'CiOnlyNotARealToken' | & $exe --set-enrolment-token | Out-Null
  Assert 'an empty eHubt file is not taken for a new PC' ((Get-Item $state).Length -eq 0)
  Remove-Item $state
  Send-Token
  Uninstall-App
  Assert 'uninstall leaves its own password alone' ([bool](Get-StoredPassword $config))
  Assert 'and the one in the user profile' ([bool](Get-StoredPassword $userConfig))
  Assert 'uninstall leaves no eHubt file' (-not (Test-Path $state))

  Write-Host 'An enrolled PC: upgrade'
  Install-App
  Set-Password
  Send-Token
  $owner = { param($file) (Get-Acl $file).Sddl }
  Assert 'the key file has the permissions of the password file' ((& $owner $state) -eq (& $owner $config))
  Stop-App
  $withPassword = Get-Content $config -Raw
  $key = 'CiOnlyNotARealKey' + ('0' * 31)
  "device-id = `"123456789`"`ndevice-key = `"$key`"`nenrolled = `"Y`"`nmanaged = `"Y`"`n" | Set-Content $state -NoNewline
  Set-OldUserCopy
  Install-App
  $after = Get-Content $state -Raw
  Assert 'upgrade keeps the enrolment and its key' ($after.Contains($key) -and $after -match '(?m)^enrolled')
  Assert 'upgrade keeps the password, not the older user copy' ([bool](Get-StoredPassword $config))

  Write-Host 'An enrolled PC: uninstall'
  Uninstall-App
  $after = Get-Content $state -Raw
  Assert 'uninstall removes the key and the enrolment' ($after -notmatch 'device-key|enrolled|token|fingerprint')
  Assert 'uninstall leaves only the marker' ($after.Trim() -match "^managed = ['`"]Y['`"]$")
  Assert 'uninstall removes the password' (-not (Get-StoredPassword $config))
  Assert 'uninstall removes the password from the user profile' (-not (Get-StoredPassword $userConfig))

  Write-Host 'Installed again'
  Set-UserCopyWithPassword $withPassword
  Install-App
  Assert 'the password does not come back' (-not (Get-StoredPassword $config))

  Write-Host 'Uninstalled while the service is stopped'
  Set-Password
  Stop-App
  Set-UserCopyWithPassword $withPassword
  Uninstall-App
  Assert 'uninstall removes the password' (-not (Get-StoredPassword $config))
  Assert 'uninstall removes the password from the user profile' (-not (Get-StoredPassword $userConfig))
}
catch {
  Write-Host "::error::$_"
  Write-Host "$($_.ScriptStackTrace)"
  Get-Service $app -ErrorAction SilentlyContinue | Format-List Name, Status | Out-Host
  Get-CimInstance Win32_Process -Filter "Name='$app.exe'" | Select-Object ProcessId, SessionId, CommandLine | Format-List | Out-Host
  Get-ChildItem $serviceDir -ErrorAction SilentlyContinue | Format-Table Name, Length, LastWriteTime | Out-Host
  Get-ChildItem "$serviceDir\..\log", "$env:APPDATA\$app\log" -Recurse -File -ErrorAction SilentlyContinue |
    Where-Object FullName -notmatch 'hwcodec|amyuni' |
    ForEach-Object { Write-Host "== $($_.FullName)"; Get-Content $_.FullName -Tail 30 | Out-Host }
  exit 1
}
# The uninstall also ends the process that started it, which leaves its exit code behind.
exit 0
