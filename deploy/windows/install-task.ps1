# Run as Administrator. Registers a scheduled task that runs fim-lite every 30 minutes
# against Windows startup folders, hosts file and the Python scripts folder.
$ErrorActionPreference = "Stop"
$base = "C:\ProgramData\fim-lite"
New-Item -ItemType Directory -Force -Path $base | Out-Null
$fim = (Get-Command fim-lite.exe).Source

if (-not (Test-Path "$base\key")) { & $fim keygen "$base\key" }
& $fim init "C:\Windows\System32\drivers\etc" "C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp" `
    --baseline "$base\baseline.json" --key-file "$base\key"

# only SYSTEM and Administrators may read the key and baseline
icacls $base /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" | Out-Null

$action = New-ScheduledTaskAction -Execute $fim -Argument "check --baseline `"$base\baseline.json`" --key-file `"$base\key`" --require-signature --format json --output `"$base\events.json`""
$trigger = New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 30)
$principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
Register-ScheduledTask -TaskName "fim-lite" -Action $action -Trigger $trigger -Principal $principal -Force | Out-Null
Write-Host "Task registered. Events: $base\events.json"
