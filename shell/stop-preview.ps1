# Ask only the PanshFS builds in the current account to stop. Keep keys and session data.
$ErrorActionPreference = 'Stop'
$app = Join-Path $env:LOCALAPPDATA 'Programs\PanshFS Test\PanshFS.exe'
$upstream = Join-Path $env:LOCALAPPDATA 'Programs\PanshFS\PanshFS.exe'
$session = [Diagnostics.Process]::GetCurrentProcess().SessionId
$processes = @(Get-CimInstance Win32_Process -Filter "Name='PanshFS.exe'" | Where-Object {
    ($_.ExecutablePath -eq $app -or $_.ExecutablePath -eq $upstream) -and $_.SessionId -eq $session
})
if (!$processes) { exit 0 }

foreach ($binary in ($processes.ExecutablePath | Sort-Object -Unique)) {
    $owned = @($processes | Where-Object ExecutablePath -eq $binary)
    $drives = foreach ($fs in ($owned | Where-Object { $_.CommandLine -match '(?:^|\s)--fs(?:\s|$)' })) {
        if ($fs.CommandLine -match '(?:^|\s)--mount\s+([A-Z]:)(?:\s|$)') { $Matches[1] } else { 'P:' }
    }
    foreach ($drive in ($drives | Sort-Object -Unique)) {
        Start-Process -FilePath $binary -ArgumentList '--exit-app','--mount',$drive -WindowStyle Hidden -Wait
        Start-Process -FilePath $binary -ArgumentList '--stop','--mount',$drive -WindowStyle Hidden -Wait
    }
    if (!$drives) { Start-Process -FilePath $binary -ArgumentList '--exit-app' -WindowStyle Hidden -Wait }
}

$processes | Where-Object { $_.CommandLine -match '(?:^|\s)--fs(?:\s|$)' } | ForEach-Object {
    Wait-Process -Id $_.ProcessId -Timeout 20 -ErrorAction SilentlyContinue
    if (Get-Process -Id $_.ProcessId -ErrorAction SilentlyContinue) { exit 1 }
}

foreach ($entry in $processes) {
    $process = Get-Process -Id $entry.ProcessId -ErrorAction SilentlyContinue
    if (!$process -or $process.Path -ne $entry.ExecutablePath) { continue }
    if ($entry.CommandLine -match '(?:^|\s)--tray(?:\s|$)' -or $entry.CommandLine.TrimEnd().EndsWith('PanshFS.exe"')) {
        # Older trays have no exit event. They are idle once the filesystem exits.
        Wait-Process -Id $entry.ProcessId -Timeout 2 -ErrorAction SilentlyContinue
        Stop-Process -Id $entry.ProcessId -ErrorAction SilentlyContinue
        Wait-Process -Id $entry.ProcessId -Timeout 3 -ErrorAction SilentlyContinue
    }
}

if (Get-Process PanshFS -ErrorAction SilentlyContinue | Where-Object {
    $_.SessionId -eq $session -and ($_.Path -eq $app -or $_.Path -eq $upstream)
}) { exit 1 }
