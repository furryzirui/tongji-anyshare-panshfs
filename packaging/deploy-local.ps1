$ErrorActionPreference = 'Stop'
$build = Join-Path (Split-Path -Parent $PSScriptRoot) 'dist\PanshFS'
$source = Join-Path $build 'PanshFS.exe'
if (!(Test-Path -LiteralPath $source)) { throw 'Build PanshFS with PyInstaller before deploying.' }

function IsMounted {
    return [bool](Get-PSDrive -Name P -PSProvider FileSystem -ErrorAction SilentlyContinue)
}

$old = Join-Path $env:LOCALAPPDATA 'Programs\PanshFS\PanshFS.exe'
$app = Join-Path $env:LOCALAPPDATA 'Programs\PanshFS Test'
$exe = Join-Path $app 'PanshFS.exe'
$current = @(Get-CimInstance Win32_Process -Filter "Name='PanshFS.exe'" |
    Where-Object { $_.ExecutablePath -eq $old -or $_.ExecutablePath -eq $exe })
if ((IsMounted) -and !($current | Where-Object { $_.CommandLine -match '(?:^|\s)--fs(?:\s|$)' })) {
    throw 'The P: drive is occupied by a different process.'
}
$wasOld = [bool]($current | Where-Object ExecutablePath -eq $old)
$wasPreview = [bool]($current | Where-Object ExecutablePath -eq $exe)
$tray = $null
if ($current) {
    $stop = Start-Process -FilePath $current[0].ExecutablePath -ArgumentList '--stop' `
        -WindowStyle Hidden -PassThru -Wait
    if ($stop.ExitCode -ne 0) { throw 'PanshFS stop request failed.' }
    for ($i = 0; $i -lt 45 -and (IsMounted); $i++) { Start-Sleep -Seconds 1 }
    if (IsMounted) { throw 'PanshFS is still closing the drive. Let any pending operations finish, then retry.' }
    foreach ($process in $current) {
        if ($process.CommandLine -match '(?:^|\s)--tray(?:\s|$)') {
            Stop-Process -Id $process.ProcessId -ErrorAction SilentlyContinue
        }
    }
    foreach ($process in $current) {
        if ($process.CommandLine -match '(?:^|\s)--(?:fs|tray)(?:\s|$)') {
            Wait-Process -Id $process.ProcessId -Timeout 10 -ErrorAction SilentlyContinue
        }
    }
}

try {
    New-Item -ItemType Directory -Path $app -Force | Out-Null
    for ($attempt = 0; $attempt -lt 20; $attempt++) {
        try {
            Copy-Item -Path (Join-Path $build '*') -Destination $app -Recurse -Force
            break
        } catch [IO.IOException] {
            if ($attempt -eq 19) { throw }
            Start-Sleep -Milliseconds 500
        }
    }
    & (Join-Path $PSScriptRoot 'install-explorer.ps1')

    $tray = Start-Process -FilePath $exe -ArgumentList '--tray' -WorkingDirectory $app -WindowStyle Hidden -PassThru
    for ($i = 0; $i -lt 50 -and !(IsMounted) -and !$tray.HasExited; $i++) { Start-Sleep -Seconds 1 }
    if (!(IsMounted) -or $tray.HasExited) { throw 'The preview did not mount P:. Check the PanshFS logs.' }

    $startMenu = [Environment]::GetFolderPath('Programs')
    $shortcutPath = Join-Path $startMenu 'PanshFS 测试版.lnk'
    $shortcut = (New-Object -ComObject WScript.Shell).CreateShortcut($shortcutPath)
    $shortcut.TargetPath = $exe
    $shortcut.Arguments = '--tray'
    $shortcut.WorkingDirectory = $app
    $shortcut.Save()

    $startup = Join-Path ([Environment]::GetFolderPath('Startup')) 'PanshFS.lnk'
    if (Test-Path -LiteralPath $startup) {
        $startupLink = (New-Object -ComObject WScript.Shell).CreateShortcut($startup)
        if ($startupLink.TargetPath -eq $old -or $startupLink.TargetPath -eq $exe) {
            $startupLink.TargetPath = $exe
            $startupLink.Arguments = '--tray'
            $startupLink.WorkingDirectory = $app
            $startupLink.Save()
        }
    }

    Get-CimInstance Win32_Process -Filter "Name='PanshFS.exe'" |
        Where-Object ExecutablePath -eq $exe | Select-Object ProcessId, ExecutablePath | Format-Table -AutoSize
} catch {
    if ($tray -and !$tray.HasExited -and !(IsMounted)) {
        Stop-Process -Id $tray.Id -ErrorAction SilentlyContinue
    }
    if ($wasOld -and !(IsMounted)) {
        Start-Process -FilePath $old -ArgumentList '--tray' -WindowStyle Hidden
    } elseif ($wasPreview -and !(IsMounted)) {
        Start-Process -FilePath $exe -ArgumentList '--tray' -WindowStyle Hidden
    }
    throw
}
