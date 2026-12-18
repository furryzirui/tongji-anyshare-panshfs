param(
    [switch]$Remove,
    [switch]$ReplaceLocalBuild
)

$ErrorActionPreference = 'Stop'
if (![Environment]::Is64BitProcess) {
    [Console]::Error.WriteLine('PanshFS shell setup requires 64-bit Windows PowerShell.')
    exit 2
}

try {
    $app = Join-Path $env:LOCALAPPDATA 'Programs\PanshFS Test\PanshFS.exe'
    $startup = Join-Path ([Environment]::GetFolderPath('Startup')) 'PanshFS.lnk'
    $oldApp = Join-Path $env:LOCALAPPDATA 'Programs\PanshFS\PanshFS.exe'
    $installed = Get-AppxPackage -Name PanshFS.Explorer
    if ($Remove) {
        $association = Start-Process -FilePath $app -ArgumentList '--unregister-file-type' -Wait -PassThru -WindowStyle Hidden
        if ($association.ExitCode -ne 0) { throw 'Could not remove the .psfenc file type.' }
        if ($installed) { $installed | Remove-AppxPackage }
        if (Test-Path -LiteralPath $startup) {
            $link = (New-Object -ComObject WScript.Shell).CreateShortcut($startup)
            if ($link.TargetPath -eq $app -and (Test-Path -LiteralPath $oldApp)) {
                $link.TargetPath = $oldApp
                $link.WorkingDirectory = Split-Path $oldApp
                $link.Save()
            }
        }
    } else {
        $msix = Join-Path $PSScriptRoot 'PanshFS.Explorer.msix'
        try {
            Add-AppxPackage -Path $msix -ForceUpdateFromAnyVersion -ForceTargetApplicationShutdown
        } catch {
            # Windows requires removal first only when the same package version
            # was rebuilt with different contents (0x80073CFB).
            if (!$ReplaceLocalBuild -or !$installed -or $_.Exception.Message -notmatch '0x80073CFB') { throw }
            $installed | Remove-AppxPackage
            Add-AppxPackage -Path $msix -ForceUpdateFromAnyVersion -ForceTargetApplicationShutdown
        }
        $installed = Get-AppxPackage -Name PanshFS.Explorer
        if (!$installed -or $installed.Status -ne 'Ok') { throw 'Explorer package registration failed.' }
        $association = Start-Process -FilePath $app -ArgumentList '--register-file-type' -Wait -PassThru -WindowStyle Hidden
        if ($association.ExitCode -ne 0) { throw 'Could not register the .psfenc file type.' }
        $classicVerb = 'HKCU:\Software\Classes\AllFilesystemObjects\shell\PanshShare'
        if (Test-Path -LiteralPath "$classicVerb\command") { Remove-Item -LiteralPath "$classicVerb\command" }
        if (Test-Path -LiteralPath $classicVerb) { Remove-Item -LiteralPath $classicVerb }
        if (Test-Path -LiteralPath $startup) {
            $link = (New-Object -ComObject WScript.Shell).CreateShortcut($startup)
            if ($link.TargetPath -eq $oldApp) {
                $link.TargetPath = $app
                $link.Arguments = '--tray'
                $link.WorkingDirectory = Split-Path $app
                $link.Save()
            }
        }
    }
} catch {
    Write-Error -Message $_.Exception.Message -ErrorAction Continue
    exit 1
}
