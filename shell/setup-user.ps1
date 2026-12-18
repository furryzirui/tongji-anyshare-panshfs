param(
    [switch]$Remove,
    [switch]$ReplaceLocalBuild
)

$ErrorActionPreference = 'Stop'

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
        if ($installed -and $ReplaceLocalBuild) { $installed | Remove-AppxPackage }
        Add-AppxPackage -Path $msix -ForceUpdateFromAnyVersion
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

    Add-Type -Namespace Win32 -Name PanshShell -MemberDefinition @'
[DllImport("shell32.dll")] public static extern void SHChangeNotify(uint id, uint flags, IntPtr item1, IntPtr item2);
'@
    [Win32.PanshShell]::SHChangeNotify(0x08000000, 0, [IntPtr]::Zero, [IntPtr]::Zero)
} catch {
    Write-Error -Message $_.Exception.Message -ErrorAction Continue
    exit 1
}
