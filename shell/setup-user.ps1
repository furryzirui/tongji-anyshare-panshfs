param(
    [switch]$Remove,
    [switch]$ReplaceLocalBuild
)

$ErrorActionPreference = 'Stop'
function Set-EncryptedFileAssociation([bool]$RemoveAssociation, [string]$App) {
    $classes = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Software\Classes', $true)
    $progId = 'PanshFS.EncryptedFile'
    try {
        if ($RemoveAssociation) {
            $extension = $classes.OpenSubKey('.psfenc', $true)
            if ($extension) {
                try {
                    if ($extension.GetValue('') -eq $progId) { $extension.DeleteValue('', $false) }
                    $alternate = $extension.OpenSubKey('OpenWithProgids', $true)
                    if ($alternate) { $alternate.DeleteValue($progId, $false); $alternate.Dispose() }
                } finally { $extension.Dispose() }
            }
            $classes.DeleteSubKeyTree($progId, $false)
            return
        }
        $extension = $classes.CreateSubKey('.psfenc')
        try {
            if (!$extension.GetValue('')) { $extension.SetValue('', $progId) }
            $alternate = $extension.CreateSubKey('OpenWithProgids')
            try { $alternate.SetValue($progId, '') } finally { $alternate.Dispose() }
        } finally { $extension.Dispose() }
        $title = $classes.CreateSubKey($progId)
        try {
            $title.SetValue('', 'PanshFS Encrypted File')
            $title.SetValue('AlwaysShowExt', '')
            $title.SetValue('InfoTip', 'PanshFS encrypted file. Double-click to open encryption settings for this file.')
        } finally { $title.Dispose() }
        $icon = $classes.CreateSubKey("$progId\DefaultIcon")
        try { $icon.SetValue('', "`"$App`",0") } finally { $icon.Dispose() }
        $open = $classes.CreateSubKey("$progId\shell\open\command")
        try { $open.SetValue('', "`"$App`" --open-encrypted `"%1`"") } finally { $open.Dispose() }
    } finally { $classes.Dispose() }
}

try {
    $app = Join-Path $env:LOCALAPPDATA 'Programs\PanshFS Test\PanshFS.exe'
    $startup = Join-Path ([Environment]::GetFolderPath('Startup')) 'PanshFS.lnk'
    $oldApp = Join-Path $env:LOCALAPPDATA 'Programs\PanshFS\PanshFS.exe'
    $installed = Get-AppxPackage -Name PanshFS.Explorer
    if ($Remove) {
        if ($installed) { $installed | Remove-AppxPackage }
        Set-EncryptedFileAssociation $true $app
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
        Set-EncryptedFileAssociation $false $app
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
