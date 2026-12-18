$ErrorActionPreference = "Stop"

$keys = @(
    'HKCU:\Software\Classes\AllFilesystemObjects\shell\PanshShare',
    'HKCU:\Software\Classes\Directory\shell\PanshShare',
    'HKCU:\Software\Classes\*\shell\PanshShare'
)
foreach ($key in $keys) {
    if (Test-Path $key) {
        Remove-Item -Path $key -Recurse -Force
    }
}

Add-Type -Namespace Win32 -Name Shell -MemberDefinition @'
[DllImport("shell32.dll")] public static extern void SHChangeNotify(int eventId, int flags, IntPtr item1, IntPtr item2);
'@
[Win32.Shell]::SHChangeNotify(0x08000000, 0x0000, [IntPtr]::Zero, [IntPtr]::Zero)

Write-Host "已移除 PanshFS 分享菜单。" -ForegroundColor Green
