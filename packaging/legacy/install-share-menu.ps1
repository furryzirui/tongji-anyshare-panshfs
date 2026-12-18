param(
    [string]$Mount = "P:",
    [switch]$NoScope
)
$ErrorActionPreference = "Stop"

$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$script = Join-Path $root 'panshfs_main.py'
$ico = Join-Path $root "panshfs.ico"

$python = (Get-Command python.exe).Source
$pythonw = Join-Path (Split-Path $python) "pythonw.exe"
if (-not (Test-Path $pythonw)) { $pythonw = $python }
if (-not (Test-Path $ico)) { & $python (Join-Path $PSScriptRoot 'make_icon.py') | Out-Null }

$cmd = '"' + $pythonw + '" "' + $script + '" --mount "' + $Mount + '" --share "%1"'
$iconValue = if (Test-Path $ico) { '"' + $ico + '"' } else { '"' + $pythonw + '",0' }
$applies = 'System.ItemPathDisplay:~<"' + $Mount + '"'

$base = 'HKCU:\Software\Classes\AllFilesystemObjects\shell\PanshShare'
New-Item -Path $base -Force | Out-Null
Set-ItemProperty -Path $base -Name MUIVerb -Value "PanshFS 分享…"
Set-ItemProperty -Path $base -Name Icon -Value $iconValue
Set-ItemProperty -Path $base -Name MultiSelectModel -Value "Single"
if ($NoScope) {
    Remove-ItemProperty -Path $base -Name AppliesTo -ErrorAction SilentlyContinue
} else {
    Set-ItemProperty -Path $base -Name AppliesTo -Value $applies
}

$cmdKey = Join-Path $base "command"
New-Item -Path $cmdKey -Force | Out-Null
Set-Item -Path $cmdKey -Value $cmd

Add-Type -Namespace Win32 -Name Shell -MemberDefinition @'
[DllImport("shell32.dll")] public static extern void SHChangeNotify(int eventId, int flags, IntPtr item1, IntPtr item2);
'@
[Win32.Shell]::SHChangeNotify(0x08000000, 0x0000, [IntPtr]::Zero, [IntPtr]::Zero)

Write-Host "已注册 PanshFS 分享菜单。" -ForegroundColor Green
Write-Host "在 P: 盘文件/文件夹上右键 -> 显示更多选项 -> PanshFS 分享…" -ForegroundColor Green
if ($NoScope) { Write-Host "（未启用 P: 盘范围过滤，弹窗会拒绝非 P: 路径）" -ForegroundColor Yellow }
