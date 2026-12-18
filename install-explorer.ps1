param(
    [switch]$Uninstall
)

$ErrorActionPreference = 'Stop'
$app = Join-Path $env:LOCALAPPDATA 'Programs\PanshFS Test'
$installed = Get-AppxPackage -Name PanshFS.Explorer
$root = Join-Path $PSScriptRoot 'dist\explorer'
$msix = Join-Path $root 'PanshFS.Explorer.msix'
$windowsPowerShell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'

if (!$Uninstall) {
    if (!(Test-Path -LiteralPath (Join-Path $app 'PanshFS.exe'))) { throw 'PanshFS.exe is missing from the app directory.' }
    foreach ($file in 'PanshExplorer.dll','PanshFS.Explorer.msix','PanshFS-LocalTest.cer') {
        if (!(Test-Path -LiteralPath (Join-Path $root $file))) { throw "Missing Explorer build output: $file" }
    }
}

# The elevated script installs the in-process DLL to Program Files. Explorer may
# load it for any user, so a per-user writable DLL path must not go in HKLM.
$helper = Join-Path $PSScriptRoot 'shell\register-overlay.ps1'
$overlayRegistry = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\ShellIconOverlayIdentifiers\PanshFS Encrypted'
$isRegistered = Test-Path -LiteralPath $overlayRegistry
$publicCert = Join-Path $root 'PanshFS-LocalTest.cer'
$overlayClass = 'HKLM:\SOFTWARE\Classes\CLSID\{f5098638-f77c-46e1-86c0-a4555a17699d}\InprocServer32'
$currentOverlay = Get-ItemPropertyValue -LiteralPath $overlayClass -Name '(default)' -ErrorAction SilentlyContinue
$sameOverlay = $false
if (!$Uninstall -and $isRegistered -and $currentOverlay -and (Test-Path -LiteralPath $currentOverlay)) {
    $cert = Get-PfxCertificate -FilePath $publicCert
    $trusted = "Cert:\LocalMachine\TrustedPeople\$($cert.Thumbprint)"
    $sameOverlay = (Test-Path -LiteralPath $trusted) -and
        (Get-FileHash -LiteralPath $currentOverlay).Hash -eq (Get-FileHash -LiteralPath (Join-Path $root 'PanshExplorer.dll')).Hash
}
if (($Uninstall -and $isRegistered) -or (!$Uninstall -and !$sameOverlay)) {
    $resultFile = [IO.Path]::GetTempFileName()
    try {
        $remove = if ($Uninstall) { '$true' } else { '$false' }
        $arguments = "& '$($helper.Replace("'", "''"))' -BuildDirectory '$($root.Replace("'", "''"))' " +
            "-Remove:$remove -ResultFile '$($resultFile.Replace("'", "''"))'"
        $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($arguments))
        $child = Start-Process -FilePath $windowsPowerShell -Verb RunAs -WindowStyle Hidden `
            -ArgumentList '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', $encoded -PassThru -Wait
        if ($child.ExitCode -ne 0 -or (Get-Content -LiteralPath $resultFile -Raw).Trim() -ne 'OK') {
            throw "Explorer extension setup failed: $(Get-Content -LiteralPath $resultFile -Raw)"
        }
    } finally {
        Remove-Item -LiteralPath $resultFile -ErrorAction SilentlyContinue
    }
}

if ($Uninstall) {
    if ($installed) { $installed | Remove-AppxPackage }
} else {
    Add-AppxPackage -Path $msix -ForceUpdateFromAnyVersion
    Get-AppxPackage -Name PanshFS.Explorer | Select-Object Name, Version, Status
    $oldVerb = 'HKCU:\Software\Classes\AllFilesystemObjects\shell\PanshShare'
    if (Test-Path -LiteralPath "$oldVerb\command") { Remove-Item -LiteralPath "$oldVerb\command" }
    if (Test-Path -LiteralPath $oldVerb) { Remove-Item -LiteralPath $oldVerb }
}

Add-Type -Namespace Win32 -Name PanshShell -MemberDefinition @'
[DllImport("shell32.dll")] public static extern void SHChangeNotify(uint id, uint flags, IntPtr item1, IntPtr item2);
'@
[Win32.PanshShell]::SHChangeNotify(0x08000000, 0, [IntPtr]::Zero, [IntPtr]::Zero)
