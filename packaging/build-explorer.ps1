param(
    [string]$Python = (Join-Path (Split-Path -Parent $PSScriptRoot) '.venv\Scripts\python.exe'),
    [switch]$SignForLocalTesting
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$src = Join-Path $root 'shell'
$work = Join-Path $root 'build\explorer'
$package = Join-Path $work 'package'
$destination = Join-Path $root 'dist\explorer'
New-Item -ItemType Directory -Force $work, $package, $destination | Out-Null

$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$vs = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (!$vs) { throw 'Install the Visual Studio C++ x64 build tools.' }
$sdk = Get-ChildItem (Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin') -Directory |
    Where-Object { $_.Name -match '^10\.\d+\.\d+\.\d+$' -and (Test-Path (Join-Path $_.FullName 'x64\makeappx.exe')) } |
    Sort-Object { [Version]$_.Name } -Descending | Select-Object -First 1
if (!$sdk) { throw 'Install the Windows SDK packaging tools.' }

& $Python (Join-Path $src 'make_assets.py') $package
if ($LASTEXITCODE -ne 0) { throw 'Could not generate the Explorer assets.' }
Copy-Item -LiteralPath (Join-Path $root 'panshfs.ico') -Destination $work -Force
Copy-Item -LiteralPath (Join-Path $work 'unlocked-corner.ico') -Destination $destination -Force
Copy-Item -LiteralPath (Join-Path $src 'AppxManifest.xml') -Destination $package -Force

$env:PANSHFS_VSDEVCMD = Join-Path $vs 'Common7\Tools\VsDevCmd.bat'
$env:PANSHFS_SHELL_SRC = $src
$env:PANSHFS_SHELL_OUTPUT = $destination
Push-Location $work
try {
    & (Join-Path $src 'compile.cmd')
    if ($LASTEXITCODE -ne 0) { throw 'The Explorer extension did not compile.' }
} finally {
    Pop-Location
}

$msix = Join-Path $destination 'PanshFS.Explorer.msix'
if ($SignForLocalTesting) {
    $subject = 'CN=PanshFS Local Test'
    $cert = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert |
        Where-Object { $_.Subject -eq $subject -and $_.HasPrivateKey -and $_.NotAfter -gt (Get-Date).AddDays(7) } |
        Select-Object -First 1
    if (!$cert) {
        $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject $subject -FriendlyName 'PanshFS local MSIX testing' `
            -CertStoreLocation Cert:\CurrentUser\My -KeyExportPolicy NonExportable -NotAfter (Get-Date).AddYears(1)
    }
    $signTool = Join-Path $sdk.FullName 'x64\signtool.exe'
    & $signTool sign /fd SHA256 /sha1 $cert.Thumbprint (Join-Path $destination 'PanshExplorer.dll')
    if ($LASTEXITCODE -ne 0) { throw 'Could not sign the Explorer property handler.' }
    Export-Certificate -Cert $cert -FilePath (Join-Path $destination 'PanshFS-LocalTest.cer') | Out-Null
}

Copy-Item -LiteralPath (Join-Path $destination 'PanshExplorer.dll'), (Join-Path $destination 'PanshExplorerHost.exe') -Destination $package -Force
& (Join-Path $sdk.FullName 'x64\makeappx.exe') pack /o /d $package /p $msix
if ($LASTEXITCODE -ne 0) { throw 'Could not create the Explorer identity package.' }
Copy-Item -LiteralPath (Join-Path $src 'setup-machine.ps1'), (Join-Path $src 'setup-user.ps1'),
    (Join-Path $src 'stop-preview.ps1') -Destination $destination -Force

if ($SignForLocalTesting) {
    & $signTool sign /fd SHA256 /sha1 $cert.Thumbprint $msix
    if ($LASTEXITCODE -ne 0) { throw 'Could not sign the Explorer identity package.' }
}

Write-Output $destination
