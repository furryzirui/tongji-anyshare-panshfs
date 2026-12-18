param(
    [string]$Python = (Join-Path $PSScriptRoot '.venv\Scripts\python.exe'),
    [string]$Compiler,
    [switch]$SkipPyInstaller
)

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
if (!$Compiler) {
    $Compiler = @(
        (Get-Command ISCC.exe -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source),
        (Join-Path ${env:ProgramFiles(x86)} 'Inno Setup 6\ISCC.exe'),
        (Join-Path $env:ProgramFiles 'Inno Setup 6\ISCC.exe'),
        (Join-Path $root 'build\inno\ISCC.exe')
    ) | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -First 1
}
if (!$Compiler) { throw 'Install Inno Setup 6.5 or specify -Compiler.' }
$Compiler = (Resolve-Path -LiteralPath $Compiler).ProviderPath

Push-Location $root
try {
    if (!$SkipPyInstaller) {
        & $Python -m PyInstaller --noconfirm --log-level WARN packaging/PanshFS.spec
        if ($LASTEXITCODE) { throw 'PyInstaller build failed.' }
    }
    & (Join-Path $root 'packaging\build-explorer.ps1') -Python $Python -SignForLocalTesting

    $vendor = Join-Path $root 'vendor'
    New-Item -ItemType Directory -Path $vendor -Force | Out-Null
    $msi = Join-Path $vendor 'winfsp-2.2.26323.msi'
    if (!(Test-Path -LiteralPath $msi)) {
        $url = 'https://github.com/winfsp/winfsp/releases/download/v2.2/winfsp-2.2.26323.msi'
        Invoke-WebRequest -Uri $url -OutFile $msi -UseBasicParsing
    }
    if ((Get-FileHash -LiteralPath $msi).Hash -ne '36CE01F9EEDBBE6842B7FB4BEDC79D7D4F71983E8ACEB6877B46A07B331C7E19') {
        throw 'WinFsp MSI hash mismatch.'
    }

    $installer = Join-Path $root 'packaging\installer.iss'
    & $Compiler /Qp $installer
    if ($LASTEXITCODE) { throw 'Inno Setup build failed.' }
    $version = ([regex]::Match((Get-Content -LiteralPath $installer -Raw), '#define AppVersion "([\d.]+)"')).Groups[1].Value
    Get-FileHash -LiteralPath "dist\PanshFS-Setup-$version-Preview-x64.exe"
} finally {
    Pop-Location
}
