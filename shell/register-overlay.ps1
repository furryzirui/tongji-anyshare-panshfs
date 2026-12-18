param(
    [switch]$Remove,
    [Parameter(Mandatory)] [string]$BuildDirectory,
    [string]$ResultFile
)

$ErrorActionPreference = 'Stop'
$identity = '{f5098638-f77c-46e1-86c0-a4555a17699d}'
$classes = "Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Classes\CLSID\$identity"
$overlay = 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\ShellIconOverlayIdentifiers\PanshFS Encrypted'
$destination = Join-Path $env:ProgramFiles 'PanshFS Explorer'
$code = 0
try {
    if ($Remove) {
        if (Test-Path -LiteralPath $overlay) { Remove-Item -LiteralPath $overlay }
        if (Test-Path -LiteralPath "$classes\InprocServer32") { Remove-Item -LiteralPath "$classes\InprocServer32" }
        if (Test-Path -LiteralPath $classes) { Remove-Item -LiteralPath $classes }
        $publicCert = Join-Path $destination 'PanshFS-LocalTest.cer'
        if (Test-Path -LiteralPath $publicCert) {
            $cert = Get-PfxCertificate -FilePath $publicCert
            $trusted = "Cert:\LocalMachine\TrustedPeople\$($cert.Thumbprint)"
            if ($cert.Subject -eq 'CN=PanshFS Local Test' -and (Test-Path -LiteralPath $trusted)) {
                Remove-Item -LiteralPath $trusted
            }
        }
    } else {
        $expectedCert = Join-Path $BuildDirectory 'PanshFS-LocalTest.cer'
        $cert = Get-PfxCertificate -FilePath $expectedCert
        if ($cert.Subject -ne 'CN=PanshFS Local Test') { throw 'Unexpected package signature identity.' }
        New-Item -ItemType Directory -Path $destination -Force | Out-Null
        $dllSource = Join-Path $BuildDirectory 'PanshExplorer.dll'
        $hash = (Get-FileHash -LiteralPath $dllSource).Hash.Substring(0, 16)
        $dll = Join-Path $destination "PanshExplorer-$hash.dll"
        if (!(Test-Path -LiteralPath $dll)) { Copy-Item -LiteralPath $dllSource -Destination $dll }
        Copy-Item -LiteralPath $expectedCert -Destination $destination -Force
        $publicCert = Join-Path $destination 'PanshFS-LocalTest.cer'
        $trusted = "Cert:\LocalMachine\TrustedPeople\$($cert.Thumbprint)"
        if (!(Test-Path -LiteralPath $trusted)) {
            Import-Certificate -FilePath $publicCert -CertStoreLocation Cert:\LocalMachine\TrustedPeople | Out-Null
        }
        New-Item -Path $classes -Value 'PanshFS Encryption Overlay' -Force | Out-Null
        New-Item -Path "$classes\InprocServer32" -Value $dll -Force | Out-Null
        New-ItemProperty -LiteralPath "$classes\InprocServer32" -Name ThreadingModel -Value Apartment -Force | Out-Null
        New-Item -Path $overlay -Value $identity -Force | Out-Null
    }
    $result = 'OK'
} catch {
    $result = $_.Exception.Message
    $code = 1
}
if ($ResultFile) { Set-Content -LiteralPath $ResultFile -Value $result -Encoding UTF8 }
if ($code) { Write-Error -Message $result -ErrorAction Continue }
exit $code
