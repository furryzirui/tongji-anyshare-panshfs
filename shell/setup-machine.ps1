param(
    [switch]$Remove,
    [switch]$Check
)

$ErrorActionPreference = 'Stop'
# The x86 setup may elevate x86 PowerShell. The native child inherits the
# same token and writes the registry view that 64-bit Explorer reads.
if (![Environment]::Is64BitProcess) {
    $native = Join-Path $env:SystemRoot 'Sysnative\WindowsPowerShell\v1.0\powershell.exe'
    $arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $PSCommandPath + '"'
    if ($Check) { $arguments += ' -Check' }
    if ($Remove) { $arguments += ' -Remove' }
    $child = Start-Process -FilePath $native -ArgumentList $arguments -WindowStyle Hidden -PassThru -Wait
    exit $child.ExitCode
}
$identity = '{4dcfde99-445b-41fb-bdf8-4f720b25dcda}'
$handlers = 'SOFTWARE\Classes\*\shellex\PropertySheetHandlers'
$classes = "HKLM:\SOFTWARE\Classes\CLSID\$identity"
$oldOverlay = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\ShellIconOverlayIdentifiers\PanshFS Encrypted'
$overlayIdentity = '{f5098638-f77c-46e1-86c0-a4555a17699d}'
$overlayClass = "HKLM:\SOFTWARE\Classes\CLSID\$overlayIdentity"
$previousOverlay = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\ShellIconOverlayIdentifiers\PanshFS Unlocked'
# Keep the overlay eligible in Explorer's limited set of overlay slots.
$newOverlay = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\ShellIconOverlayIdentifiers\ PanshFS Unlocked'
$destination = Join-Path $env:ProgramFiles 'PanshFS Explorer'
$certFile = Join-Path $PSScriptRoot 'PanshFS-LocalTest.cer'
$msix = Join-Path $PSScriptRoot 'PanshFS.Explorer.msix'
$dllSource = Join-Path $PSScriptRoot 'PanshExplorer.dll'
$badgeSource = Join-Path $PSScriptRoot 'unlocked-corner.ico'
$badge = Join-Path $destination 'unlocked-corner.ico'

function Remove-OwnedClass([string]$Class) {
    if (Test-Path -LiteralPath "$Class\InprocServer32") { Remove-Item -LiteralPath "$Class\InprocServer32" }
    if (Test-Path -LiteralPath $Class) { Remove-Item -LiteralPath $Class }
}

function Register-Class([string]$Class, [string]$Name, [string]$Module) {
    New-Item -Path $Class -Force | Out-Null
    Set-Item -LiteralPath $Class -Value $Name
    New-Item -Path "$Class\InprocServer32" -Force | Out-Null
    Set-Item -LiteralPath "$Class\InprocServer32" -Value $Module
    New-ItemProperty -LiteralPath "$Class\InprocServer32" -Name ThreadingModel -Value Apartment -Force | Out-Null
}

function HasWinFsp {
    $where = Get-ItemPropertyValue 'HKLM:\SOFTWARE\WOW6432Node\WinFsp' 'InstallDir' -ErrorAction SilentlyContinue
    if (!$where) { return $false }
    $dll = Join-Path $where 'bin\winfsp-x64.dll'
    return (Test-Path -LiteralPath $dll) -and (Get-Item -LiteralPath $dll).VersionInfo.FileMajorPart -ge 2
}

function GetPreviewDll {
    $hash = (Get-FileHash -LiteralPath $dllSource).Hash.Substring(0, 16)
    return (Join-Path $destination "PanshStatus-$hash.dll")
}

if ($Check) {
    $dll = GetPreviewDll
    $registered = Get-ItemPropertyValue -LiteralPath "$classes\InprocServer32" -Name '(default)' -ErrorAction SilentlyContinue
    $overlayDll = Get-ItemPropertyValue -LiteralPath "$overlayClass\InprocServer32" -Name '(default)' -ErrorAction SilentlyContinue
    $handlerKey = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($handlers + '\PanshFSStatus')
    $handlerId = if ($handlerKey) { $handlerKey.GetValue(''); $handlerKey.Dispose() }
    if ((HasWinFsp) -and !(Test-Path -LiteralPath $oldOverlay) -and $registered -eq $dll -and $handlerId -eq $identity `
        -and (Test-Path -LiteralPath $newOverlay) -and $overlayDll -eq $dll `
        -and (Test-Path -LiteralPath $dll) -and (Test-Path -LiteralPath $badge) `
        -and (Get-FileHash -LiteralPath $badge).Hash -eq (Get-FileHash -LiteralPath $badgeSource).Hash `
        -and (Get-AuthenticodeSignature -LiteralPath $msix).Status -eq 'Valid') {
        exit 0
    }
    exit 1
}

try {
    if ($Remove) {
        $handlerParent = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($handlers, $true)
        if ($handlerParent) { $handlerParent.DeleteSubKey('PanshFSStatus', $false); $handlerParent.Dispose() }
        Remove-OwnedClass $classes
        if (Test-Path -LiteralPath $newOverlay) { Remove-Item -LiteralPath $newOverlay }
        Remove-OwnedClass $overlayClass
        if (Test-Path -LiteralPath $badge) { Remove-Item -LiteralPath $badge }
    } else {
        $cert = Get-PfxCertificate -FilePath $certFile
        if ($cert.Subject -ne 'CN=PanshFS Local Test') { throw 'Unexpected local package certificate.' }
        $signer = (Get-AuthenticodeSignature -LiteralPath $msix).SignerCertificate
        if (!$signer -or $signer.Thumbprint -ne $cert.Thumbprint) { throw 'MSIX certificate mismatch.' }

        if (!(HasWinFsp)) {
            $msi = Join-Path $PSScriptRoot 'winfsp-2.2.26323.msi'
            if ((Get-FileHash -LiteralPath $msi).Hash -ne '36CE01F9EEDBBE6842B7FB4BEDC79D7D4F71983E8ACEB6877B46A07B331C7E19') {
                throw 'WinFsp installer checksum mismatch.'
            }
            $driver = Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\msiexec.exe') `
                -ArgumentList ('/i "' + $msi + '" /qn /norestart') -WindowStyle Hidden -PassThru -Wait
            if ($driver.ExitCode -in 1641, 3010) { exit 3010 }
            if ($driver.ExitCode -ne 0 -or !(HasWinFsp)) { throw "WinFsp setup failed ($($driver.ExitCode))." }
        }

        $trusted = "Cert:\LocalMachine\TrustedPeople\$($cert.Thumbprint)"
        if (!(Test-Path -LiteralPath $trusted)) {
            Import-Certificate -FilePath $certFile -CertStoreLocation Cert:\LocalMachine\TrustedPeople | Out-Null
        }
        if ((Get-AuthenticodeSignature -LiteralPath $msix).Status -ne 'Valid') { throw 'MSIX signature is invalid.' }

        $hash = (Get-FileHash -LiteralPath $dllSource).Hash
        $dllSignature = Get-AuthenticodeSignature -LiteralPath $dllSource
        if ($dllSignature.Status -ne 'Valid' -or $dllSignature.SignerCertificate.Thumbprint -ne $cert.Thumbprint) {
            throw 'Explorer DLL signature is invalid.'
        }
        $dll = GetPreviewDll
        New-Item -ItemType Directory -Path $destination -Force | Out-Null
        if (!(Test-Path -LiteralPath $dll) -or (Get-FileHash -LiteralPath $dll).Hash -ne $hash) {
            Copy-Item -LiteralPath $dllSource -Destination $dll -Force
        }
        Register-Class $classes 'PanshFS Encryption Status' $dll
        [Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Classes\*\shellex\PropertySheetHandlers\PanshFSStatus', '', $identity)
        Copy-Item -LiteralPath $badgeSource -Destination $badge -Force
        Register-Class $overlayClass 'PanshFS Unlocked Overlay' $dll
        New-Item -Path $newOverlay -Force | Out-Null
        Set-Item -LiteralPath $newOverlay -Value $overlayIdentity
    }

    foreach ($entry in $oldOverlay, $previousOverlay) {
        if (Test-Path -LiteralPath $entry) { Remove-Item -LiteralPath $entry }
    }

    # Explorer can keep older DLLs open until it exits.
    if (Test-Path -LiteralPath $destination) {
        Get-ChildItem -LiteralPath $destination -File | Where-Object {
            $_.Name -match '^Pansh(Explorer(?:-[0-9A-F]+)?|Status-[0-9A-F]+)\.dll$' -and ($Remove -or $_.FullName -ne $dll)
        } | ForEach-Object { Remove-Item -LiteralPath $_.FullName -ErrorAction SilentlyContinue }
    }
} catch {
    Write-Error -Message $_.Exception.Message -ErrorAction Continue
    exit 1
}
