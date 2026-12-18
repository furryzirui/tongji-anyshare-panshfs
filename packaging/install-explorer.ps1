param([switch]$Uninstall)

$ErrorActionPreference = 'Stop'
$root = Join-Path (Split-Path -Parent $PSScriptRoot) 'dist\explorer'
$windowsPowerShell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$mode = if ($Uninstall) { ' -Remove' } else { '' }

function Invoke-Registration([string]$Name, [bool]$Elevated) {
    $script = Join-Path $root $Name
    $replace = if (!$Uninstall -and !$Elevated) { ' -ReplaceLocalBuild' } else { '' }
    $parameters = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$script`"$mode$replace"
    $launch = @{ FilePath = $windowsPowerShell; ArgumentList = $parameters; WindowStyle = 'Hidden'; PassThru = $true; Wait = $true }
    if ($Elevated) { $launch.Verb = 'RunAs' }
    $process = Start-Process @launch
    if ($process.ExitCode -ne 0) { throw "$Name failed with exit code $($process.ExitCode)." }
}

if ($Uninstall) {
    Invoke-Registration 'setup-user.ps1' $false
    Invoke-Registration 'setup-machine.ps1' $true
} else {
    Invoke-Registration 'setup-machine.ps1' $true
    Invoke-Registration 'setup-user.ps1' $false
    Get-AppxPackage -Name PanshFS.Explorer | Select-Object Name, Version, Status
}
