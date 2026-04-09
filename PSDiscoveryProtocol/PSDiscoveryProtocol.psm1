Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

$moduleRoot = $PSScriptRoot
$targetFramework = if ($PSEdition -eq 'Desktop') { 'net48' } else { 'net8.0-windows' }
$dllPath = Join-Path -Path $moduleRoot -ChildPath ("bin\\{0}\\PSDiscoveryProtocol.dll" -f $targetFramework)

if (-not (Test-Path -LiteralPath $dllPath) -and $PSEdition -eq 'Core') {
    # Backward compatibility for older builds that still used net9.0 output.
    $fallback = Join-Path -Path $moduleRoot -ChildPath 'bin\\net9.0\\PSDiscoveryProtocol.dll'
    if (Test-Path -LiteralPath $fallback) {
        $dllPath = $fallback
    }
}

if (-not (Test-Path -LiteralPath $dllPath)) {
    throw "Unable to find binary module '$dllPath'. Run .\\build-module.ps1 first."
}

Import-Module -Name $dllPath -ErrorAction Stop | Out-Null