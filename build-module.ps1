[CmdletBinding()]
param(
    [ValidateSet('Debug', 'Release')]
    [string]$Configuration = 'Release'
)

$ErrorActionPreference = 'Stop'

$repoRoot = $PSScriptRoot
$projectPath = Join-Path -Path $repoRoot -ChildPath 'src\\PSDiscoveryProtocol.csproj'
$moduleRoot = Join-Path -Path $repoRoot -ChildPath 'PSDiscoveryProtocol'
$moduleBinRoot = Join-Path -Path $moduleRoot -ChildPath 'bin'
$targetFrameworks = @('net48', 'net8.0-windows')

Write-Host "Building $projectPath ($Configuration)..."
dotnet build $projectPath -c $Configuration

if (Test-Path -LiteralPath $moduleBinRoot) {
    Remove-Item -LiteralPath $moduleBinRoot -Recurse -Force
}

$null = New-Item -Path $moduleBinRoot -ItemType Directory -Force

foreach ($tfm in $targetFrameworks) {
    $sourcePath = Join-Path -Path $repoRoot -ChildPath ("src\\bin\\{0}\\{1}" -f $Configuration, $tfm)
    if (-not (Test-Path -LiteralPath $sourcePath)) {
        throw "Missing build output for $tfm at $sourcePath"
    }

    $destinationPath = Join-Path -Path $moduleBinRoot -ChildPath $tfm
    $null = New-Item -Path $destinationPath -ItemType Directory -Force
    Copy-Item -Path (Join-Path -Path $sourcePath -ChildPath '*') -Destination $destinationPath -Recurse -Force
}

Write-Host "Module binaries staged in $moduleBinRoot"