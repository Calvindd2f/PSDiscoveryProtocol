$module = 'PSDiscoveryProtocol'
New-Item -Path $module -Type Directory
Set-Location $module
git init

$ver = dotnet --version

New-Item -Path 'src' -Type Directory
New-Item -Path 'Output' -Type Directory
New-Item -Path 'Tests' -Type Directory
New-Item -Path $module -Type Directory

Set-Location 'src'
dotnet new classlib --name $module
Move-Item -Path .\$module\* -Destination .\
dotnet new globaljson --sdk-version $ver
dotnet add package PowerShellStandard.Library --version 7.0.0-preview.1