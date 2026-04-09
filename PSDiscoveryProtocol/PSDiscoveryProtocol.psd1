@{
    RootModule = 'PSDiscoveryProtocol.psm1'
    ModuleVersion = '1.0.0'
    GUID = 'd9cf00d4-d80a-4edf-a31f-6efa8f5ecb53'
    Author = 'Calvindd2f'
    Description = 'LLDP and CDP discovery packet capture and parser cmdlets.'
    PowerShellVersion = '5.1'
    DotNetFrameworkVersion = '4.8'
    CompatiblePSEditions = @('Desktop', 'Core')
    FunctionsToExport = @()
    CmdletsToExport = @(
        'Invoke-DiscoveryProtocolCapture',
        'Get-DiscoveryProtocolData',
        'ConvertFrom-CDPPacket',
        'ConvertFrom-LLDPPacket',
        'Export-Pcap'
    )
    AliasesToExport = @(
        'Capture-CDPPacket',
        'Capture-LLDPPacket',
        'Parse-CDPPacket',
        'Parse-LLDPPacket'
    )
    VariablesToExport = @()
    PrivateData = @{
        PSData = @{
            Tags = @('LLDP', 'CDP', 'Networking')
        }
    }
}