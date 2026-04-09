{
    RootModule = 'PSDiscoveryProtocol.dll'
    FunctionsToExport = @('Invoke-DiscoveryProtocolCapture', 'Get-DiscoveryProtocolData', 'ConvertFrom-CDPPacket', 'ConvertFrom-LLDPPacket', 'Export-Pcap')
    CmdletsToExport = @('Invoke-DiscoveryProtocolCapture', 'Get-DiscoveryProtocolData', 'ConvertFrom-CDPPacket', 'ConvertFrom-LLDPPacket', 'Export-Pcap')
    AliasesToExport = @('Invoke-DiscoveryProtocolCapture', 'Get-DiscoveryProtocolData', 'ConvertFrom-CDPPacket', 'ConvertFrom-LLDPPacket', 'Export-Pcap')
    Author 'Calvindd2f'
}