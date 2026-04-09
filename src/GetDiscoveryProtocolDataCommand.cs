using System;
using System.Management.Automation;

namespace PSDiscoveryProtocol;

[Cmdlet(VerbsCommon.Get, "DiscoveryProtocolData")]
[Alias("Parse-CDPPacket", "Parse-LLDPPacket")]
public class GetDiscoveryProtocolDataCommand : PSCmdlet
{
    [Parameter(Position = 0, Mandatory = true, ValueFromPipeline = true, ValueFromPipelineByPropertyName = true)]
    public DiscoveryProtocolPacket[] Packet { get; set; } = Array.Empty<DiscoveryProtocolPacket>();

    protected override void BeginProcessing()
    {
        if (MyInvocation != null && MyInvocation.MyCommand != null && MyInvocation.InvocationName != null)
        {
            if (!string.Equals(MyInvocation.InvocationName, MyInvocation.MyCommand.Name, StringComparison.OrdinalIgnoreCase))
            {
                WriteWarning($"{MyInvocation.InvocationName} has been deprecated, please use {MyInvocation.MyCommand.Name}");
            }
        }
    }

    protected override void ProcessRecord()
    {
        if (Packet == null) return;

        foreach (var item in Packet)
        {
            if (item.Fragment == null || item.Fragment.Length == 0)
            {
                WriteWarning("Packet does not contain frame bytes and was skipped.");
                continue;
            }

            PSObject? packetData = null;

            if (string.Equals(item.DiscoveryProtocolType, "CDP", StringComparison.OrdinalIgnoreCase))
            {
                packetData = ConvertFromCdpPacketCommand.Convert(item.Fragment);
            }
            else if (string.Equals(item.DiscoveryProtocolType, "LLDP", StringComparison.OrdinalIgnoreCase))
            {
                packetData = ConvertFromLldpPacketCommand.Convert(item.Fragment);
            }
            else
            {
                ThrowTerminatingError(new ErrorRecord(
                    new InvalidOperationException("No valid CDP or LLDP found in Packet"),
                    "InvalidPacketType",
                    ErrorCategory.InvalidData,
                    item));
            }

            if (packetData != null)
            {
                packetData.Properties.Add(new PSNoteProperty("Computer", item.MachineName));
                packetData.Properties.Add(new PSNoteProperty("Connection", item.Connection));
                packetData.Properties.Add(new PSNoteProperty("Interface", item.Interface));
                packetData.Properties.Add(new PSNoteProperty("Type", item.DiscoveryProtocolType));
                WriteObject(packetData);
            }
        }
    }
}
