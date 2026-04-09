using System;
using System.Collections.Generic;
using System.Management.Automation;
using System.Net;
using System.Text;
using System.Buffers.Binary;

namespace PSDiscoveryProtocol;

[Cmdlet(VerbsData.ConvertFrom, "CDPPacket")]
public class ConvertFromCdpPacketCommand : PSCmdlet
{
    [Parameter(Position = 0, Mandatory = true)]
    public byte[] Packet { get; set; } = Array.Empty<byte>();

    protected override void ProcessRecord()
    {
        var result = Convert(Packet);
        if (result != null) WriteObject(result);
    }

    public static PSObject? Convert(byte[] Packet)
    {
        if (Packet == null || Packet.Length < 26) return null;

        ReadOnlySpan<byte> packetSpan = Packet.AsSpan();

        var properties = new Dictionary<string, object>();

        int offset = 26; // start of TLVs

        var tlvNames = new Dictionary<int, string>
        {
            { 0x0001, "Device" },
            { 0x0002, "IPAddress" },
            { 0x0003, "Port" },
            { 0x0006, "Model" },
            { 0x000A, "VLAN" },
            { 0x0016, "Management" }
        };

        var typeString = new HashSet<int> { 0x0001, 0x0003, 0x0006 };
        var typeAddress = new HashSet<int> { 0x0002, 0x0016 };
        const int typeInt = 0x000A;

        const long ipv4 = 0xCC;
        const long ipv6 = unchecked((long)0xAAAA0300000086DD);

        while (offset + 4 <= packetSpan.Length)
        {
            int tlvType = BinaryPrimitives.ReadUInt16BigEndian(packetSpan.Slice(offset, 2));
            int tlvLength = BinaryPrimitives.ReadUInt16BigEndian(packetSpan.Slice(offset + 2, 2));

            if (tlvLength < 4 || offset + tlvLength > packetSpan.Length) break;

            var tlvData = packetSpan.Slice(offset + 4, tlvLength - 4);
            
            if (tlvNames.TryGetValue(tlvType, out string? name))
            {
                if (typeString.Contains(tlvType))
                {
                    properties[name] = Encoding.ASCII.GetString(tlvData.ToArray());
                }
                else if (typeAddress.Contains(tlvType))
                {
                    if (tlvData.Length >= 4)
                    {
                        uint numAddresses = BinaryPrimitives.ReadUInt32BigEndian(tlvData.Slice(0, 4));
                        var addresses = new List<string>();
                        int addrOffset = 4;

                        for (int i = 0; i < numAddresses; i++)
                        {
                            if (addrOffset + 2 > tlvData.Length) break;
                            byte pType = tlvData[addrOffset++];
                            byte pLen = tlvData[addrOffset++];
                            
                            long pProtocol = 0;
                            if (pLen == 1 && addrOffset + 1 <= tlvData.Length)
                            {
                                pProtocol = tlvData[addrOffset++];
                            }
                            else if (pLen == 8 && addrOffset + 8 <= tlvData.Length)
                            {
                                pProtocol = BinaryPrimitives.ReadInt64BigEndian(tlvData.Slice(addrOffset, 8));
                                addrOffset += 8;
                            }
                            else
                            {
                                addrOffset += pLen; 
                            }

                            if (addrOffset + 2 > tlvData.Length) break;
                            int aLen = BinaryPrimitives.ReadUInt16BigEndian(tlvData.Slice(addrOffset, 2));
                            addrOffset += 2;

                            if (addrOffset + aLen > tlvData.Length) break;

                            var addrBytes = tlvData.Slice(addrOffset, aLen);
                            if ((pType == 0x01 && pProtocol == ipv4) || (pType == 0x02 && pProtocol == ipv6))
                            {
                                addresses.Add(new IPAddress(addrBytes.ToArray()).ToString());
                            }
                            addrOffset += aLen;
                        }

                        if (addresses.Count > 0)
                        {
                            if (addresses.Count == 1) 
                            {
                                properties[name] = addresses[0];
                            }
                            else 
                            {
                                properties[name] = addresses.ToArray();
                            }
                        }
                    }
                }
                else if (tlvType == typeInt)
                {
                    if (tlvData.Length >= 2)
                    {
                        properties[name] = BinaryPrimitives.ReadUInt16BigEndian(tlvData);
                    }
                }
            }

            offset += tlvLength;
        }

        var result = new PSObject();
        foreach (var kvp in properties)
        {
            result.Properties.Add(new PSNoteProperty(kvp.Key, kvp.Value));
        }

        return result;
    }
}
