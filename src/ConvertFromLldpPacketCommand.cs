using System;
using System.Collections.Generic;
using System.Management.Automation;
using System.Net;
using System.Net.NetworkInformation;
using System.Text;
using System.Buffers.Binary;

namespace PSDiscoveryProtocol;

[Cmdlet(VerbsData.ConvertFrom, "LLDPPacket")]
public class ConvertFromLldpPacketCommand : PSCmdlet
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
        if (Packet == null || Packet.Length < 14) return null;
        ReadOnlySpan<byte> packetSpan = Packet.AsSpan();
        
        int offset = 14;
        const int mask = 0x01FF;
        var hash = new Dictionary<string, object>();

        while (offset < packetSpan.Length)
        {
            if (offset + 2 > packetSpan.Length) break;

            int type = packetSpan[offset] >> 1;
            int length = BinaryPrimitives.ReadUInt16BigEndian(packetSpan.Slice(offset, 2)) & mask;
            offset += 2;

            if (offset + length > packetSpan.Length) break;

            var tlvData = packetSpan.Slice(offset, length);

            switch (type)
            {
                case 1: // ChassisId
                    if (length > 0)
                    {
                        byte subtype = tlvData[0];
                        if (subtype == 1 || subtype == 2 || subtype == 3 || subtype == 6 || subtype == 7)
                        {
                            hash["ChassisId"] = Encoding.ASCII.GetString(tlvData.Slice(1).ToArray());
                        }
                        else if (subtype == 5)
                        {
                            if (length > 1)
                            {
                                byte addrFamily = tlvData[1];
                                if (addrFamily == 1 || addrFamily == 2)
                                {
                                    hash["ChassisId"] = new IPAddress(tlvData.Slice(2).ToArray()).ToString();
                                }
                            }
                        }
                        else if (subtype == 4)
                        {
                            var macBytes = tlvData.Slice(1).ToArray();
                            if (macBytes.Length == 6)
                                hash["ChassisId"] = new PhysicalAddress(macBytes).ToString();
                        }
                    }
                    break;

                case 2: // PortId
                    if (length > 0)
                    {
                        byte subtype = tlvData[0];
                        if (subtype == 1 || subtype == 2 || subtype == 5 || subtype == 6 || subtype == 7)
                        {
                            hash["Port"] = Encoding.ASCII.GetString(tlvData.Slice(1).ToArray());
                        }
                        else if (subtype == 4)
                        {
                            if (length > 1)
                            {
                                byte addrFamily = tlvData[1];
                                if (addrFamily == 1 || addrFamily == 2)
                                {
                                    hash["Port"] = new IPAddress(tlvData.Slice(2).ToArray()).ToString();
                                }
                            }
                        }
                        else if (subtype == 3)
                        {
                            var macBytes = tlvData.Slice(1).ToArray();
                            if (macBytes.Length == 6)
                                hash["Port"] = new PhysicalAddress(macBytes).ToString();
                        }
                    }
                    break;

                case 3: // TimeToLive
                    if (length >= 2)
                        hash["TimeToLive"] = BinaryPrimitives.ReadUInt16BigEndian(tlvData);
                    break;

                case 4: // PortDescription
                    hash["PortDescription"] = Encoding.ASCII.GetString(tlvData.ToArray());
                    break;

                case 5: // SystemName
                    hash["Device"] = Encoding.ASCII.GetString(tlvData.ToArray());
                    break;

                case 6: // SystemDescription
                    hash["SystemDescription"] = Encoding.ASCII.GetString(tlvData.ToArray());
                    break;

                case 8: // ManagementAddress
                    if (length >= 2)
                    {
                        byte addrLen = tlvData[0];
                        byte subtype = tlvData[1];
                        if (subtype == 1 || subtype == 2)
                        {
                            if (length >= 2 + addrLen - 1)
                            {
                                var ip = new IPAddress(tlvData.Slice(2, addrLen - 1).ToArray()).ToString();
                                if (!hash.TryGetValue("IPAddress", out var existingIps))
                                {
                                    hash["IPAddress"] = new List<string> { ip };
                                }
                                else
                                {
                                    ((List<string>)existingIps).Add(ip);
                                }
                            }
                        }
                    }
                    break;

                case 127: // OrganizationSpecific
                    if (length >= 4)
                    {
                        var ouiBytes = tlvData.Slice(0, 3);
                        string oui = BitConverter.ToString(ouiBytes.ToArray());
                        byte subtype = tlvData[3];

                        if (oui == "00-12-BB" && subtype == 10)
                        {
                            hash["Model"] = Encoding.ASCII.GetString(tlvData.Slice(4).ToArray());
                        }
                        else if (oui == "00-80-C2" && subtype == 1) // Port VLAN ID
                        {
                            if (length >= 6)
                                hash["VLAN"] = BinaryPrimitives.ReadUInt16BigEndian(tlvData.Slice(4, 2));
                        }
                    }
                    break;
                case 0: // EndOfLLDPDU
                default:
                    break;
            }

            offset += length;
        }

        var result = new PSObject();
        foreach (var kvp in hash)
        {
            if (kvp.Value is List<string> listStr && listStr.Count == 1)
            {
                result.Properties.Add(new PSNoteProperty(kvp.Key, listStr[0]));
            }
            else if (kvp.Value is List<string> listArr)
            {
                result.Properties.Add(new PSNoteProperty(kvp.Key, listArr.ToArray()));
            }
            else
            {
                result.Properties.Add(new PSNoteProperty(kvp.Key, kvp.Value));
            }
        }

        return result;
    }
}
