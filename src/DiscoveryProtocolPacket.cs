using System;
using System.Management.Automation;
using System.Net.NetworkInformation;

namespace PSDiscoveryProtocol;

public class DiscoveryProtocolPacket
{
    public string? MachineName { get; set; }
    public DateTime TimeCreated { get; set; }
    public int FragmentSize { get; set; }
    public byte[]? Fragment { get; set; }
    public int MiniportIfIndex { get; set; }
    public string? Connection { get; set; }
    public string? Interface { get; set; }

    public DiscoveryProtocolPacket(PSObject winEvent)
    {
        if (winEvent == null) throw new ArgumentNullException(nameof(winEvent));

        MachineName = winEvent.Properties["MachineName"]?.Value?.ToString();

        if (winEvent.Properties["TimeCreated"]?.Value is DateTime timeCreated)
            TimeCreated = timeCreated;

        if (winEvent.Properties["FragmentSize"]?.Value is object fs)
            FragmentSize = Convert.ToInt32(fs);

        if (winEvent.Properties["Fragment"]?.Value is byte[] fragmentBytes)
            Fragment = fragmentBytes;

        if (winEvent.Properties["MiniportIfIndex"]?.Value is object mii)
            MiniportIfIndex = Convert.ToInt32(mii);

        Connection = winEvent.Properties["Connection"]?.Value?.ToString();
        Interface = winEvent.Properties["Interface"]?.Value?.ToString();
    }

    public bool IsDiscoveryProtocolPacket
    {
        get
        {
            if (Fragment == null) return false;

            if (Fragment.Length >= 22 && ((Fragment[20] << 8) | Fragment[21]) == 0x2000)
                return true;

            if (Fragment.Length >= 14 && ((Fragment[12] << 8) | Fragment[13]) == 0x88CC)
                return true;

            return false;
        }
    }

    public string DiscoveryProtocolType
    {
        get
        {
            if (Fragment == null) return string.Empty;

            if (Fragment.Length >= 22 && ((Fragment[20] << 8) | Fragment[21]) == 0x2000)
                return "CDP";

            if (Fragment.Length >= 14 && ((Fragment[12] << 8) | Fragment[13]) == 0x88CC)
                return "LLDP";

            return string.Empty;
        }
    }

    public string SourceAddress
    {
        get
        {
            if (Fragment == null || Fragment.Length < 12) return string.Empty;

            byte[] macBytes = new byte[6];
            Array.Copy(Fragment, 6, macBytes, 0, 6);
            return new PhysicalAddress(macBytes).ToString();
        }
    }
}
