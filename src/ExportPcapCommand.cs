using System;
using System.Diagnostics;
using System.IO;
using System.Management.Automation;

namespace PSDiscoveryProtocol;

[Cmdlet(VerbsData.Export, "Pcap", DefaultParameterSetName = "DiscoveryProtocolPacket")]
public class ExportPcapCommand : PSCmdlet
{
    [Parameter(Mandatory = true, ValueFromPipeline = true, ValueFromPipelineByPropertyName = true, ParameterSetName = "DiscoveryProtocolPacket")]
    public DiscoveryProtocolPacket[] Packet { get; set; } = Array.Empty<DiscoveryProtocolPacket>();

    [Parameter(Mandatory = true, ParameterSetName = "BytesAndDateTime")]
    public byte[] Bytes { get; set; } = Array.Empty<byte>();

    [Parameter(Mandatory = false, ParameterSetName = "BytesAndDateTime")]
    public DateTime DateTime { get; set; } = DateTime.Now;

    [Parameter(Mandatory = true)]
    public string Path { get; set; } = string.Empty;

    [Parameter(Mandatory = false)]
    [Alias("Invoke")]
    public SwitchParameter Open { get; set; }

    private MemoryStream? _stream;
    private BinaryWriter? _writer;

    protected override void BeginProcessing()
    {
        uint magicNumber = 0xa1b2c3d4;
        ushort versionMajor = 2;
        ushort versionMinor = 4;
        int thisZone = 0;
        uint sigFigs = 0;
        uint snapLen = 65536;
        uint network = 1;

        _stream = new MemoryStream();
        _writer = new BinaryWriter(_stream);

        _writer.Write(magicNumber);
        _writer.Write(versionMajor);
        _writer.Write(versionMinor);
        _writer.Write(thisZone);
        _writer.Write(sigFigs);
        _writer.Write(snapLen);
        _writer.Write(network);
    }

    protected override void ProcessRecord()
    {
        if (_writer == null) return;

        if (ParameterSetName == "DiscoveryProtocolPacket")
        {
            if (Packet == null) return;
            foreach (var item in Packet)
            {
                uint tsSec = (uint)((DateTimeOffset)item.TimeCreated).ToUnixTimeSeconds();
                // accurate microsecond mapping (ticks / 10 == microseconds)
                uint tsUsec = (uint)((item.TimeCreated.Ticks % TimeSpan.TicksPerSecond) / 10);
                uint inclLen = (uint)(item.Fragment?.Length ?? 0);
                uint origLen = inclLen;

                _writer.Write(tsSec);
                _writer.Write(tsUsec);
                _writer.Write(inclLen);
                _writer.Write(origLen);
                
                if (item.Fragment != null)
                {
                    _writer.Write(item.Fragment);
                }
            }
        }
        else if (ParameterSetName == "BytesAndDateTime")
        {
            uint tsSec = (uint)((DateTimeOffset)DateTime).ToUnixTimeSeconds();
            uint tsUsec = (uint)((DateTime.Ticks % TimeSpan.TicksPerSecond) / 10);
            uint inclLen = (uint)(Bytes?.Length ?? 0);
            uint origLen = inclLen;

            _writer.Write(tsSec);
            _writer.Write(tsUsec);
            _writer.Write(inclLen);
            _writer.Write(origLen);

            if (Bytes != null)
            {
                _writer.Write(Bytes);
            }
        }
    }

    protected override void EndProcessing()
    {
        if (_stream == null) return;

        byte[] bytes = _stream.ToArray();

        _writer?.Dispose();
        _stream?.Dispose();

        string resolvedPath = Path;
        if (!System.IO.Path.IsPathRooted(resolvedPath))
        {
            resolvedPath = SessionState.Path.GetUnresolvedProviderPathFromPSPath(resolvedPath);
        }

        if (!resolvedPath.EndsWith(".pcap", StringComparison.OrdinalIgnoreCase))
        {
            ThrowTerminatingError(new ErrorRecord(new ArgumentException("Extension must be pcap"), "InvalidExtension", ErrorCategory.InvalidArgument, Path));
            return;
        }
        
        var dir = System.IO.Path.GetDirectoryName(resolvedPath);
        if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
        {
            ThrowTerminatingError(new ErrorRecord(new DirectoryNotFoundException("Folder does not exist"), "FolderDoesNotExist", ErrorCategory.InvalidData, Path));
            return;
        }

        File.WriteAllBytes(resolvedPath, bytes);

        if (Open)
        {
            try
            {
                Process.Start(new ProcessStartInfo
                {
                    FileName = resolvedPath,
                    UseShellExecute = true
                });
            }
            catch (Exception ex)
            {
                WriteWarning($"Failed to invoke item {resolvedPath}: {ex.Message}");
            }
        }
    }
}
