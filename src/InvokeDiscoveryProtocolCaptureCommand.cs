using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Management.Automation;
using System.Management.Automation.Runspaces;
using System.Threading;
using System.Security.Principal;

namespace PSDiscoveryProtocol;

[Cmdlet(VerbsLifecycle.Invoke, "DiscoveryProtocolCapture")]
[OutputType(typeof(PSCustomObject))]
[Alias("Capture-LLDPPacket")]
public class InvokeDiscoveryProtocolCaptureCommand : PSCmdlet
{
    [Parameter(Position = 0)]
    public short Duration { get; set; } = 30;

    [Parameter]
    public SwitchParameter NoCleanup { get; set; }

    [Parameter]
    public SwitchParameter Force { get; set; }

    private const string FrameStartMarker = "ethertype LLDP (0x88cc)";
    private const string FrameEndMarker = "End TLV (0)";

    protected override void BeginProcessing()
    {
        var result = InvokeCommand.InvokeScript("([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltinRole]::Administrator)");
        if (result != null && result.Count > 0 && result[0]?.BaseObject is bool isAdmin && !isAdmin)
        {
            ThrowTerminatingError(new ErrorRecord(
                new UnauthorizedAccessException("Invoke-DiscoveryProtocolCapture requires elevation. Please run PowerShell as administrator."),
                "RequiresElevation",
                ErrorCategory.PermissionDenied,
                null));
        }

        if (Duration < 10) Duration = 30;

        if (MyInvocation != null && MyInvocation.MyCommand != null && MyInvocation.InvocationName != null)
        {
            if (string.Equals(MyInvocation.InvocationName, "Capture-CDPPacket", StringComparison.OrdinalIgnoreCase))
            {
                WriteWarning($"{MyInvocation.InvocationName} has been deprecated because the module is strictly LLDP focused. Performing an LLDP capture instead.");
            }
        }
    }

    protected override void ProcessRecord()
    {
        string guidObj = Guid.NewGuid().ToString("N");
        string etlPath = Path.Combine(Path.GetTempPath(), $"PktMon_{guidObj}.etl");
        string txtPath = Path.Combine(Path.GetTempPath(), $"PktMon_{guidObj}.txt");

        PowerShell? ps = null;
        try
        {
            ps = PowerShell.Create();

            ICollection<PSObject> RunScript(string scriptContent)
            {
                ps.Commands.Clear();
                ps.AddScript(scriptContent);
                return ps.Invoke();
            }

            string startScript = $@"
$ErrorActionPreference = 'Stop'
pktmon filter remove *>&1 | Out-Null
pktmon filter add --ethertype 0x88cc *>&1 | Out-Null
pktmon start --capture --comp nics --pkt-size 0 -f ""{etlPath}"" *>&1 | Out-Null
";
            WriteVerbose("Starting pktmon capture locally...");
            var startResult = RunScript(startScript);

            if (ps.HadErrors)
            {
                var err = ps.Streams.Error[0];
                throw new InvalidOperationException($"Failed to start pktmon: {err}");
            }

            var seconds = Duration;
            var end = DateTime.Now.AddSeconds(seconds);
            while (end > DateTime.Now)
            {
                var secondsLeft = (end - DateTime.Now).TotalSeconds;
                var percent = (int)(((seconds - secondsLeft) / seconds) * 100);
                WriteProgress(new ProgressRecord(1, "LLDP Packet Capture", "Capturing locally via pktmon...")
                {
                    SecondsRemaining = (int)secondsLeft,
                    PercentComplete = percent
                });
                Thread.Sleep(500);
            }

            WriteVerbose("Stopping pktmon and parsing formatting output...");
            string stopAndFormatScript = $@"
$ErrorActionPreference = 'Stop'
pktmon stop *>&1 | Out-Null
pktmon format ""{etlPath}"" -o ""{txtPath}"" -v *>&1 | Out-Null
if (Test-Path -LiteralPath ""{txtPath}"") {{
    Get-Content -LiteralPath ""{txtPath}"" -Raw
}}
";
            var textResults = RunScript(stopAndFormatScript);
            if (ps.HadErrors)
            {
                var err = ps.Streams.Error[0];
                throw new InvalidOperationException($"Failed to stop pktmon or format output: {err}");
            }

            string rawText = "";
            if (textResults != null && textResults.Count > 0)
            {
                var sb = new System.Text.StringBuilder();
                foreach (var obj in textResults)
                {
                    if (obj?.BaseObject is string s) sb.AppendLine(s);
                }
                rawText = sb.ToString();
            }

            if (!NoCleanup)
            {
                WriteVerbose("Cleaning up pktmon artifacts...");
                string cleanupScript = $@"
Remove-Item -LiteralPath ""{etlPath}"" -Force -ErrorAction SilentlyContinue
Remove-Item -LiteralPath ""{txtPath}"" -Force -ErrorAction SilentlyContinue
";
                RunScript(cleanupScript);
            }

            if (string.IsNullOrWhiteSpace(rawText))
            {
                WriteWarning($"No LLDP data parsed in {seconds} seconds.");
                return;
            }

            ParseAndWriteOutputs(rawText);
        }
        catch (Exception ex)
        {
            var wrapped = new InvalidOperationException($"Invoke-DiscoveryProtocolCapture failed: {ex.Message}", ex);
            WriteError(new ErrorRecord(wrapped, "PktmonCaptureError", ErrorCategory.NotSpecified, Environment.MachineName));
        }
        finally
        {
            ps?.Dispose();
        }
    }

    private void ParseAndWriteOutputs(string rawText)
    {
        var frames = ExtractLldpFrames(rawText);
        if (frames.Count == 0)
        {
            WriteWarning("No LLDP frames were detected in the log.");
            return;
        }

        var parsedFrames = frames.Select(ParseLldpFrame).Where(f => f.Value.Count > 0).ToList();
        
        if (parsedFrames.Count == 0)
        {
            WriteWarning("LLDP packets were captured, but no complete TLV data could be parsed.");
            return;
        }

        foreach (var tuple in parsedFrames)
        {
            var dict = tuple.Value;
            var isComplete = tuple.Key;

            var pso = new PSObject();
            pso.Properties.Add(new PSNoteProperty("TimeCaptured", DateTime.Now));
            pso.Properties.Add(new PSNoteProperty("IsCompleteFrame", isComplete));

            foreach (var kvp in dict)
            {
                pso.Properties.Add(new PSNoteProperty(kvp.Key.Replace(" ", ""), kvp.Value));
            }

            WriteObject(pso);
        }
    }

    private List<List<string>> ExtractLldpFrames(string rawText)
    {
        var frames = new List<List<string>>();
        List<string>? currentFrame = null;
        using var reader = new StringReader(rawText);

        string? line;
        while ((line = reader.ReadLine()) != null)
        {
            if (line.Contains(FrameStartMarker))
            {
                if (currentFrame != null && currentFrame.Count > 0)
                {
                    frames.Add(currentFrame);
                }
                currentFrame = new List<string> { line };
                continue;
            }
            
            if (currentFrame == null) continue;
            currentFrame.Add(line);

            if (line.Contains(FrameEndMarker))
            {
                frames.Add(currentFrame);
                currentFrame = null;
            }
        }

        if (currentFrame != null && currentFrame.Count > 0) frames.Add(currentFrame);
        return frames;
    }

    private KeyValuePair<bool, Dictionary<string, string>> ParseLldpFrame(IReadOnlyList<string> frameLines)
    {
        var lldpData = new Dictionary<string, string>();
        var vlanData = new List<string>();

        for (int i = 0; i < frameLines.Count; i++)
        {
            string line = frameLines[i];

            if (line.Contains(FrameEndMarker)) break;

            if (line.Contains("Chassis ID TLV"))
            {
                string? nextLine = ConsumeNextLine(frameLines, ref i);
                if (nextLine != null && nextLine.Contains(": ")) lldpData["Chassis ID"] = nextLine.Split(new[] { ": " }, 2, StringSplitOptions.None)[1].Trim();
            }
            else if (line.Contains("Port ID TLV"))
            {
                string? nextLine = ConsumeNextLine(frameLines, ref i);
                if (nextLine != null && nextLine.Contains(": ")) lldpData["Port ID"] = nextLine.Split(new[] { ": " }, 2, StringSplitOptions.None)[1].Trim();
            }
            else if (line.Contains("Time to Live TLV") && line.Contains("TTL"))
            {
                int ttlIndex = line.IndexOf("TTL", StringComparison.Ordinal);
                if (ttlIndex >= 0) lldpData["Time to Live"] = line.Substring(ttlIndex).Trim();
            }
            else if (line.Contains("Port Description TLV"))
            {
                if (line.Contains(": ")) lldpData["Port Description"] = line.Split(new[] { ": " }, 2, StringSplitOptions.None)[1].Trim();
                else { string? nextLine = ConsumeNextLine(frameLines, ref i); if (nextLine != null) lldpData["Port Description"] = nextLine.Trim(); }
            }
            else if (line.Contains("System Name TLV"))
            {
                if (line.Contains(": ")) lldpData["System Name"] = line.Split(new[] { ": " }, 2, StringSplitOptions.None)[1].Trim();
                else { string? nextLine = ConsumeNextLine(frameLines, ref i); if (nextLine != null) lldpData["System Name"] = nextLine.Trim(); }
            }
            else if (line.Contains("System Description TLV"))
            {
                string? nextLine = ConsumeNextLine(frameLines, ref i);
                if (nextLine != null) lldpData["System Description"] = nextLine.Trim();
            }
            else if (line.Contains("System Capabilities TLV"))
            {
                string? capLine = ConsumeNextLine(frameLines, ref i);
                if (capLine != null && capLine.Contains(": ")) lldpData["System Capabilities"] = capLine.Split(new[] { ": " }, 2, StringSplitOptions.None)[1].Trim();

                string? enCapLine = ConsumeNextLine(frameLines, ref i);
                if (enCapLine != null && enCapLine.Contains(": ")) lldpData["Enabled Capabilities"] = enCapLine.Split(new[] { ": " }, 2, StringSplitOptions.None)[1].Trim();
            }
            else if (line.Contains("Management Address TLV"))
            {
                string? nextLine = ConsumeNextLine(frameLines, ref i);
                if (nextLine != null && nextLine.Contains(": ")) lldpData["Management Address"] = nextLine.Split(new[] { ": " }, 2, StringSplitOptions.None)[1].Trim();
            }
            else if (line.Contains("Port VLAN Id Subtype"))
            {
                string? nextLine = ConsumeNextLine(frameLines, ref i);
                if (nextLine != null && nextLine.Contains("port vlan id (PVID):")) lldpData["Port VLAN ID"] = nextLine.Split(new[] { ":" }, 2, StringSplitOptions.None)[1].Trim();
            }
            else if (line.Contains("MAC/PHY configuration/status Subtype"))
            {
                string? autonegLine = ConsumeNextLine(frameLines, ref i);
                string? pmdLine = ConsumeNextLine(frameLines, ref i);
                string? mauLine = ConsumeNextLine(frameLines, ref i);
                if (autonegLine != null && pmdLine != null)
                {
                    string config = $"{autonegLine.Trim()}, {pmdLine.Trim()}";
                    if (mauLine != null) config += $", {mauLine.Trim()}";
                    lldpData["MAC/PHY Configuration"] = config;
                }
            }
            else if (line.Contains("Max frame size Subtype"))
            {
                string? nextLine = ConsumeNextLine(frameLines, ref i);
                if (nextLine != null && nextLine.Contains("MTU size")) lldpData["Maximum Frame Size"] = nextLine.Split(new[] { "size" }, 2, StringSplitOptions.None)[1].Trim();
            }
            else if (line.Contains("Power via MDI Subtype"))
            {
                string? nextLine = ConsumeNextLine(frameLines, ref i);
                if (nextLine != null) lldpData["Power via MDI"] = nextLine.Trim();
            }
            else if (line.Contains("Link aggregation Subtype"))
            {
                string? nextLine = ConsumeNextLine(frameLines, ref i);
                if (nextLine != null) lldpData["Link Aggregation"] = nextLine.Trim();
            }
            else if (line.Contains("Network policy Subtype"))
            {
                string? appLine = ConsumeNextLine(frameLines, ref i);
                string? vlanLine = ConsumeNextLine(frameLines, ref i);
                if (appLine != null && appLine.IndexOf("voice", StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    string policy = appLine.Trim();
                    if (vlanLine != null) policy += ", " + vlanLine.Trim();
                    lldpData["Voice Policy"] = policy;
                }
            }
            else if (line.Contains("VLAN name Subtype"))
            {
                string? vlanIdLine = ConsumeNextLine(frameLines, ref i);
                string? vlanNameLine = ConsumeNextLine(frameLines, ref i);
                if (vlanIdLine != null && vlanNameLine != null)
                {
                    string vlanId = vlanIdLine.IndexOf(":", StringComparison.Ordinal) >= 0 ? vlanIdLine.Split(new[] { ':' }, 2)[1].Trim() : "";
                    string vlanName = vlanNameLine.IndexOf(":", StringComparison.Ordinal) >= 0 ? vlanNameLine.Split(new[] { ':' }, 2)[1].Trim() : "";
                    if (!string.IsNullOrEmpty(vlanId) && !string.IsNullOrEmpty(vlanName)) vlanData.Add($"VLAN ID: {vlanId}, VLAN Name: {vlanName}");
                }
            }
        }

        if (vlanData.Count > 0) lldpData["VLANs"] = string.Join("\n", vlanData);

        bool isComplete = frameLines.Any(line => line.Contains("Chassis ID TLV"))
                       && frameLines.Any(line => line.Contains("Port ID TLV"))
                       && frameLines.Any(line => line.Contains("Time to Live TLV"))
                       && frameLines.Any(line => line.Contains(FrameEndMarker));

        return new KeyValuePair<bool, Dictionary<string, string>>(isComplete, lldpData);
    }

    private string? ConsumeNextLine(IReadOnlyList<string> lines, ref int index)
    {
        if (index + 1 >= lines.Count) return null;
        index++;
        return lines[index];
    }
}
