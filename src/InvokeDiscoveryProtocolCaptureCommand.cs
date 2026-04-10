using System;
using System.Collections.Generic;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.Linq;
using System.Management.Automation;
using Microsoft.Management.Infrastructure;
using Microsoft.Management.Infrastructure.Options;
using System.Net.NetworkInformation;
using System.Threading;

namespace PSDiscoveryProtocol;

[Cmdlet(VerbsLifecycle.Invoke, "DiscoveryProtocolCapture", DefaultParameterSetName = "LocalCapture")]
[OutputType(typeof(DiscoveryProtocolPacket))]
[Alias("Capture-CDPPacket", "Capture-LLDPPacket")]
public class InvokeDiscoveryProtocolCaptureCommand : PSCmdlet
{
    private const string StandardCimNamespace = @"root\StandardCimv2";

    [Parameter(ParameterSetName = "RemoteCapture", Mandatory = false, Position = 0, ValueFromPipeline = true, ValueFromPipelineByPropertyName = true)]
    [Alias("CN", "Computer")]
    public string[] ComputerName { get; set; } = new[] { Environment.MachineName };

    [Parameter(ParameterSetName = "LocalCapture", Position = 0)]
    [Parameter(ParameterSetName = "RemoteCapture", Position = 1)]
    public short Duration { get; set; }

    [Parameter(ParameterSetName = "LocalCapture", Position = 1)]
    [Parameter(ParameterSetName = "RemoteCapture", Position = 2)]
    [ValidateSet("CDP", "LLDP")]
    public string? Type { get; set; }

    [Parameter(ParameterSetName = "RemoteCapture")]
    [ValidateNotNull]
    [Credential]
    public PSCredential Credential { get; set; } = PSCredential.Empty;

    [Parameter]
    public SwitchParameter NoCleanup { get; set; }

    [Parameter]
    public SwitchParameter Force { get; set; }

    protected override void BeginProcessing()
    {
        if (ParameterSetName == "LocalCapture")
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
        }

        if (Duration == 0)
        {
            Duration = (short)(string.Equals(Type, "LLDP", StringComparison.OrdinalIgnoreCase) ? 32 : 62);
        }

        if (MyInvocation != null && MyInvocation.MyCommand != null && MyInvocation.InvocationName != null)
        {
            if (!string.Equals(MyInvocation.InvocationName, MyInvocation.MyCommand.Name, StringComparison.OrdinalIgnoreCase))
            {
                if (string.Equals(MyInvocation.InvocationName, "Capture-CDPPacket", StringComparison.OrdinalIgnoreCase))
                {
                    Type = "CDP";
                    if (Duration == 0) Duration = 62;
                }
                if (string.Equals(MyInvocation.InvocationName, "Capture-LLDPPacket", StringComparison.OrdinalIgnoreCase))
                {
                    Type = "LLDP";
                    if (Duration == 0) Duration = 32;
                }
                WriteWarning($"{MyInvocation.InvocationName} has been deprecated, please use {MyInvocation.MyCommand.Name}");
            }
        }
    }

    protected override void ProcessRecord()
    {
        foreach (var computer in ComputerName)
        {
            WriteVerbose($"ParameterSetName: {ParameterSetName}");
            WriteVerbose($"TargetComputer: {computer}");

            CimSession? cimSession = null;
            var currentOperation = "Initialize capture";
            try
            {
                var isLocalTarget = ParameterSetName == "LocalCapture" ||
                    string.Equals(computer, "localhost", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(computer, Environment.MachineName, StringComparison.OrdinalIgnoreCase);

                currentOperation = "Create CIM session";
                if (isLocalTarget)
                {
                    var dcomOptions = new DComSessionOptions();
                    cimSession = CimSession.Create(computer, dcomOptions);
                }
                else
                {
                    var options = new WSManSessionOptions();
                    if (Credential != PSCredential.Empty)
                    {
                        var netCred = Credential.GetNetworkCredential();
                        options.AddDestinationCredentials(new CimCredential("Default", netCred.Domain, netCred.UserName, Credential.Password));
                    }
                    cimSession = CimSession.Create(computer, options);
                }

                // Temporary file creation for ETL
                string tempPath;
                if (ParameterSetName == "LocalCapture")
                {
                    tempPath = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".etl");
                }
                else
                {
                    // Since it's extremely complex to read standard output back via pure CIM without Win32_ProcessStartup,
                    // Since it's extremely complex to read standard output back via pure CIM without Win32_ProcessStartup,
                    // we can assume standard default paths or use PowerShell Runspace purely for setting up the temp file path.
                    // For the sake of purely native .NET, we will assume standard C:\Windows\Temp for remote captures.
                    tempPath = $@"C:\Windows\Temp\{Guid.NewGuid()}.etl";
                }

                WriteVerbose($"ETLFilePath: {tempPath}");

                // Find Net Adapters
                currentOperation = "Query active wired adapters";
                var query = "SELECT * FROM MSFT_NetAdapter WHERE InterfaceOperationalStatus = 1 AND InterfaceType = 6";
                var adapters = cimSession.QueryInstances(StandardCimNamespace, "WQL", query).ToList();

                if (adapters.Count == 0)
                {
                    WriteWarning($"Unable to find a connected wired adapter on {computer}.");
                    continue;
                }

                var macAddresses = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (var adapter in adapters)
                {
                    var macString = adapter.CimInstanceProperties["MacAddress"]?.Value?.ToString();
                    if (!string.IsNullOrEmpty(macString))
                    {
                        var macParsed = PhysicalAddress.Parse(macString).ToString();
                        macAddresses.Add(macParsed);
                    }
                }

                // Keep session names simple and WMI-safe (avoid punctuation such as ':').
                var sessionName = $"PSDiscoveryProtocol-{Guid.NewGuid():N}";

                if (Force)
                {
                    currentOperation = "Force cleanup of existing NetEvent objects";
                    WriteVerbose("Force specified: cleaning up existing NetEvent sessions.");
                    CleanupAllNetEventAdapters(cimSession);
                    var existingSessions = cimSession.QueryInstances(StandardCimNamespace, "WQL", "SELECT * FROM MSFT_NetEventSession");
                    foreach (var existingSession in existingSessions)
                    {
                        CleanupNetEventSession(cimSession, existingSession);
                    }
                }

                // Try to instantiate NetEventSession
                using var netEventSession = new CimInstance("MSFT_NetEventSession", @"root\StandardCimv2");
                netEventSession.CimInstanceProperties.Add(CimProperty.Create("Name", sessionName, CimFlags.None));
                netEventSession.CimInstanceProperties.Add(CimProperty.Create("LocalFilePath", tempPath, CimFlags.None));
                netEventSession.CimInstanceProperties.Add(CimProperty.Create("CaptureMode", (byte)2, CimFlags.None)); // SaveToFile
                
                try
                {
                    currentOperation = "Create NetEvent session";
                    cimSession.CreateInstance(StandardCimNamespace, netEventSession);
                }
                catch (CimException ex) when (ex.NativeErrorCode == NativeErrorCode.AlreadyExists) // AlreadyExists or similar constraint
                {
                    WriteError(new ErrorRecord(new InvalidOperationException("Another NetEventSession already exists. Run with -Force switch to remove existing NetEventSessions.", ex), "SessionExists", ErrorCategory.ResourceExists, computer));
                    continue;
                }

                string[] linkLayerAddresses = Type?.ToUpperInvariant() switch
                {
                    "CDP" => new[] { "01-00-0c-cc-cc-cc" },
                    "LLDP" => new[] { "01-80-c2-00-00-0e", "01-80-c2-00-00-03", "01-80-c2-00-00-00" },
                    _ => new[] { "01-00-0c-cc-cc-cc", "01-80-c2-00-00-0e", "01-80-c2-00-00-03", "01-80-c2-00-00-00" }
                };

                using var captureProvider = new CimInstance("MSFT_NetEventPacketCaptureProvider", @"root\StandardCimv2");
                captureProvider.CimInstanceProperties.Add(CimProperty.Create("SessionName", sessionName, CimFlags.None));
                captureProvider.CimInstanceProperties.Add(CimProperty.Create("CaptureType", (byte)2, CimFlags.None)); // Physical
                captureProvider.CimInstanceProperties.Add(CimProperty.Create("LinkLayerAddress", linkLayerAddresses, CimFlags.None));
                currentOperation = "Create packet capture provider";
                cimSession.CreateInstance(StandardCimNamespace, captureProvider);

                currentOperation = "Bind network adapters to capture provider";
                foreach (var adapter in adapters)
                {
                    var adapterName = adapter.CimInstanceProperties["Name"]?.Value?.ToString();
                    if (string.IsNullOrWhiteSpace(adapterName))
                    {
                        continue;
                    }

                    using var netEventAdapter = new CimInstance("MSFT_NetEventNetworkAdapter", @"root\StandardCimv2");
                    netEventAdapter.CimInstanceProperties.Add(CimProperty.Create("Name", adapterName, CimFlags.None));
                    netEventAdapter.CimInstanceProperties.Add(CimProperty.Create("PromiscuousMode", true, CimFlags.None));

                    try
                    {
                        cimSession.CreateInstance(StandardCimNamespace, netEventAdapter);
                    }
                    catch (CimException ex) when (isLocalTarget)
                    {
                        WriteVerbose($"CIM adapter bind failed for '{adapterName}': {ex.Message}. Falling back to Add-NetEventNetworkAdapter.");
                        InvokeLocalAddNetEventNetworkAdapter(adapterName!);
                    }
                }

                // Start Trace
                var sessionObj = GetNetEventSession(cimSession, sessionName);
                if (sessionObj == null)
                {
                    throw new InvalidOperationException($"The NetEvent session '{sessionName}' was created but could not be retrieved.");
                }
                currentOperation = "Start capture session";
                cimSession.InvokeMethod(sessionObj, "Start", new CimMethodParametersCollection());

                // Wait
                var seconds = Duration;
                var end = DateTime.Now.AddSeconds(seconds);
                while (end > DateTime.Now)
                {
                    var secondsLeft = (end - DateTime.Now).TotalSeconds;
                    var percent = (int)(((seconds - secondsLeft) / seconds) * 100);
                    WriteProgress(new ProgressRecord(1, "Discovery Protocol Packet Capture", $"Capturing on {computer}...")
                    {
                        SecondsRemaining = (int)secondsLeft,
                        PercentComplete = percent
                    });
                    Thread.Sleep(500);
                }

                // Stop Trace
                currentOperation = "Stop capture session";
                cimSession.InvokeMethod(sessionObj, "Stop", new CimMethodParametersCollection());

                // Parse Events
                string queryPath = tempPath;
                if (ParameterSetName == "RemoteCapture")
                {
                    // Access via UNC Admin Share
                    queryPath = $@"\\{computer}\{tempPath.Replace(":", "$")}";
                }

                var foundPackets = new List<DiscoveryProtocolPacket>();

                try
                {
                    // Retry mechanism needed since ETL might be locked briefly by ETW tracing service after stopping
                    Thread.Sleep(1000); 

                    var eventQuery = new EventLogQuery(queryPath, PathType.FilePath, "*[System[EventID=1001]]");
                    using var eventReader = new EventLogReader(eventQuery);
                    
                    var propertySelector = new EventLogPropertySelector(new[] {
                        "Event/EventData/Data[@Name='FragmentSize']",
                        "Event/EventData/Data[@Name='Fragment']",
                        "Event/EventData/Data[@Name='MiniportIfIndex']"
                    });

                    EventRecord eventRecord;
                    while ((eventRecord = eventReader.ReadEvent()) != null)
                    {
                        using (eventRecord)
                        {
                            var vals = ((EventLogRecord)eventRecord).GetPropertyValues(propertySelector);
                            
                            var miniIfIndex = Convert.ToInt32(vals[2]);
                            var relatedAdapter = adapters.FirstOrDefault(a => Convert.ToInt32(a.CimInstanceProperties["InterfaceIndex"]?.Value) == miniIfIndex);

                            // Dynamically assemble a PSObject to use the existing DiscoveryProtocolPacket constructor that takes PSObject
                            var winEventObj = new PSObject();
                            winEventObj.Properties.Add(new PSNoteProperty("MachineName", eventRecord.MachineName));
                            winEventObj.Properties.Add(new PSNoteProperty("TimeCreated", eventRecord.TimeCreated));
                            winEventObj.Properties.Add(new PSNoteProperty("FragmentSize", vals[0]));
                            winEventObj.Properties.Add(new PSNoteProperty("Fragment", vals[1]));
                            winEventObj.Properties.Add(new PSNoteProperty("MiniportIfIndex", miniIfIndex));
                            winEventObj.Properties.Add(new PSNoteProperty("Connection", relatedAdapter?.CimInstanceProperties["Name"]?.Value));
                            winEventObj.Properties.Add(new PSNoteProperty("Interface", relatedAdapter?.CimInstanceProperties["InterfaceDescription"]?.Value));

                            var packet = new DiscoveryProtocolPacket(winEventObj);

                            if (packet.IsDiscoveryProtocolPacket && !macAddresses.Contains(packet.SourceAddress))
                            {
                                foundPackets.Add(packet);
                            }
                        }
                    }
                }
                catch (Exception ex)
                {
                    WriteWarning($"Error parsing events from {queryPath}: {ex.Message}");
                }

                var resultPackets = foundPackets
                    .GroupBy(x => x.MiniportIfIndex)
                    .Select(g => g.First())
                    .ToList();

                // Cleanup Trace 
                currentOperation = "Cleanup capture session";
                CleanupNetEventSession(cimSession, sessionObj);

                if (!NoCleanup)
                {
                    if (File.Exists(queryPath))
                    {
                        File.Delete(queryPath);
                    }
                }

                if (resultPackets.Count > 0)
                {
                    foreach (var p in resultPackets) WriteObject(p);
                }
                else
                {
                    WriteWarning($"No discovery protocol packets captured on {computer} in {seconds} seconds.");
                }
            }
            catch (Exception ex)
            {
                var wrapped = new InvalidOperationException(
                    $"Invoke-DiscoveryProtocolCapture failed during '{currentOperation}' on '{computer}': {ex.Message}",
                    ex);
                WriteError(new ErrorRecord(wrapped, "NativeCaptureError", ErrorCategory.NotSpecified, computer));
            }
            finally
            {
                cimSession?.Dispose();
            }
        }
    }

    private static string EscapeWqlString(string value)
    {
        return value.Replace("'", "''");
    }

    private static CimInstance? GetNetEventSession(CimSession cimSession, string sessionName)
    {
        var escapedSessionName = EscapeWqlString(sessionName);
        var query = $"SELECT * FROM MSFT_NetEventSession WHERE Name = '{escapedSessionName}'";
        return cimSession.QueryInstances(StandardCimNamespace, "WQL", query).FirstOrDefault();
    }

    private void CleanupNetEventSession(CimSession cimSession, CimInstance session)
    {
        var sessionName = session.CimInstanceProperties["Name"]?.Value?.ToString();
        if (string.IsNullOrWhiteSpace(sessionName))
        {
            return;
        }

        var sessionNameValue = sessionName!;
        var escapedSessionName = EscapeWqlString(sessionNameValue);

        try
        {
            var providerQuery = $"SELECT * FROM MSFT_NetEventPacketCaptureProvider WHERE SessionName = '{escapedSessionName}'";
            foreach (var provider in cimSession.QueryInstances(StandardCimNamespace, "WQL", providerQuery).ToList())
            {
                try
                {
                    cimSession.DeleteInstance(provider);
                }
                catch (Exception ex)
                {
                    WriteVerbose($"Provider cleanup warning for session '{sessionNameValue}': {ex.Message}");
                }
            }
        }
        catch (Exception ex)
        {
            WriteVerbose($"Provider enumeration warning for session '{sessionNameValue}': {ex.Message}");
        }

        // MSFT_NetEventNetworkAdapter is global and not keyed by SessionName.
        // We clean adapters separately during Force cleanup.

        if (session.CimInstanceProperties["SessionStatus"]?.Value is byte status && status == 1)
        {
            try
            {
                cimSession.InvokeMethod(session, "Stop", new CimMethodParametersCollection());
            }
            catch (Exception ex)
            {
                WriteVerbose($"Stop session warning for '{sessionNameValue}': {ex.Message}");
            }
        }

        try
        {
            cimSession.DeleteInstance(session);
        }
        catch (Exception ex)
        {
            WriteVerbose($"Delete session warning for '{sessionNameValue}': {ex.Message}");
        }
    }

    private void CleanupAllNetEventAdapters(CimSession cimSession)
    {
        try
        {
            var adapters = cimSession.QueryInstances(StandardCimNamespace, "WQL", "SELECT * FROM MSFT_NetEventNetworkAdapter").ToList();
            foreach (var adapter in adapters)
            {
                try
                {
                    cimSession.DeleteInstance(adapter);
                }
                catch (Exception ex)
                {
                    var adapterName = adapter.CimInstanceProperties["Name"]?.Value?.ToString() ?? "<unknown>";
                    WriteVerbose($"Adapter cleanup warning for '{adapterName}': {ex.Message}");
                }
            }
        }
        catch (Exception ex)
        {
            WriteVerbose($"Adapter cleanup enumeration warning: {ex.Message}");
        }
    }

    private void InvokeLocalAddNetEventNetworkAdapter(string adapterName)
    {
        var escapedName = adapterName.Replace("'", "''");
        var script = $"Add-NetEventNetworkAdapter -Name '{escapedName}' -PromiscuousMode $true -ErrorAction Stop | Out-Null";
        InvokeCommand.InvokeScript(script);
    }
}


