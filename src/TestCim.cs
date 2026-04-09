using System;
using Microsoft.Management.Infrastructure;

class Program
{
    static void Main()
    {
        var sessionName = $"Capture-{DateTime.Now:s}";
        var tempPath = @"C:\Windows\Temp\test.etl";

        using var cimSession = CimSession.Create("localhost");

        // 1. Create Session
        using var netEventSession = new CimInstance("MSFT_NetEventSession", @"root\StandardCimv2");
        netEventSession.CimInstanceProperties.Add(CimProperty.Create("Name", sessionName, CimFlags.None));
        netEventSession.CimInstanceProperties.Add(CimProperty.Create("LocalFilePath", tempPath, CimFlags.None));
        netEventSession.CimInstanceProperties.Add(CimProperty.Create("CaptureMode", (byte)2, CimFlags.None));
        
        Console.WriteLine("Creating Session...");
        try { cimSession.CreateInstance(@"root\StandardCimv2", netEventSession); } catch (Exception ex) { Console.WriteLine($"Session Error: {ex.Message}"); }

        // 2. Create Provider
        using var captureProvider = new CimInstance("MSFT_NetEventPacketCaptureProvider", @"root\StandardCimv2");
        captureProvider.CimInstanceProperties.Add(CimProperty.Create("SessionName", sessionName, CimFlags.None));
        captureProvider.CimInstanceProperties.Add(CimProperty.Create("CaptureType", (byte)2, CimFlags.None));
        captureProvider.CimInstanceProperties.Add(CimProperty.Create("LinkLayerAddress", new string[] { "01-00-0c-cc-cc-cc" }, CimFlags.None));
        
        Console.WriteLine("Creating Provider...");
        try { cimSession.CreateInstance(@"root\StandardCimv2", captureProvider); } catch (Exception ex) { Console.WriteLine($"Provider Error: {ex.Message}"); }

        // Cleanup
        Console.WriteLine("Cleaning up...");
        try {
            var existingSessions = cimSession.QueryInstances(@"root\StandardCimv2", "WQL", $"SELECT * FROM MSFT_NetEventSession WHERE Name='{sessionName}'");
            foreach (var existingSession in existingSessions)
            {
                cimSession.DeleteInstance(existingSession);
            }
        } catch { }
    }
}
