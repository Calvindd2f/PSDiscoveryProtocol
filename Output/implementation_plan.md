# Conversion of Remaining PowerShell Packet Parsers

This plan details the conversion of the `Get-DiscoveryProtocolData`, `ConvertFrom-CDPPacket`, `ConvertFrom-LLDPPacket`, and `Export-Pcap` functions into native C# Cmdlets.

## Architectural Improvements

1. **Memory & Endianness Safety:** 
   The original script used `$Reader.ReadBytes(2)[1..0]` strings/arrays to parse Big-Endian network bytes. In C#, we will use the native `System.Buffers.Binary.BinaryPrimitives.ReadUInt16BigEndian()` API for direct, allocation-free byte conversions natively.
   
2. **Cmdlet Alignment:**
   - `GetDiscoveryProtocolDataCommand` (`Get-DiscoveryProtocolData`): Will pipe inputs dynamically and evaluate CDP vs LLDP.
   - `ConvertFromCdpPacketCommand`: Will ingest `byte[]` arrays to output strong `PSObject` sets with CDP data.
   - `ConvertFromLldpPacketCommand`: Will process `byte[]` array TLVs natively with `Span<byte>`.
   - `ExportPcapCommand`: Uses standard `System.IO.BinaryWriter` native execution, significantly speeding up PCAP stream writes.

3. **Output format:** 
   Because CDP and LLDP output dynamic dictionaries (like `DCBX` and `ETS` properties which vary significantly depending on the packet), the parsers will continue to bundle their payloads dynamically into a `PSObject` allowing you seamlessly to pipeline the results into `Select-Object`, `Format-Table`, etc.

## Proposed Changes

### [Class1.cs](file:///c:/Users/calvi/Source/psdiscoprot/PSDiscoveryProtocol/src/Class1.cs)
- Append 4 new Classes inheriting `PSCmdlet`.
- Add `[Cmdlet]` and `[Alias]` attributes corresponding to the original script functions.
- Completely remove the commented legacy block.

> [!NOTE]
> Review the implementation plan. Because the logic is heavily bit-wise TLV extraction, translating to C# Native spans will offer a massive speedup! If approved, I will replace the multi-line comment chunk with the resulting C# classes.
