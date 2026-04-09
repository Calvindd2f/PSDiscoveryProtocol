# PSDiscoveryProtocol

Binary PowerShell module for CDP/LLDP capture and parsing.

## Build and Stage Module

From repo root:

```powershell
.\build-module.ps1
```

This builds both targets and stages binaries in the module folder:

- `PSDiscoveryProtocol\bin\net48` for Windows PowerShell 5.1
- `PSDiscoveryProtocol\bin\net8.0-windows` for PowerShell 7+

## Import Module

```powershell
Import-Module .\PSDiscoveryProtocol\PSDiscoveryProtocol.psd1 -Force
```

The root module loader auto-selects the correct binary target based on host edition.

## Quick LLDP Example

```powershell
Invoke-DiscoveryProtocolCapture -Type LLDP -Duration 32 |
    Get-DiscoveryProtocolData |
    Format-Table -AutoSize
```

`Invoke-DiscoveryProtocolCapture` local capture requires an elevated PowerShell session.