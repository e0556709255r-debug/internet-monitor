# Names of the networks this computer is connected to right now, with their addresses.
# No passwords are read. Prints one Base64 line holding UTF-8 JSON.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$result = @{ nets = @(); metered = @(); error = $null }
try {
    foreach ($p in @(Get-NetConnectionProfile)) {
        $ips = @(Get-NetIPAddress -InterfaceIndex $p.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
            ForEach-Object { [string]$_.IPAddress })
        $medium = 0
        try { $medium = [int](Get-NetAdapter -InterfaceIndex $p.InterfaceIndex).NdisPhysicalMedium } catch { }
        $kind = 'other'
        if ($medium -eq 9 -or $medium -eq 1) { $kind = 'wifi' } elseif ($medium -eq 14) { $kind = 'cable' }
        $result.nets += @{ name = [string]$p.Name; ips = $ips; kind = $kind }
    }
} catch { $result.error = [string]$_.Exception.Message }
try {
    [void][Windows.Networking.Connectivity.NetworkInformation, Windows.Networking.Connectivity, ContentType = WindowsRuntime]
    foreach ($c in [Windows.Networking.Connectivity.NetworkInformation]::GetConnectionProfiles()) {
        $type = [string]$c.GetConnectionCost().NetworkCostType
        if ($type -eq 'Fixed' -or $type -eq 'Variable') { $result.metered += [string]$c.ProfileName }
    }
} catch { }
$json = ConvertTo-Json -InputObject $result -Depth 5 -Compress
[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($json))
