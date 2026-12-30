# Reads the per-app network usage that Windows itself records. No admin rights needed.
# Prints one Base64 line holding UTF-8 JSON, so app names in any language survive.
param([string]$Since = '')
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$result = @{ profile = $null; ranges = @{}; since = $null; now = $null; mt5 = @(); error = $null }
try {
    Add-Type -AssemblyName System.Runtime.WindowsRuntime
    [void][Windows.Networking.Connectivity.NetworkInformation, Windows.Networking.Connectivity, ContentType = WindowsRuntime]
    [void][Windows.Networking.Connectivity.ConnectionProfile, Windows.Networking.Connectivity, ContentType = WindowsRuntime]
    [void][Windows.Networking.Connectivity.AttributedNetworkUsage, Windows.Networking.Connectivity, ContentType = WindowsRuntime]
    [void][Windows.Networking.Connectivity.NetworkUsage, Windows.Networking.Connectivity, ContentType = WindowsRuntime]
    [void][Windows.Networking.Connectivity.NetworkUsageStates, Windows.Networking.Connectivity, ContentType = WindowsRuntime]
    [void][Windows.Networking.Connectivity.DataUsageGranularity, Windows.Networking.Connectivity, ContentType = WindowsRuntime]

    $asTask = @([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
        $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and
        $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' })[0]
    function Await($op, $type) {
        $task = $asTask.MakeGenericMethod($type).Invoke($null, @($op))
        if (-not $task.Wait(60000)) { throw 'timeout' }
        $task.Result
    }

    $net = [Windows.Networking.Connectivity.NetworkInformation]::GetInternetConnectionProfile()
    if ($null -eq $net) { throw 'no-connection' }
    $result.profile = [string]$net.ProfileName
    $states = New-Object Windows.Networking.Connectivity.NetworkUsageStates
    $appList = [System.Collections.Generic.IReadOnlyList[Windows.Networking.Connectivity.AttributedNetworkUsage]]
    $useList = [System.Collections.Generic.IReadOnlyList[Windows.Networking.Connectivity.NetworkUsage]]
    $now = [DateTimeOffset]::Now
    $plan = @(
        @('hour', 1, $null),
        @('day', 24, 'PerHour'),
        @('week', 168, 'PerDay'),
        @('month', 720, 'PerDay')
    )
    function Read-Apps($from) {
        $list = @()
        foreach ($u in (Await ($net.GetAttributedNetworkUsageAsync($from, $now, $states)) $appList)) {
            $list += @{ id = [string]$u.AttributionId; name = [string]$u.AttributionName
                        down = [double]$u.BytesReceived; up = [double]$u.BytesSent }
        }
        ,$list
    }
    $result.now = [double]$now.ToUnixTimeSeconds()
    if ($Since) { $result.since = Read-Apps ([DateTimeOffset]::FromUnixTimeSeconds([long]$Since)) }
    foreach ($p in $plan) {
        $from = $now.AddHours(-1 * $p[1])
        $apps = Read-Apps $from
        $active = $null
        if ($p[2]) {
            try {
                $g = [Windows.Networking.Connectivity.DataUsageGranularity]($p[2])
                $active = 0
                foreach ($u in (Await ($net.GetNetworkUsageAsync($from, $now, $g, $states)) $useList)) {
                    if (([double]$u.BytesReceived + [double]$u.BytesSent) -gt 0) { $active++ }
                }
            } catch { $active = $null }
        }
        $result.ranges[$p[0]] = @{ apps = $apps; active = $active }
    }
} catch {
    $e = $_.Exception
    while ($e.InnerException) { $e = $e.InnerException }
    $result.error = [string]$e.Message
}
# Which trade server is each open MetaTrader 5 connected to?
try {
    foreach ($m in @(Get-Process -Name terminal64 -ErrorAction SilentlyContinue)) {
        $conns = @(Get-NetTCPConnection -OwningProcess $m.Id -State Established -ErrorAction SilentlyContinue |
            Sort-Object CreationTime | ForEach-Object { '{0}:{1}' -f $_.RemoteAddress, $_.RemotePort })
        $result.mt5 += @{ title = [string]$m.MainWindowTitle; path = [string]$m.Path; conns = $conns }
    }
} catch { }
$json = ConvertTo-Json -InputObject $result -Depth 6 -Compress
[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($json))
