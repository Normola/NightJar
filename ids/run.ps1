<#
.SYNOPSIS
    Starts the ZAPTOR IDS sensor inside the Tor gateway's network namespace.

.DESCRIPTION
    The sensor (Suricata with ids/zaptor.rules) watches both sides of the
    gateway and reports traffic that tries to get around Tor. It only listens.

    All sensor containers should be started through this script, so the
    safety flags live in one place (checked by tests/test_ids.py):

      network       the gateway's namespace only (--network container:tor-gw);
                    the sensor has no interfaces or routes of its own
      capabilities  everything dropped except NET_RAW and NET_ADMIN, which
                    packet capture needs; the process runs as a normal user
      memory        alerts are kept in RAM (tmpfs) and wiped when it stops
      ports         none published

    -FlowLog adds an inward-side connection log: a second, rule-free Suricata
    on the gateway's INTERNAL interface only, recording which client talked to
    the gateway, on which port, when and how much, plus any DNS a client tries
    to send on its own. Metadata only, kept in RAM, wiped on stop. The outside
    interface (guard addresses, connection times) is never logged. Read it with
        wslc exec zaptor-ids /usr/local/bin/zaptor-ids.sh flows
    so it goes to your terminal, not the container log (which is on disk).

    The sensor shares the gateway's network namespace, so restart it whenever
    the gateway container is restarted.

.EXAMPLE
    .\run.ps1            # start in the background
.EXAMPLE
    .\run.ps1 -Follow    # start, then show alerts as they arrive (Ctrl+C stops watching, not the sensor)
.EXAMPLE
    .\run.ps1 -FlowLog   # also keep the inward-side connection log (in RAM)
#>
[CmdletBinding()]
param(
    [switch]$Follow,
    [switch]$FlowLog,
    [string]$Image = 'zaptor-ids:1',
    [string]$Memory = '1G'
)

$ErrorActionPreference = 'Stop'

# --- Fixed layout (must match zap/run.ps1 and the torrc) ---------------------
$Network   = 'zaptor-int'
$GatewayIp = '172.30.99.2'
$Gateway   = 'tor-gw'
$Name      = 'zaptor-ids'

# --- The safety flags. Every sensor container gets exactly these. ----------
$SafeFlags = @(
    '-d'
    '--name', $Name
    '--rm'
    '--network', "container:$Gateway"     # gateway's namespace, nothing else
    '--cap-drop', 'ALL'
    '--cap-add', 'NET_RAW'                # packet capture
    '--cap-add', 'NET_ADMIN'              # promiscuous mode
    '--memory', $Memory
    '--stop-timeout', '30'                # time for the RAM wipe to run
    '--tmpfs', '/var/log/zaptor-ids:rw,noexec,nosuid,nodev,uid=10101,gid=10101,mode=0700,size=256m'
    '--tmpfs', '/tmp:rw,noexec,nosuid,nodev,uid=10101,gid=10101,mode=0700,size=64m'
)

function Stop-Run($msg) { Write-Host "REFUSING TO RUN: $msg" -ForegroundColor Red; exit 1 }

# --- Gateway: running and on zaptor-int at the fixed IP ----------------------
$gwJson = wslc container inspect $Gateway 2>$null
if ($LASTEXITCODE -ne 0) { Stop-Run "gateway '$Gateway' is not running. Start it first (see README.md)." }
$gw = ($gwJson | Out-String | ConvertFrom-Json) | Select-Object -First 1
if (-not $gw.State.Running) { Stop-Run "gateway '$Gateway' exists but is not running" }

$netJson = wslc network inspect $Network 2>$null
if ($LASTEXITCODE -ne 0) { Stop-Run "network $Network does not exist yet. Create it with zap/run.ps1 first." }
$net = ($netJson | Out-String | ConvertFrom-Json) | Select-Object -First 1
if (-not $net.Internal) { Stop-Run "$Network is NOT --internal. Remove it and let zap/run.ps1 recreate it." }

$gwNets = $gw.NetworkSettings.Networks
if (-not $gwNets.$Network) {
    Write-Host "Attaching $Gateway to $Network at $GatewayIp"
    wslc network connect --ip $GatewayIp $Network $Gateway | Out-Null
    if ($LASTEXITCODE -ne 0) { Stop-Run "could not attach $Gateway to $Network" }
} elseif ($gwNets.$Network.IPAddress -ne $GatewayIp) {
    Stop-Run "$Gateway is on $Network at $($gwNets.$Network.IPAddress), expected $GatewayIp"
}

# --- One sensor at a time -----------------------------------------------------
wslc container inspect $Name *> $null
if ($LASTEXITCODE -eq 0) { Stop-Run "a container named '$Name' already exists. Stop it first: wslc stop $Name" }

Write-Host "Starting IDS sensor in $Gateway's network namespace; alerts stay in RAM."
$envArgs = @('-e', "ZAPTOR_FLOWLOG=$(if ($FlowLog) { 1 } else { 0 })")
wslc run @SafeFlags @envArgs $Image live | Out-Null
if ($LASTEXITCODE -ne 0) { Stop-Run 'the sensor container did not start' }

# --- Confirm it came up and is watching -----------------------------------------
$ok = $false
for ($i = 0; $i -lt 15 -and -not $ok; $i++) {
    Start-Sleep -Seconds 2
    $log = (wslc logs $Name 2>&1) -join "`n"
    if ($log -match 'Engine started') { $ok = $true }
    elseif ($log -match 'zaptor-ids: .*(refusing|must|not |no outside)' -or $log -match '(?m)^E: ') { break }
}
if (-not $ok) {
    Write-Host $log
    wslc stop $Name *> $null
    Stop-Run 'the sensor did not start watching (log above)'
}
($log -split "`n") | Where-Object { $_ -match '^zaptor-ids:' } | ForEach-Object { Write-Host $_ }
Write-Host "IDS sensor running. Alerts: wslc logs -f $Name    Stop (wipes alerts): wslc stop $Name" -ForegroundColor Green
if ($FlowLog) { Write-Host "Connection log (inward side, RAM): wslc exec $Name /usr/local/bin/zaptor-ids.sh flows" -ForegroundColor Green }

if ($Follow) { wslc logs -f $Name }
