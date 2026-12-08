<#
.SYNOPSIS
    Runs the sandboxed Tor Browser behind the Tor gateway and shows it in your
    Windows browser (noVNC) or any VNC viewer, on 127.0.0.1 only.

.DESCRIPTION
    All browser containers should be started through this script, so the
    safety flags live in one place (checked by tests/test_browser.py):

      network    only the --internal zaptor-int network (no route out);
                 every request goes to the gateway's SOCKS port
      DNS        dead resolver, no inherited search domain
      identity   generic hostname, UTC, neutral locale
      memory     the profile, downloads and display live in RAM (tmpfs) and
                 are wiped when the container stops
      privileges every capability dropped; runs as a normal user
      ports      none published. The container has no network listener at
                 all: its VNC server and noVNC page listen on 127.0.0.1
                 inside the container.

    How the display reaches you: this script listens on 127.0.0.1:<Port> on
    Windows (loopback only, and only while it runs). Each connection is
    carried into the container through `wslc exec -i ... socat`, i.e. over
    the container's stdin/stdout, never over a network. (wslc can't publish
    ports for containers on an --internal network, and a container that
    could publish them would have a route to the internet.)

    The VNC password is random per run, set through stdin (not in the
    container's environment or config), and printed here.

    Ctrl+C (or closing this window) stops the container and wipes it.

.EXAMPLE
    .\run.ps1                       # opens http://127.0.0.1:6081/vnc.html in your browser
.EXAMPLE
    .\run.ps1 -Viewer native       # for a VNC viewer app (e.g. TigerVNC): connect it to 127.0.0.1:6081
.EXAMPLE
    .\run.ps1 -Geometry 1600x900
#>
[CmdletBinding()]
param(
    [ValidateRange(1024, 65535)]
    [int]$Port = 6081,
    # A few common sizes only: an unusual screen size is a fingerprint.
    [ValidateSet('1280x800', '1400x900', '1600x900', '1920x1080')]
    [string]$Geometry = '1400x900',
    # web: noVNC page in your Windows browser. native: raw VNC for a viewer app.
    [ValidateSet('web', 'native')]
    [string]$Viewer = 'web',
    [switch]$NoOpen,
    [string]$Image = 'nightjar-browser:1',
    [string]$Memory = '3G'
)

$ErrorActionPreference = 'Stop'

# --- Fixed layout (must match zap/run.ps1, ids/run.ps1 and the torrc) --------
$Network   = 'zaptor-int'
$Subnet    = '172.30.99.0/24'
$GatewayIp = '172.30.99.2'
$Gateway   = 'tor-gw'
$BrowserIp = '172.30.99.20'
$Name      = 'nightjar-browser'
# Both listen on 127.0.0.1 INSIDE the container: the noVNC page, or raw VNC.
$InnerPort = @{ web = 6080; native = 5901 }[$Viewer]

# --- The safety flags. Every browser container gets exactly these. ---------
$SafeFlags = @(
    '-d'
    '--name', $Name
    '--rm'
    '--network', $Network
    '--ip', $BrowserIp
    '--dns', '127.0.0.1'                 # resolver that doesn't exist: lookups fail closed
    '--dns-search', '.'                  # drop the host's search domain (e.g. "lan")
    '--hostname', 'WORKSTATION'          # generic
    '--cap-drop', 'ALL'
    '--memory', $Memory                  # tmpfs below counts against this
    '--shm-size', '512m'                 # Firefox needs a larger /dev/shm
    '--stop-timeout', '30'               # time for the RAM wipe to run
    '--tmpfs', '/home/browser:rw,nosuid,nodev,uid=10200,gid=10200,mode=0700,size=1536m'
    '--tmpfs', '/tmp:rw,nosuid,nodev,uid=10200,gid=10200,mode=1777,size=256m'
    '-e', "NIGHTJAR_GEOMETRY=$Geometry"
)

function Stop-Run($msg) { Write-Host "REFUSING TO RUN: $msg" -ForegroundColor Red; exit 1 }

# --- Network: must exist and be internal ------------------------------------
$netJson = wslc network inspect $Network 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-Host "Creating internal network $Network ($Subnet)"
    wslc network create --internal --subnet $Subnet $Network | Out-Null
    if ($LASTEXITCODE -ne 0) { Stop-Run "could not create $Network" }
    $netJson = wslc network inspect $Network
}
$net = ($netJson | Out-String | ConvertFrom-Json) | Select-Object -First 1
if (-not $net.Internal) { Stop-Run "$Network exists but is NOT --internal (it would have a route out). Remove it and rerun." }

# --- Gateway: running, healthy, on zaptor-int at the fixed IP ---------------
$gwJson = wslc container inspect $Gateway 2>$null
if ($LASTEXITCODE -ne 0) { Stop-Run "gateway '$Gateway' is not running. Start it first (see README.md)." }
$gw = ($gwJson | Out-String | ConvertFrom-Json) | Select-Object -First 1
$health = $gw.State.Health.Status
if ($health -and $health -ne 'healthy') { Stop-Run "gateway is '$health', not healthy (Tor not bootstrapped yet?)" }
$gwNets = $gw.NetworkSettings.Networks
if (-not $gwNets.$Network) {
    Write-Host "Attaching $Gateway to $Network at $GatewayIp"
    wslc network connect --ip $GatewayIp $Network $Gateway | Out-Null
    if ($LASTEXITCODE -ne 0) { Stop-Run "could not attach $Gateway to $Network" }
} elseif ($gwNets.$Network.IPAddress -ne $GatewayIp) {
    Stop-Run "$Gateway is on $Network at $($gwNets.$Network.IPAddress), expected $GatewayIp"
}

# --- IDS sensor: not required, but without it leak attempts go unreported ---
wslc container inspect zaptor-ids *> $null
if ($LASTEXITCODE -ne 0) {
    Write-Host "[warn] IDS sensor is not running: blocked leak attempts won't be reported. Start it with ..\ids\run.ps1" -ForegroundColor Yellow
}

# --- One browser at a time ------------------------------------------------------
wslc container inspect $Name *> $null
if ($LASTEXITCODE -eq 0) { Stop-Run "a container named '$Name' already exists. Stop it first: wslc stop $Name" }

# --- Relay: loopback listener -> wslc exec -> socat -> 127.0.0.1 inside ------
. (Join-Path $PSScriptRoot '..\lib\vnc-relay.ps1')

# Bind first, so a busy port fails before anything starts. Loopback ONLY.
$listener = New-LoopbackListener $Port
if (-not $listener) { Stop-Run "127.0.0.1:$Port is in use. Pick another with -Port." }

$started = $false
try {
    Write-Host "Starting Tor Browser on $Network at $BrowserIp; profile and downloads stay in RAM."
    wslc run @SafeFlags $Image live | Out-Null
    if ($LASTEXITCODE -ne 0) { Stop-Run 'the browser container did not start' }
    $started = $true

    # Random VNC password, passed on stdin only (see lib/vnc-relay.ps1).
    try { $password = Set-VncPassword $Name @('/usr/local/bin/nightjar-browser', 'setpass') } catch { Stop-Run $_ }

    if (-not (Wait-InnerPort $Name $InnerPort)) {
        Write-Host ((wslc logs $Name 2>&1) -join "`n")
        Stop-Run 'the display did not come up (log above)'
    }

    Write-Host ''
    Write-Host "Tor Browser is ready." -ForegroundColor Green
    if ($Viewer -eq 'web') {
        $url = "http://127.0.0.1:$Port/vnc.html?autoconnect=1&resize=scale&reconnect=1"
        Write-Host "  Open:      $url"
    } else {
        Write-Host "  VNC viewer: connect to 127.0.0.1:$Port"
    }
    Write-Host "  Password:  $password"
    Write-Host "  Listening on 127.0.0.1:$Port only. Ctrl+C stops the browser and wipes it."
    Write-Host ''
    if ($Viewer -eq 'web' -and -not $NoOpen) { Start-Process $url }

    # Serve until Ctrl+C or the container stops.
    Invoke-RelayLoop $listener $Name $InnerPort
} finally {
    Stop-Relay $listener
    if ($started) {
        wslc container inspect $Name *> $null
        if ($LASTEXITCODE -eq 0) {
            Write-Host 'Stopping the browser (wiping RAM)...'
            wslc stop $Name *> $null
        }
        Write-Host 'Browser stopped and wiped.'
    }
}
exit 0
