<#
.SYNOPSIS
    Runs ZAP behind the Tor gateway with every isolation and RAM-only flag applied.

.DESCRIPTION
    All ZAP containers should be started through this script, so the safety
    flags live in one place (and are checked by tests/test_plans_and_docs.py):

      network    only the --internal zaptor-int network (no route out)
      DNS        dead resolver, no inherited search domain
      identity   generic hostname
      memory     $HOME and /tmp are RAM (tmpfs), wiped by the entrypoint on exit;
                 nothing ZAP writes goes to the container's disk layer
      ports      none published (gui mode: see below)

    The gateway container (tor-gw) must already be running and healthy. It is
    attached to zaptor-int at 172.30.99.2 if it isn't already.

.EXAMPLE
    .\run.ps1 recon -TargetUrl https://www.example.com/ -TargetScope 'https?://([a-z0-9-]+\.)*example\.com(/.*)?'
.EXAMPLE
    .\run.ps1 plan -PlanPath .\plans\recon-api-discovery.yaml -Env TARGET_URL=...,TARGET_SCOPE=...
.EXAMPLE
    .\run.ps1 daemon            # prints the generated API key
.EXAMPLE
    .\run.ps1 gui               # ZAP's desktop UI in a tab of your Windows browser (noVNC)
.EXAMPLE
    .\run.ps1 gui -Viewer native   # for a VNC viewer app: connect it to 127.0.0.1:6082

.NOTES
    gui mode shows ZAP's desktop on a VNC display that listens on 127.0.0.1
    INSIDE the container. This script listens on Windows 127.0.0.1:<Port>
    (loopback only, only while it runs) and carries each connection in
    through `wslc exec` (lib/vnc-relay.ps1); nothing is published. ZAP's
    proxy and API also listen on 127.0.0.1 inside the container only.

    The desktop UI lets you change settings the other modes lock (Options >
    Network, User-Agent, scan headers, add-ons). The network layer still
    fails closed, but every 15 s this script asks ZAP's API for the live
    settings and warns if any differ from the locked values.

    -Clipboard turns on copy/paste in both directions (CLIPBOARD only; text that
    is merely highlighted never crosses). Off by default. noVNC 1.3 never reads
    your Windows clipboard by itself: text goes in only when you paste it into
    its side-panel clipboard box. A native VNC viewer, though, sends whatever
    you copy on Windows while it's connected. Anything you paste into a request
    goes to the target through Tor.
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0, Mandatory)]
    [ValidateSet('daemon', 'recon', 'plan', 'gui')]
    [string]$Mode,
    [string]$TargetUrl,
    [string]$TargetScope,
    [string]$PlanPath,
    [string[]]$Env = @(),
    [string]$Out = (Join-Path $PSScriptRoot 'out'),
    [string]$ApiKey,
    [string]$Image = 'zaptor-zap:1',
    [string]$Memory = '4G',
    # gui mode only:
    [ValidateRange(1024, 65535)]
    [int]$Port = 6082,
    # A few common sizes only: an unusual screen size is a fingerprint.
    [ValidateSet('1280x800', '1400x900', '1600x900', '1920x1080')]
    [string]$Geometry = '1600x900',
    # web: noVNC page in your Windows browser. native: raw VNC for a viewer app.
    [ValidateSet('web', 'native')]
    [string]$Viewer = 'web',
    [switch]$NoOpen,
    # Copy/paste between Windows and ZAP (off by default; see .NOTES).
    [switch]$Clipboard
)

$ErrorActionPreference = 'Stop'

# --- Fixed network layout (must match torrc SocksPolicy and the image ENV) ---
$Network   = 'zaptor-int'
$Subnet    = '172.30.99.0/24'
$GatewayIp = '172.30.99.2'
$Gateway   = 'tor-gw'
$ZapIp     = @{ daemon = '172.30.99.10'; recon = '172.30.99.11'; plan = '172.30.99.11'; gui = '172.30.99.12' }[$Mode]

# --- The safety flags. Every ZAP container gets exactly these. -------------
$SafeFlags = @(
    '--rm'
    '--network', $Network
    '--ip', $ZapIp
    '--dns', '127.0.0.1'                 # resolver that doesn't exist: lookups fail closed
    '--dns-search', '.'                  # drop the host's search domain (e.g. "lan")
    '--hostname', 'WORKSTATION'          # generic; NTLM sends this to targets
    '--memory', $Memory                  # tmpfs below counts against this
    '--stop-timeout', '60'               # time for ZAP to stop and the RAM wipe to run
    '--tmpfs', '/home/zap:rw,exec,nosuid,nodev,uid=1000,gid=1000,mode=0700,size=1536m'
    '--tmpfs', '/tmp:rw,exec,nosuid,nodev,uid=1000,gid=1000,mode=0700,size=512m'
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

# --- Mode-specific arguments --------------------------------------------------
$envArgs = @()
foreach ($e in $Env) { $envArgs += @('-e', $e) }
$mounts = @()
$cmd = @()

switch ($Mode) {
    'daemon' {
        if (-not $ApiKey) {
            $bytes = New-Object byte[] 32
            [Security.Cryptography.RandomNumberGenerator]::Fill($bytes)
            $ApiKey = -join ($bytes | ForEach-Object { $_.ToString('x2') })
            Write-Host "API key: $ApiKey"
        }
        $envArgs += @('-e', "ZAP_API_KEY=$ApiKey")
        $cmd = @('daemon')
        $SafeFlags = @('-d', '--name', 'zap') + $SafeFlags
    }
    'recon' {
        if (-not $TargetUrl -or -not $TargetScope) { Stop-Run 'recon needs -TargetUrl and -TargetScope' }
        New-Item -ItemType Directory -Force $Out | Out-Null
        $envArgs += @('-e', "TARGET_URL=$TargetUrl", '-e', "TARGET_SCOPE=$TargetScope")
        $mounts = @('-v', "$(Join-Path $PSScriptRoot 'plans'):/zap/plans:ro", '-v', "${Out}:/zap/wrk")
        $cmd = @('autorun', '/zap/plans/recon-api-discovery.yaml')
    }
    'plan' {
        if (-not $PlanPath -or -not (Test-Path $PlanPath)) { Stop-Run 'plan needs -PlanPath to an existing file' }
        $planFull = (Resolve-Path $PlanPath).Path
        New-Item -ItemType Directory -Force $Out | Out-Null
        $mounts = @('-v', "$(Split-Path $planFull):/zap/plans:ro", '-v', "${Out}:/zap/wrk")
        $cmd = @('autorun', "/zap/plans/$(Split-Path $planFull -Leaf)")
    }
    'gui' {
        # Random API key (run.ps1 uses it to check ZAP's live settings).
        $bytes = New-Object byte[] 32
        [Security.Cryptography.RandomNumberGenerator]::Fill($bytes)
        $ApiKey = -join ($bytes | ForEach-Object { $_.ToString('x2') })
        New-Item -ItemType Directory -Force $Out | Out-Null
        $envArgs += @('-e', "ZAP_API_KEY=$ApiKey", '-e', "ZAPTOR_GEOMETRY=$Geometry", '-e', "ZAPTOR_CLIPBOARD=$(if ($Clipboard) { 1 } else { 0 })")
        $mounts = @('-v', "${Out}:/zap/wrk")     # for reports you save from the UI
        $cmd = @('gui')
        $SafeFlags = @('-d', '--name', 'zap-gui') + $SafeFlags
    }
}

if ($Mode -eq 'gui') {
    $Name = 'zap-gui'
    $InnerPort = @{ web = 6080; native = 5901 }[$Viewer]   # 127.0.0.1 INSIDE the container
    wslc container inspect $Name *> $null
    if ($LASTEXITCODE -eq 0) { Stop-Run "a container named '$Name' already exists. Stop it first: wslc stop $Name" }

    . (Join-Path $PSScriptRoot '..\lib\vnc-relay.ps1')
    # Bind first, so a busy port fails before anything starts. Loopback ONLY.
    $listener = New-LoopbackListener $Port
    if (-not $listener) { Stop-Run "127.0.0.1:$Port is in use. Pick another with -Port." }

    function Get-ZapApi([string]$path) {
        $sep = if ($path.Contains('?')) { '&' } else { '?' }
        $raw = (wslc exec $Name curl -s -m 10 "http://127.0.0.1:58431/JSON/$path${sep}apikey=$ApiKey" 2>$null) -join ''
        try { return $raw | ConvertFrom-Json } catch { return $null }
    }

    # Installed add-on ids; empty while ZAP isn't answering properly. (Piping
    # a missing list into ForEach-Object would yield one $null "id".)
    function Get-ZapAddonIds {
        $list = (Get-ZapApi 'autoupdate/view/installedAddons/').installedAddons
        return @(@($list) | Where-Object { $_ -and $_.id } | ForEach-Object { [string]$_.id })
    }

    # The values every other mode locks with -config. In the desktop UI they
    # can be changed under Options, so they are checked while ZAP runs.
    function Get-ZapDrift {
        $d = @()
        $en = Get-ZapApi 'network/view/isSocksProxyEnabled/'
        if (-not $en) { return $null }                       # ZAP not answering (starting or closing)
        # Fail closed: a missing or unexpected value counts as drift.
        if ("$($en.isSocksProxyEnabled)" -ne 'true') { $d += 'SOCKS proxy turned OFF (requests will fail, not leak)' }
        $sx = (Get-ZapApi 'network/view/getSocksProxy/').getSocksProxy
        if ("$($sx.host)" -ne $GatewayIp -or "$($sx.port)" -ne '9050') { $d += "SOCKS proxy changed to $($sx.host):$($sx.port)" }
        if ("$($sx.version)" -ne '5') { $d += "SOCKS version changed to $($sx.version)" }
        if ("$($sx.useDns)" -ne 'True') { $d += 'SOCKS remote DNS turned OFF' }
        if ("$((Get-ZapApi 'network/view/isHttpProxyEnabled/').isHttpProxyEnabled)" -ne 'false') { $d += 'an HTTP upstream proxy was turned ON' }
        $pt = Get-ZapApi 'network/view/getPassThroughs/'
        if ($null -eq $pt.getPassThroughs -or @($pt.getPassThroughs).Count -gt 0) { $d += 'pass-through hosts were added (those connections bypass SOCKS)' }
        $ua = "$((Get-ZapApi 'network/view/getDefaultUserAgent/').getDefaultUserAgent)"
        if ($ua -ne $script:ExpectedUa) { $d += "User-Agent changed to '$ua'" }
        if ("$((Get-ZapApi 'ascan/view/optionInjectPluginIdInHeader/').InjectPluginIdInHeader)" -ne 'false') { $d += 'X-ZAP-Scan-ID header turned ON (identifies the scanner)' }
        $ids = Get-ZapAddonIds
        if ($ids.Count -eq 0) { return $null }               # not answering properly: no verdict
        $new = @($ids | Where-Object { $_ -notin $script:BaselineAddons })
        if ($new) { $d += "add-ons installed during this session (not audited): $($new -join ', ')" }
        if ($ids -contains 'hud') { $d += 'the HUD add-on is loaded' }
        return ,$d
    }

    $started = $false
    try {
        Write-Host "Starting ZAP's desktop UI on $Network at $ZapIp; scan data stays in RAM and is wiped on exit."
        wslc run @SafeFlags @envArgs @mounts $Image @cmd | Out-Null
        if ($LASTEXITCODE -ne 0) { Stop-Run 'the ZAP container did not start' }
        $started = $true

        # Random VNC password, passed on stdin only (see lib/vnc-relay.ps1).
        try { $password = Set-VncPassword $Name @('/usr/local/bin/zaptor-entrypoint.sh', 'setpass') } catch { Stop-Run $_ }
        if (-not (Wait-InnerPort $Name $InnerPort)) {
            Write-Host ((wslc logs $Name 2>&1) -join "`n")
            Stop-Run 'the display did not come up (log above)'
        }

        # Baseline once ZAP's API answers: the add-ons the image ships with.
        Write-Host 'Waiting for ZAP to start (about a minute)...'
        $script:ExpectedUa = ((wslc exec $Name printenv ZAP_USER_AGENT 2>$null) -join '').Trim()
        $script:BaselineAddons = @()
        for ($i = 0; $i -lt 60 -and $script:BaselineAddons.Count -eq 0; $i++) {
            Start-Sleep -Seconds 3
            $script:BaselineAddons = Get-ZapAddonIds
        }
        # One full check must succeed before the display is handed out; no
        # answer counts as a failure, not as "no drift".
        $first = $null
        for ($i = 0; $i -lt 10 -and $script:BaselineAddons.Count -gt 0 -and $null -eq $first; $i++) {
            $first = Get-ZapDrift
            if ($null -eq $first) { Start-Sleep -Seconds 3 }
        }
        if ($null -eq $first) {
            Write-Host ((wslc logs $Name 2>&1) -join "`n")
            Stop-Run "ZAP's API did not answer (log above)"
        }
        if ($first.Count -gt 0) { Stop-Run "ZAP started with unexpected settings: $($first -join '; ')" }

        Write-Host ''
        Write-Host "ZAP is ready." -ForegroundColor Green
        if ($Viewer -eq 'web') {
            $url = "http://127.0.0.1:$Port/vnc.html?autoconnect=1&resize=scale&reconnect=1"
            Write-Host "  Open:      $url"
        } else {
            Write-Host "  VNC viewer: connect to 127.0.0.1:$Port"
        }
        Write-Host "  Password:  $password"
        Write-Host "  Listening on 127.0.0.1:$Port only. Save reports to /zap/wrk (= $Out)."
        Write-Host "  Don't change Options > Network/Connection, and don't install add-ons; this window warns if you do."
        if ($Clipboard) {
            Write-Host "  Clipboard is ON. With noVNC, paste into its side-panel clipboard box to send text in." -ForegroundColor Yellow
            Write-Host "  A native VNC viewer sends everything you copy on Windows while connected: prefer -Viewer web." -ForegroundColor Yellow
        }
        Write-Host "  Ctrl+C here, or File > Exit in ZAP, stops it and wipes its RAM."
        Write-Host ''
        if ($Viewer -eq 'web' -and -not $NoOpen) { Start-Process $url }

        $script:lastDrift = ''
        Invoke-RelayLoop $listener $Name $InnerPort -OnTick {
            $now = Get-ZapDrift
            if ($null -eq $now) { return }
            $key = $now -join '|'
            if ($key -ne $script:lastDrift) {
                if ($now) {
                    Write-Host "[WARNING] ZAP's settings differ from the locked values:" -ForegroundColor Red
                    $now | ForEach-Object { Write-Host "  - $_" -ForegroundColor Red }
                    Write-Host '  Change them back in ZAP (or stop it with Ctrl+C).' -ForegroundColor Red
                } else {
                    Write-Host '[ok] ZAP settings are back to the locked values.' -ForegroundColor Green
                }
                $script:lastDrift = $key
            }
        }
    } finally {
        Stop-Relay $listener
        if ($started) {
            wslc container inspect $Name *> $null
            if ($LASTEXITCODE -eq 0) {
                Write-Host 'Stopping ZAP (wiping RAM)...'
                wslc stop $Name *> $null
            }
            Write-Host 'ZAP stopped and wiped.'
        }
    }
    exit 0
}

Write-Host "Starting ZAP ($Mode) on $Network at $ZapIp; scan data stays in RAM and is wiped on exit."
wslc run @SafeFlags @envArgs @mounts $Image @cmd
exit $LASTEXITCODE
