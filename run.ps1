<#
.SYNOPSIS
    Starts the Tor gateway (tor-gw), optionally through obfs4 bridges.

.DESCRIPTION
    All gateway containers should be started through this script, so the
    safety flags live in one place (checked by tests/test_tor_gateway.py):

      state     entry guards persist in the tor-data volume
      network   attached to the --internal zaptor-int network at 172.30.99.2
      ports     none published
      bridges   optional; the file is mounted read-only and validated by the
                image's entrypoint, which refuses to start (rather than
                connect directly) if it is empty or invalid

    Direct mode keeps Tor's seccomp sandbox on. Bridge mode turns it off,
    because Tor can't run pluggable transports inside it.

    After a restart, also restart the IDS sensor (ids\run.ps1): it shares
    the gateway's network namespace.

.EXAMPLE
    .\run.ps1                                  # direct Tor connection
.EXAMPLE
    .\run.ps1 -BridgesFile D:\private\bridges.txt   # obfs4 bridges (keep this file out of the repo)
#>
[CmdletBinding()]
param(
    [string]$BridgesFile,
    [string]$Image = 'tor-gateway:1',
    [int]$WaitSeconds = 300
)

$ErrorActionPreference = 'Stop'

# --- Fixed layout (must match zap/run.ps1, ids/run.ps1 and the torrc) --------
$Name      = 'tor-gw'
$Volume    = 'tor-data'
$Network   = 'zaptor-int'
$Subnet    = '172.30.99.0/24'
$GatewayIp = '172.30.99.2'

# --- The safety flags. Every gateway container gets exactly these. ---------
$SafeFlags = @(
    '-d'
    '--name', $Name
    '--rm'
    '-v', "${Volume}:/var/lib/tor"      # entry guards survive restarts
    '--stop-timeout', '30'
)

function Stop-Run($msg) { Write-Host "REFUSING TO RUN: $msg" -ForegroundColor Red; exit 1 }

wslc container inspect $Name *> $null
if ($LASTEXITCODE -eq 0) { Stop-Run "a container named '$Name' already exists. Stop it first: wslc stop $Name (and wslc rm $Name if it remains)" }

# --- Optional bridges ------------------------------------------------------------
$bridgeArgs = @()
if ($BridgesFile) {
    if (-not (Test-Path -LiteralPath $BridgesFile -PathType Leaf)) { Stop-Run "bridges file not found: $BridgesFile" }
    $full = (Resolve-Path -LiteralPath $BridgesFile).Path
    $bridgeArgs = @('-v', "${full}:/etc/tor/bridges.txt:ro")
    Write-Host 'Bridge mode: obfs4 only; Tor sandbox off (required for pluggable transports).'
} else {
    Write-Host 'Direct mode: Tor sandbox on.'
}

# --- Volume and internal network ----------------------------------------------
wslc volume inspect $Volume *> $null
if ($LASTEXITCODE -ne 0) { wslc volume create $Volume | Out-Null }

$netJson = wslc network inspect $Network 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-Host "Creating internal network $Network ($Subnet)"
    wslc network create --internal --subnet $Subnet $Network | Out-Null
    if ($LASTEXITCODE -ne 0) { Stop-Run "could not create $Network" }
    $netJson = wslc network inspect $Network
}
$net = ($netJson | Out-String | ConvertFrom-Json) | Select-Object -First 1
if (-not $net.Internal) { Stop-Run "$Network exists but is NOT --internal (it would have a route out). Remove it and rerun." }

# --- Pre-flight: validate the config (and bridges) with no network at all -----
$check = (wslc run --rm --network none @bridgeArgs $Image --verify 2>&1) -join "`n"
if ($LASTEXITCODE -ne 0 -or $check -notmatch 'Configuration was valid') {
    ($check -split "`n") | Where-Object { $_ -match 'tor-gw:|\[(warn|err)\]' -and $_ -notmatch 'public address|used more than once' } | ForEach-Object { Write-Host $_ }
    Stop-Run 'configuration check failed (see above)'
}

# --- Start, attach, wait for bootstrap -----------------------------------------
wslc run @SafeFlags @bridgeArgs $Image | Out-Null
if ($LASTEXITCODE -ne 0) { Stop-Run 'the gateway container did not start' }
wslc network connect --ip $GatewayIp $Network $Name | Out-Null
if ($LASTEXITCODE -ne 0) { wslc stop $Name *> $null; Stop-Run "could not attach $Name to $Network at $GatewayIp" }

Write-Host "Waiting for Tor to bootstrap (up to $WaitSeconds s)..."
$deadline = (Get-Date).AddSeconds($WaitSeconds)
$ok = $false
while ((Get-Date) -lt $deadline) {
    Start-Sleep -Seconds 5
    wslc container inspect $Name *> $null
    if ($LASTEXITCODE -ne 0) { break }                     # exited (e.g. refused its bridges file)
    wslc exec $Name healthcheck.sh *> $null
    if ($LASTEXITCODE -eq 0) { $ok = $true; break }
}
if (-not $ok) {
    wslc logs $Name 2>&1 | Where-Object { $_ -match 'tor-gw:|\[(warn|err)\]' } | Select-Object -Last 10 | ForEach-Object { Write-Host $_ }
    Stop-Run "Tor did not bootstrap. See: wslc logs $Name"
}
(wslc logs $Name 2>&1) | Where-Object { $_ -match '^tor-gw:' } | ForEach-Object { Write-Host $_ }
Write-Host "Gateway ready at ${GatewayIp}:9050 on $Network. Next: ids\run.ps1, then zap\run.ps1 or browser\run.ps1." -ForegroundColor Green
