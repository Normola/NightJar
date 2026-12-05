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
      ports      none published

    The gateway container (tor-gw) must already be running and healthy. It is
    attached to zaptor-int at 172.30.99.2 if it isn't already.

.EXAMPLE
    .\run.ps1 recon -TargetUrl https://www.example.com/ -TargetScope 'https?://([a-z0-9-]+\.)*example\.com(/.*)?'
.EXAMPLE
    .\run.ps1 plan -PlanPath .\plans\recon-api-discovery.yaml -Env TARGET_URL=...,TARGET_SCOPE=...
.EXAMPLE
    .\run.ps1 daemon            # prints the generated API key
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0, Mandatory)]
    [ValidateSet('daemon', 'recon', 'plan')]
    [string]$Mode,
    [string]$TargetUrl,
    [string]$TargetScope,
    [string]$PlanPath,
    [string[]]$Env = @(),
    [string]$Out = (Join-Path $PSScriptRoot 'out'),
    [string]$ApiKey,
    [string]$Image = 'zaptor-zap:1',
    [string]$Memory = '4G'
)

$ErrorActionPreference = 'Stop'

# --- Fixed network layout (must match torrc SocksPolicy and the image ENV) ---
$Network   = 'zaptor-int'
$Subnet    = '172.30.99.0/24'
$GatewayIp = '172.30.99.2'
$Gateway   = 'tor-gw'
$ZapIp     = @{ daemon = '172.30.99.10'; recon = '172.30.99.11'; plan = '172.30.99.11' }[$Mode]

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
}

Write-Host "Starting ZAP ($Mode) on $Network at $ZapIp; scan data stays in RAM and is wiped on exit."
wslc run @SafeFlags @envArgs @mounts $Image @cmd
exit $LASTEXITCODE
