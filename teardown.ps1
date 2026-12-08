<#
.SYNOPSIS
    Stops the whole stack cleanly: browser and ZAP first, then the IDS sensor,
    then the Tor gateway.

.DESCRIPTION
    Clients go first, so nothing is left running whose only exit (the gateway)
    has disappeared, and the IDS keeps watching until the clients are gone.

    Each container is stopped gracefully (`wslc stop`, using its own stop
    time-out), so the entrypoints' RAM wipes run. A container still present
    after that is removed.

    The tor-data volume (entry guards) is NEVER removed: keeping the same
    guards is part of Tor's protection. Only delete it yourself, knowingly:
        wslc volume rm tor-data

.PARAMETER RemoveNetwork
    Also remove the internal zaptor-int network (the run scripts recreate it).

.EXAMPLE
    .\teardown.ps1
.EXAMPLE
    .\teardown.ps1 -RemoveNetwork
#>
[CmdletBinding()]
param(
    [switch]$RemoveNetwork
)

$ErrorActionPreference = 'Stop'

$Network = 'zaptor-int'
$Gateway = 'tor-gw'
$Ids     = 'zaptor-ids'
# Clients: the fixed names the run scripts use, plus any other container
# started from a client image (e.g. an old run under another name).
$ClientNames  = @('nightjar-browser', 'zap-gui', 'zap')
$ClientImages = '^(zaptor-zap|nightjar-browser)(:|$)'

function Get-Containers {
    $raw = wslc container ls --all --format json 2>$null
    if ($LASTEXITCODE -ne 0) { throw 'could not list containers (is wslc working?)' }
    @($raw | Where-Object { $_ -match '^\s*\{' } | ForEach-Object { $_ | ConvertFrom-Json })
}

function Stop-Container([string]$Name) {
    wslc container inspect $Name *> $null
    if ($LASTEXITCODE -ne 0) { return }
    Write-Host "Stopping $Name (its RAM wipe runs on stop)..."
    wslc stop $Name *> $null
    wslc container inspect $Name *> $null
    if ($LASTEXITCODE -eq 0) { wslc rm -f $Name *> $null }
    wslc container inspect $Name *> $null
    if ($LASTEXITCODE -eq 0) { Write-Host "  [warn] $Name is still there; check: wslc ps -a" -ForegroundColor Yellow }
    else { Write-Host "  $Name stopped." }
}

# 1. Clients (browser, ZAP in any mode).
$clients = @(Get-Containers | Where-Object { $_.Names -in $ClientNames -or $_.Image -match $ClientImages } |
    ForEach-Object { $_.Names }) + $ClientNames | Select-Object -Unique
foreach ($c in $clients) { Stop-Container $c }

# 2. IDS sensor, then 3. the gateway.
Stop-Container $Ids
Stop-Container $Gateway

if ($RemoveNetwork) {
    wslc network inspect $Network *> $null
    if ($LASTEXITCODE -eq 0) {
        wslc network rm $Network *> $null
        if ($LASTEXITCODE -eq 0) { Write-Host "Removed network $Network." }
        else { Write-Host "  [warn] could not remove $Network (a container still attached?)" -ForegroundColor Yellow }
    }
}

Write-Host 'Done. The tor-data volume (entry guards) was kept.' -ForegroundColor Green
exit 0
