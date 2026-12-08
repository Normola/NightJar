<#
.SYNOPSIS
    Builds the ZAPTOR images (Tor gateway, ZAP, IDS sensor, sandboxed browser) and checks them offline.

.DESCRIPTION
    Building happens over the normal connection (pulling base images, apk/apt).
    That's expected. Nothing here runs Tor or contacts a target.

    After building, each image is inspected in a container started with
    --network none, so the checks themselves cannot send any traffic.

.EXAMPLE
    .\build.ps1                 # build all three, then verify
    .\build.ps1 -Only zap       # just the ZAP image
    .\build.ps1 -Only ids       # just the IDS sensor
    .\build.ps1 -Only browser   # just the sandboxed Tor Browser (amd64 only)
    .\build.ps1 -NoCache        # full rebuild (e.g. to pick up ZAP/Tor updates)
    .\build.ps1 -Engine docker  # use docker instead of wslc
#>
[CmdletBinding()]
param(
    [ValidateSet('all', 'tor', 'zap', 'ids', 'browser')]
    [string]$Only = 'all',
    [switch]$NoCache,
    [switch]$SkipVerify,
    [switch]$SkipTests,
    [string]$Python,
    [string]$Engine = 'wslc',
    [string]$TorTag = 'tor-gateway:1',
    [string]$ZapTag = 'zaptor-zap:1',
    [string]$IdsTag = 'zaptor-ids:1',
    [string]$BrowserTag = 'nightjar-browser:1',
    # Tor Browser release to build. 'latest' asks torproject.org (build time,
    # normal connection) and falls back to the Dockerfile's default.
    [string]$TorBrowserVersion = 'latest'
)

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot

function Write-Step($msg) { Write-Host "==> $msg" -ForegroundColor Cyan }
function Stop-Build($msg) { Write-Host "BUILD FAILED: $msg" -ForegroundColor Red; exit 1 }

function Invoke-Engine {
    & $Engine @args
    if ($LASTEXITCODE -ne 0) { Stop-Build "'$Engine $($args -join ' ')' exited with $LASTEXITCODE" }
}

# Runs a shell snippet inside an image with no network at all.
function Test-InImage($image, $script) {
    $out = & $Engine run --rm --network none --entrypoint sh $image -c $script 2>&1
    return @{ Ok = ($LASTEXITCODE -eq 0); Out = ($out -join "`n") }
}

if (-not (Get-Command $Engine -ErrorAction SilentlyContinue)) {
    Stop-Build "'$Engine' not found on PATH"
}

# --- Pre-flight: required files exist and use LF line endings ----------------
# CRLF in a script breaks its shebang inside the Linux container; in torrc it
# can corrupt option values.
$required = @{
    tor = @('Dockerfile', 'torrc', 'healthcheck.sh', 'tor-entrypoint.sh')
    zap = @('zap/Dockerfile', 'zap/entrypoint.sh', 'zap/firefox-zaptor.js', 'zap/openbox-rc.xml', 'zap/checks/gui-selftest.py', 'zap/wordlists/seclists.lock', 'zap/wordlists/custom/README.md')
    ids = @('ids/Dockerfile', 'ids/entrypoint.sh', 'ids/suricata.yaml', 'ids/zaptor.rules')
    browser = @('browser/Dockerfile', 'browser/entrypoint.sh', 'browser/openbox-rc.xml', 'browser/checks/selftest.py')
}
# Tor Browser is only published for x86_64 Linux.
$isX64 = [Runtime.InteropServices.RuntimeInformation]::OSArchitecture -eq [Runtime.InteropServices.Architecture]::X64
$targets = if ($Only -eq 'all') { @('tor', 'zap', 'ids') + @(if ($isX64) { 'browser' }) } else { @($Only) }
if ($Only -eq 'all' -and -not $isX64) {
    Write-Host '  [info] skipping the browser image: Tor Browser has no official Linux build for this CPU' -ForegroundColor Yellow
}
if ($Only -eq 'browser' -and -not $isX64) { Stop-Build 'Tor Browser has no official Linux build for this CPU (x86_64 only)' }

Write-Step 'Pre-flight checks'
foreach ($t in $targets) {
    foreach ($rel in $required[$t]) {
        $path = Join-Path $root $rel
        if (-not (Test-Path $path)) { Stop-Build "missing $rel" }
        $text = [IO.File]::ReadAllText($path)
        if ($text.Contains("`r")) {
            Stop-Build "$rel has Windows (CRLF) line endings. Convert it to LF, e.g. in VS Code: click 'CRLF' in the status bar and choose 'LF'."
        }
    }
}

# --- Python (unit tests, and the IDS self-test traffic generator) -----------
$py = $null
foreach ($cand in @($Python, 'py', 'python3', 'python') | Where-Object { $_ }) {
    if (Get-Command $cand -ErrorAction SilentlyContinue) {
        & $cand --version *> $null
        if ($LASTEXITCODE -eq 0) { $py = $cand; break }
    }
}

# --- Leak-prevention unit tests (offline) -------------------------------------
if ($SkipTests) {
    Write-Host '  [warn] leak-prevention tests SKIPPED (-SkipTests)' -ForegroundColor Yellow
} else {
    Write-Step 'Leak-prevention tests'
    if (-not $py) { Stop-Build 'no working Python found for the tests (use -Python <path>, or -SkipTests at your own risk)' }
    & $py -I -m unittest discover -s (Join-Path $root 'tests')
    if ($LASTEXITCODE -ne 0) { Stop-Build 'leak-prevention tests failed; fix them before building' }
}

$cacheArgs = if ($NoCache) { @('--no-cache', '--pull') } else { @() }
# Every Dockerfile upgrades its OS packages in a layer keyed on this stamp, so
# even a cached build picks up security updates at least once a day. (A UTC
# date: nothing about this machine.)
$cacheArgs += @('--build-arg', "UPDATE_STAMP=$([DateTime]::UtcNow.ToString('yyyy-MM-dd'))")

# --- Build -------------------------------------------------------------------
if ($targets -contains 'tor') {
    Write-Step "Building $TorTag"
    Invoke-Engine build @cacheArgs -t $TorTag $root
}
if ($targets -contains 'zap') {
    Write-Step "Building $ZapTag"
    Invoke-Engine build @cacheArgs -t $ZapTag (Join-Path $root 'zap')
}
if ($targets -contains 'ids') {
    Write-Step "Building $IdsTag"
    Invoke-Engine build @cacheArgs -t $IdsTag (Join-Path $root 'ids')
}
if ($targets -contains 'browser') {
    # Build time only: which release is current. The download itself is
    # verified against the Tor Browser signing key inside the Dockerfile.
    $tbArgs = @()
    $tbv = $TorBrowserVersion
    if ($tbv -eq 'latest') {
        try {
            $tbv = (Invoke-RestMethod -TimeoutSec 30 'https://aus1.torproject.org/torbrowser/update_3/release/download-linux-x86_64.json').version
        } catch { $tbv = $null }
        if (-not $tbv) { Write-Host '  [warn] could not look up the current Tor Browser release; using the Dockerfile default' -ForegroundColor Yellow }
    }
    if ($tbv) {
        if ($tbv -notmatch '^\d+(\.\d+)+$') { Stop-Build "unexpected Tor Browser version '$tbv'" }
        $tbArgs = @('--build-arg', "TOR_BROWSER_VERSION=$tbv")
    }
    Write-Step "Building $BrowserTag (Tor Browser $(if ($tbv) { $tbv } else { 'default' }))"
    Invoke-Engine build @cacheArgs @tbArgs -t $BrowserTag (Join-Path $root 'browser')
}

if ($SkipVerify) { Write-Step 'Done (verification skipped)'; exit 0 }

# --- Offline verification ----------------------------------------------------
$failed = 0
function Assert-Check($name, $result) {
    if ($result.Ok) { Write-Host "  [ok]   $name" -ForegroundColor Green }
    else {
        Write-Host "  [FAIL] $name" -ForegroundColor Red
        if ($result.Out) { Write-Host ($result.Out -replace '(?m)^', '         ') }
        $script:failed++
    }
}

if ($targets -contains 'tor') {
    Write-Step "Verifying $TorTag (offline)"
    Assert-Check 'torrc parses' (Test-InImage $TorTag 'tor --verify-config -f /etc/tor/torrc >/dev/null')
    Assert-Check 'runs as non-root' (Test-InImage $TorTag '[ "$(id -u)" != 0 ]')
    Assert-Check 'client only, never a relay/exit' (Test-InImage $TorTag 'grep -q "^ClientOnly 1" /etc/tor/torrc && grep -q "^ExitRelay 0" /etc/tor/torrc')
    Assert-Check 'SafeSocks on (DNS leak guard)' (Test-InImage $TorTag 'grep -q "^SafeSocks 1" /etc/tor/torrc')
    Assert-Check 'ControlPort on localhost only' (Test-InImage $TorTag '! grep -E "^ControlPort" /etc/tor/torrc | grep -vq "127.0.0.1"')
    Assert-Check 'AvoidDiskWrites on' (Test-InImage $TorTag 'grep -q "^AvoidDiskWrites 1" /etc/tor/torrc')
    Assert-Check 'obfs4 transport (lyrebird) installed' (Test-InImage $TorTag '[ -x /usr/bin/lyrebird ]')
    Assert-Check 'direct mode: config valid, sandbox on' (Test-InImage $TorTag '/usr/local/bin/tor-entrypoint.sh --verify 2>&1 | grep -q "sandbox is ON" && tor --verify-config -f /etc/tor/torrc | grep -q "Configuration was valid"')
    # A placeholder bridge in a documentation range: only parsed, never contacted (--network none).
    $dummy = 'obfs4 192.0.2.10:443 0123456789ABCDEF0123456789ABCDEF01234567 cert=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA iat-mode=0'
    Assert-Check 'bridge mode: config valid, obfs4 only, sandbox off' (Test-InImage $TorTag "echo '$dummy' > /tmp/b && TOR_BRIDGES_FILE=/tmp/b /usr/local/bin/tor-entrypoint.sh --verify 2>&1 | grep -q 'Configuration was valid' && grep -qx 'UseBridges 1' /run/tor/bridges.conf && grep -qx 'Sandbox 0' /run/tor/bridges.conf")
    Assert-Check 'bridge mode refuses bad lines (no direct fallback)' (Test-InImage $TorTag "echo 'snowflake 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72' > /tmp/b && ! TOR_BRIDGES_FILE=/tmp/b /usr/local/bin/tor-entrypoint.sh 2>/dev/null")

    # Start Tor for real (no network) and ask the kernel whether the filter is on.
    $name = 'tor-sandbox-' + [guid]::NewGuid().ToString('N').Substring(0, 8)
    & $Engine run -d --name $name --network none $TorTag *> $null
    try {
        Start-Sleep -Seconds 8
        $sec = (& $Engine exec $name sh -c 'for p in /proc/[0-9]*; do [ "$(cat $p/comm 2>/dev/null)" = tor ] && grep "^Seccomp:" $p/status; done' 2>&1) -join "`n"
        Assert-Check 'seccomp sandbox active on the running Tor process' @{ Ok = ($sec -match 'Seccomp:\s+2'); Out = "$sec`n$((& $Engine logs $name 2>&1 | Select-Object -Last 8) -join "`n")" }
    } finally {
        & $Engine rm -f $name *> $null
    }
}

if ($targets -contains 'zap') {
    Write-Step "Verifying $ZapTag (offline)"
    Assert-Check 'runs as non-root' (Test-InImage $ZapTag '[ "$(id -u)" != 0 ]')
    Assert-Check 'leaky add-ons removed (ascanrulesBeta, invoke)' (Test-InImage $ZapTag '! ls /zap/plugin /home/zap/.ZAP/plugin 2>/dev/null | grep -Ei "^(ascanrulesBeta|invoke)-"')
    Assert-Check 'callhome present (mandatory in ZAP 2.17)' (Test-InImage $ZapTag 'ls /zap/plugin | grep -q "^callhome-"')
    Assert-Check 'oast present (active rules depend on it)' (Test-InImage $ZapTag 'ls /zap/plugin | grep -q "^oast-"')
    Assert-Check 'network add-on present' (Test-InImage $ZapTag 'ls /zap/plugin | grep -q "^network-"')
    Assert-Check 'hardened Firefox prefs installed' (Test-InImage $ZapTag 'f=$(dirname "$(readlink -f "$(command -v firefox-esr || command -v firefox)")")/defaults/pref/zaptor.js; grep -q "network.http.http2.enabled\", false" "$f" && grep -q "media.peerconnection.enabled\", false" "$f"')
    Assert-Check 'home seed copy present (for RAM-only $HOME)' (Test-InImage $ZapTag '[ -d /opt/zaptor-home/.ZAP ]')
    Assert-Check 'TZ=UTC, neutral locale' (Test-InImage $ZapTag '[ "$TZ" = UTC ] && [ "$LANG" = C.UTF-8 ]')
    Assert-Check 'Selenium Manager offline' (Test-InImage $ZapTag '[ "$SE_OFFLINE" = true ]')
    Assert-Check 'entrypoint refuses non-IP gateway' (Test-InImage $ZapTag 'TOR_SOCKS_HOST=tor-gw /usr/local/bin/zaptor-entrypoint.sh autorun x 2>&1 | grep -q "must be an IPv4 literal"')
    Assert-Check 'entrypoint refuses daemon without API key' (Test-InImage $ZapTag 'unset ZAP_API_KEY; /usr/local/bin/zaptor-entrypoint.sh daemon 2>&1 | grep -q "ZAP_API_KEY must be set"')
    Assert-Check 'desktop add-ons removed (hud, onlineMenu), no Webswing' (Test-InImage $ZapTag '! ls /zap/plugin /home/zap/.ZAP/plugin 2>/dev/null | grep -Ei "^(hud|onlineMenu)-" && [ ! -e /zap/webswing ]')
    Assert-Check 'VNC display tools present' (Test-InImage $ZapTag 'command -v Xvnc && command -v vncpasswd && command -v websockify && command -v openbox && [ -f /etc/zaptor/openbox-rc.xml ]')
    Assert-Check 'noVNC page loads nothing external' (Test-InImage $ZapTag '! grep -hoiE "(src|href)=.?https?://" /usr/share/novnc/*.html')
    Assert-Check 'noVNC forced to viewer-side scaling' (Test-InImage $ZapTag 'grep -q "\"resize\": \"scale\"" /usr/share/novnc/mandatory.json')
    Assert-Check 'wordlists match the pinned lock (SHA-256)' (Test-InImage $ZapTag 'cd /opt/wordlists/seclists && n=$(grep -cE "^[0-9a-f]{64}  " /opt/wordlists/seclists.lock) && [ $n -gt 20 ] && grep -E "^[0-9a-f]{64}  " /opt/wordlists/seclists.lock | sha256sum -c --quiet -')
    Assert-Check 'wordlists read-only for ZAP' (Test-InImage $ZapTag '! touch /opt/wordlists/seclists/x 2>/dev/null && ! touch /opt/wordlists/custom/x 2>/dev/null')
    Assert-Check 'wordlists linked into Fuzzer and Forced Browse' (Test-InImage $ZapTag 'h=/opt/zaptor-home/.ZAP; [ -L $h/fuzzers/seclists ] && [ -r $h/fuzzers/seclists/Fuzzing/special-chars.txt ] && [ -L $h/dirbuster/seclists-common.txt ] && [ -r $h/dirbuster/seclists-common.txt ]')
    Assert-Check 'gui refuses to run without RAM tmpfs' (Test-InImage $ZapTag 'echo 12345678 | /usr/local/bin/zaptor-entrypoint.sh setpass 2>&1 | grep -q "must be a RAM tmpfs"')
}

# --- Start-up check: really start ZAP, with NO network at all ---------------
# Static checks can't tell whether ZAP actually starts (e.g. a removed add-on
# turning out to be mandatory). This asks ZAP's own API what it's running with.
if (($targets -contains 'zap') -and $failed -eq 0) {
    Write-Step "Start-up check for $ZapTag (offline, --network none)"
    $name = 'zaptor-smoke-' + [guid]::NewGuid().ToString('N').Substring(0, 8)
    $bytes = New-Object byte[] 16; [Security.Cryptography.RandomNumberGenerator]::Fill($bytes)
    $key = -join ($bytes | ForEach-Object { $_.ToString('x2') })
    & $Engine run -d --name $name --network none --hostname WORKSTATION --memory 4G --stop-timeout 60 `
        --tmpfs '/home/zap:rw,exec,nosuid,nodev,uid=1000,gid=1000,mode=0700,size=1536m' `
        --tmpfs '/tmp:rw,exec,nosuid,nodev,uid=1000,gid=1000,mode=0700,size=512m' `
        -e "ZAP_API_KEY=$key" $ZapTag daemon *> $null
    function Get-Api($path) {
        $sep = if ($path.Contains('?')) { '&' } else { '?' }
        (& $Engine exec $name curl -s "http://127.0.0.1:58431/JSON/$path${sep}apikey=$key" 2>$null) -join ''
    }
    try {
        $up = $false
        for ($i = 0; $i -lt 40 -and -not $up; $i++) {
            Start-Sleep -Seconds 5
            $up = (Get-Api 'core/view/version/') -match '"version"'
        }
        Assert-Check 'ZAP starts and API answers' @{ Ok = $up; Out = ((& $Engine logs $name 2>&1) -join "`n") }
        if ($up) {
            $addons = Get-Api 'autoupdate/view/installedAddons/'
            foreach ($a in 'network', 'oast', 'callhome', 'ascanrules', 'pscanrules', 'spiderAjax', 'selenium') {
                Assert-Check "add-on loaded: $a" @{ Ok = ($addons -match "`"id`":`"$a`""); Out = '' }
            }
            foreach ($a in 'ascanrulesBeta', 'invoke') {
                Assert-Check "add-on absent: $a" @{ Ok = -not ($addons -match "`"id`":`"$a`""); Out = '' }
            }
            $scanners = Get-Api 'ascan/view/scanners/'
            $n = ([regex]::Matches($scanners, '"policyId"')).Count
            Assert-Check "active scan rules loaded ($n)" @{ Ok = ($n -gt 20); Out = '' }
            Assert-Check 'SOCKS enabled in ZAP' @{ Ok = ((Get-Api 'network/view/isSocksProxyEnabled/') -match 'true'); Out = '' }
            $socks = Get-Api 'network/view/getSocksProxy/'
            Assert-Check 'SOCKS -> 172.30.99.2:9050 v5, remote DNS' @{ Ok = ($socks -match '172\.30\.99\.2' -and $socks -match '9050' -and $socks -match '"version":"?5' -and $socks -match '"useDns":"?true'); Out = $socks }
            Assert-Check 'HTTP upstream proxy disabled' @{ Ok = ((Get-Api 'network/view/isHttpProxyEnabled/') -match 'false'); Out = '' }
            $ua = Get-Api 'network/view/getDefaultUserAgent/'
            Assert-Check 'Tor Browser User-Agent' @{ Ok = ($ua -match 'rv:\d+\.0\) Gecko/20100101 Firefox/'); Out = $ua }
            Assert-Check 'no pass-through hosts' @{ Ok = ((Get-Api 'network/view/getPassThroughs/') -notmatch '"authority"'); Out = '' }
            $zapHome = Get-Api 'core/view/zapHomePath/'
            $mounts = (& $Engine exec $name sh -c 'grep -E " /(home/zap|tmp) " /proc/mounts' 2>$null) -join "`n"
            $onTmpfs = [bool]($mounts -split "`n" | Where-Object { $_ -match '^tmpfs /home/zap ' })
            Assert-Check 'ZAP home is on RAM tmpfs' @{ Ok = ($zapHome -match '/home/zap/\.ZAP' -and $onTmpfs); Out = "$zapHome`n$mounts" }
            $wl = (& $Engine exec $name sh -c 'h=/home/zap/.ZAP; [ -L $h/fuzzers/seclists ] && [ -L $h/dirbuster/seclists-common.txt ] && [ -r $h/dirbuster/seclists-common.txt ] && echo linked' 2>&1) -join ''
            Assert-Check 'wordlists linked in the RAM home (as links, no copy)' @{ Ok = ($wl -match 'linked'); Out = $wl }
        }
        & $Engine stop $name *> $null
        $log = (& $Engine logs $name 2>&1) -join "`n"
        Assert-Check 'RAM wipe ran on stop' @{ Ok = ($log -match 'wiping RAM-backed files'); Out = $log }
        Assert-Check 'container log has no ZAP output (quiet mode)' @{ Ok = ($log -notmatch 'INFO|Setting config|api\.key'); Out = $log }
    } finally {
        & $Engine rm -f $name *> $null
    }
}

# --- Browser fingerprint self-test: what a target's JavaScript can see --------
# Runs the hardened Firefox on zap/checks/fingerprint.html with NO network.
if (($targets -contains 'zap') -and $failed -eq 0) {
    Write-Step "Browser fingerprint self-test for $ZapTag (offline, --network none)"
    $raw = & $Engine run --rm --network none --hostname WORKSTATION `
        --tmpfs '/home/zap:rw,exec,uid=1000,gid=1000,mode=0700,size=512m' `
        --tmpfs '/tmp:rw,exec,uid=1000,gid=1000,mode=0700,size=512m' `
        --entrypoint /opt/zaptor-checks/fp-check.sh $ZapTag 2>&1
    $line = $raw | Where-Object { $_ -match '^\{' } | Select-Object -First 1
    if (-not $line) {
        Assert-Check 'fingerprint page ran' @{ Ok = $false; Out = ($raw -join "`n") }
    } else {
        $fp = $line | ConvertFrom-Json
        $zapUa = (& $Engine run --rm --network none --entrypoint sh $ZapTag -c 'printf %s "$ZAP_USER_AGENT"' 2>$null | Select-Object -Last 1)
        Assert-Check 'browser UA == ZAP UA (one consistent client)' @{
            Ok = ($fp.userAgent -eq $zapUa)
            Out = "browser: $($fp.userAgent)`nZAP:     $zapUa`n-> set ZAP_USER_AGENT in zap/Dockerfile (and general.useragent.override in zap/firefox-zaptor.js) to the browser value" }
        $uaOs = if ($fp.userAgent -match 'Windows') { 'Win' } elseif ($fp.userAgent -match 'Linux') { 'Linux' } elseif ($fp.userAgent -match 'Mac') { 'Mac' } else { '?' }
        Assert-Check 'platform/oscpu agree with UA OS' @{ Ok = ($fp.platform -match $uaOs -and $fp.oscpu -match $uaOs); Out = "platform=$($fp.platform) oscpu=$($fp.oscpu)" }
        Assert-Check 'timezone is UTC+0 (spoofed)' @{ Ok = ($fp.tzOffset -eq 0 -and $fp.timeZone -in @('UTC', 'Etc/UTC', 'GMT', 'Atlantic/Reykjavik')); Out = "$($fp.timeZone) offset=$($fp.tzOffset)" }
        Assert-Check 'language en-US only' @{ Ok = ($fp.language -eq 'en-US' -and $fp.languages[0] -eq 'en-US'); Out = ($fp.languages -join ',') }
        Assert-Check 'WebRTC unavailable (no local-IP leak)' @{ Ok = ($fp.RTCPeerConnection -eq 'undefined' -or -not ($fp.iceCandidates | Where-Object { $_ -match ' typ host' })); Out = ($fp.iceCandidates -join "`n") }
        Assert-Check 'media devices / geolocation / battery unavailable' @{ Ok = ($fp.mediaDevices -eq 'undefined' -and $fp.geolocation -eq 'undefined' -and $fp.getBattery -eq 'undefined'); Out = "media=$($fp.mediaDevices) geo=$($fp.geolocation) battery=$($fp.getBattery)" }
        Assert-Check 'canvas randomised (no stable canvas ID)' @{ Ok = ($fp.canvasStable -eq $false); Out = '' }
        Assert-Check 'build ID spoofed' @{ Ok = ($fp.buildID -eq '20181001000000'); Out = $fp.buildID }
        Write-Host ("  [info] screen={0} dpr={1} cores={2} touch={3} webgl={4} fonts={5}" -f `
            $fp.screen, $fp.devicePixelRatio, $fp.hardwareConcurrency, $fp.maxTouchPoints, $fp.webglRenderer, ($fp.fonts -join ','))
    }
}

# --- Desktop UI self-test (zap/run.ps1 gui), with NO network ------------------
# Starts the VNC display and ZAP's desktop UI against a fake gateway on
# 127.0.0.1: the UI must come up without a blocking dialog, stay silent while
# idle (no news feed, update or marketplace checks), send a request over SOCKS5
# with remote DNS, listen on loopback only, and wipe its RAM files on stop.
if (($targets -contains 'zap') -and $failed -eq 0) {
    Write-Step "Desktop UI self-test for $ZapTag (offline, --network none)"
    $raw = & $Engine run --rm --network none --hostname WORKSTATION --memory 4G `
        --tmpfs '/home/zap:rw,exec,nosuid,nodev,uid=1000,gid=1000,mode=0700,size=1536m' `
        --tmpfs '/tmp:rw,exec,nosuid,nodev,uid=1000,gid=1000,mode=0700,size=512m' `
        --entrypoint python3 $ZapTag /opt/zaptor-checks/gui-selftest.py 2>&1
    $line = $raw | Where-Object { $_ -match '^\{' } | Select-Object -Last 1
    if (-not $line) {
        Assert-Check 'desktop UI self-test ran' @{ Ok = $false; Out = ($raw -join "`n") }
    } else {
        $st = $line | ConvertFrom-Json
        $site = 'www.gamma-selftest.example'
        $ev = @($st.events)
        Assert-Check 'display started (VNC password set)' @{ Ok = ($st.setpass_rc -eq 0 -and $st.display_ready); Out = ($st.entry_log_tail -join "`n") }
        Assert-Check 'desktop UI starts and API answers (no blocking dialog)' @{ Ok = [bool]$st.api_up; Out = ($st.entry_log_tail -join "`n") }
        if ($st.api_up) {
            Assert-Check 'no requests while idle (phone-home)' @{ Ok = (@($st.idle_hosts).Count -eq 0); Out = "unexpected: $(@($st.idle_hosts) -join ', ')" }
            Assert-Check 'desktop add-ons absent (hud, onlineMenu)' @{ Ok = (-not (@($st.addons) | Where-Object { $_ -in 'hud', 'onlineMenu' })); Out = (@($st.addons) -join ', ') }
            Assert-Check 'SOCKS enabled in the desktop UI' @{ Ok = ("$($st.socks_enabled.isSocksProxyEnabled)" -eq 'true'); Out = $st.api_error }
            Assert-Check 'request went over SOCKS5 with remote DNS' @{ Ok = ($ev.Count -gt 0 -and -not ($ev | Where-Object { $_.version -ne 5 -or $_.atyp -ne 3 -or $_.host -ne $site })); Out = ($ev | ConvertTo-Json -Compress) }
        }
        Assert-Check 'nothing listens outside 127.0.0.1' @{ Ok = (@($st.listeners).Count -gt 0 -and -not (@($st.listeners) | Where-Object { $_ -notmatch '^127\.' })); Out = (@($st.listeners) -join ', ') }
        $xa = @($st.xvnc_args)
        Assert-Check 'clipboard off by default (Xvnc flags)' @{ Ok = ($xa -contains '-AcceptCutText=0' -and $xa -contains '-SendCutText=0' -and $xa -contains '-SendPrimary=0' -and $xa -contains '-SetPrimary=0'); Out = ($xa -join ' ') }
        Assert-Check 'RAM wipe ran on stop' @{ Ok = [bool]$st.wiped; Out = ($st.entry_log_tail -join "`n") }
    }
}

# --- IDS sensor: offline checks and rule self-test ----------------------------
# The suricata binary carries file capabilities, so it can only start where
# NET_RAW and NET_ADMIN are in the bounding set: these runs get exactly those,
# and --network none.
if ($targets -contains 'ids') {
    Write-Step "Verifying $IdsTag (offline)"
    $idsCaps = @('--cap-drop', 'ALL', '--cap-add', 'NET_RAW', '--cap-add', 'NET_ADMIN')
    $idsTmp = @('--tmpfs', '/var/log/zaptor-ids:rw,noexec,nosuid,nodev,uid=10101,gid=10101,mode=0700,size=64m')
    function Invoke-Ids { $o = & $Engine run --rm --network none @idsCaps @args 2>&1; @{ Rc = $LASTEXITCODE; Out = ($o -join "`n") } }

    Assert-Check 'runs as non-root' (Test-InImage $IdsTag '[ "$(id -u)" != 0 ]')
    Assert-Check 'no rule updater or bundled rules' (Test-InImage $IdsTag '[ ! -e /usr/bin/suricata-update ] && [ ! -e /etc/suricata/rules ]')
    Assert-Check 'TZ=UTC, neutral locale' (Test-InImage $IdsTag '[ "$TZ" = UTC ] && [ "$LANG" = C.UTF-8 ]')
    $r = Invoke-Ids $IdsTag check
    Assert-Check 'config and rules load (rule errors are fatal; connection-log config too)' @{ Ok = ($r.Rc -eq 0 -and $r.Out -match 'successfully loaded'); Out = $r.Out }
    $sample = '{"timestamp":"2026-01-01T00:00:00.000000+0000","event_type":"flow","src_ip":"172.30.99.10","src_port":40000,"dest_ip":"172.30.99.2","dest_port":9050,"proto":"TCP","flow":{"pkts_toserver":5,"pkts_toclient":4,"bytes_toserver":500,"bytes_toclient":400,"state":"closed"}}'
    $r = Test-InImage $IdsTag "mkdir -p /tmp/l/flows && echo '$sample' > /tmp/l/flows/flows.json && ZAPTOR_IDS_LOG_DIR=/tmp/l /usr/local/bin/zaptor-ids.sh flows"
    Assert-Check 'connection log summary works (flows mode)' @{ Ok = ($r.Ok -and $r.Out -match '172\.30\.99\.10:40000 -> 172\.30\.99\.2:9050 .*bytes=500/400 closed'); Out = $r.Out }
    $r = Invoke-Ids $IdsTag live
    Assert-Check 'refuses to log to disk (no tmpfs)' @{ Ok = ($r.Rc -ne 0 -and $r.Out -match 'must be a RAM tmpfs'); Out = $r.Out }
    $r = Invoke-Ids @idsTmp $IdsTag live
    Assert-Check "refuses outside the gateway's namespace" @{ Ok = ($r.Rc -ne 0 -and $r.Out -match "not the Tor gateway's network namespace"); Out = $r.Out }

    if (-not $py) {
        Assert-Check 'rule self-test (needs Python for the traffic generator)' @{ Ok = $false; Out = 'no working Python found (use -Python <path>)' }
    } else {
        $gen = Join-Path $root 'ids/checks/make_pcap.py'
        foreach ($set in 'bad', 'benign') {
            $want = ((& $py -I $gen --set $set --expect) -join ' ').Trim()
            $o = (& $py -I $gen --set $set | & $Engine run --rm -i --network none @idsCaps $IdsTag selftest 2>&1) -join "`n"
            $got = if ($o -match '(?m)^SIDS:(.*)$') { $Matches[1].Trim() } else { $null }
            $label = if ($set -eq 'bad') { 'every alert rule fires on its leak case' } else { 'no alerts on normal Tor traffic' }
            Assert-Check "rule self-test: $label" @{ Ok = ($null -ne $got -and $got -eq $want); Out = "expected: [$want]`ngot:      [$got]`n$o" }
        }
    }
}

# --- Sandboxed browser: offline checks and self-test ---------------------------
# The self-test starts the real display and Tor Browser with NO network,
# pointed at a fake SOCKS server and a fake DNS server on 127.0.0.1, and
# reports every request the browser tried to make.
if ($targets -contains 'browser') {
    Write-Step "Verifying $BrowserTag (offline)"
    Assert-Check 'runs as non-root' (Test-InImage $BrowserTag '[ "$(id -u)" != 0 ]')
    Assert-Check 'no own tor, no transports, no updater' (Test-InImage $BrowserTag 'b=/opt/tor-browser/Browser; [ ! -e $b/TorBrowser/Tor/tor ] && [ ! -e $b/TorBrowser/Tor/PluggableTransports ] && [ ! -e $b/updater ]')
    Assert-Check 'install is read-only for the browser user' (Test-InImage $BrowserTag '! touch /opt/tor-browser/Browser/x 2>/dev/null && [ -f /opt/tor-browser/Browser/is-packaged-app ]')
    Assert-Check 'policies come from the entrypoint' (Test-InImage $BrowserTag '[ "$(readlink /opt/tor-browser/Browser/distribution/policies.json)" = /tmp/nightjar/policies.json ]')
    Assert-Check 'all browser libraries present' (Test-InImage $BrowserTag 'cd /opt/tor-browser/Browser && ! LD_LIBRARY_PATH=. ldd firefox.real libxul.so 2>&1 | grep "not found"')
    Assert-Check 'noVNC page loads nothing external' (Test-InImage $BrowserTag '! grep -hoiE "(src|href)=.?https?://" /usr/share/novnc/*.html')
    Assert-Check 'noVNC forced to viewer-side scaling' (Test-InImage $BrowserTag 'grep -q "\"resize\": \"scale\"" /usr/share/novnc/mandatory.json')
    Assert-Check 'TZ=UTC, neutral locale' (Test-InImage $BrowserTag '[ "$TZ" = UTC ] && [ "$LANG" = C.UTF-8 ]')
    Assert-Check 'refuses a public SOCKS host' (Test-InImage $BrowserTag 'TOR_SOCKS_HOST=203.0.113.5 /usr/local/bin/nightjar-browser policies 2>&1 | grep -q "not a private address"')
    Assert-Check 'refuses a SOCKS host name (DNS)' (Test-InImage $BrowserTag 'TOR_SOCKS_HOST=tor-gw /usr/local/bin/nightjar-browser policies 2>&1 | grep -q "IPv4 literal"')
    Assert-Check 'refuses to run without RAM tmpfs' (Test-InImage $BrowserTag '/usr/local/bin/nightjar-browser live 2>&1 | grep -q "must be a RAM tmpfs"')

    if ($failed -eq 0) {
        Write-Step "Browser self-test for $BrowserTag (offline, --network none; about a minute)"
        $raw = & $Engine run --rm --network none --dns 127.0.0.1 --dns-search . --hostname WORKSTATION --cap-drop ALL `
            --memory 3G --shm-size 512m --stop-timeout 30 `
            --tmpfs '/home/browser:rw,nosuid,nodev,uid=10200,gid=10200,mode=0700,size=1536m' `
            --tmpfs '/tmp:rw,nosuid,nodev,uid=10200,gid=10200,mode=1777,size=256m' `
            $BrowserTag selftest 2>&1
        $line = $raw | Where-Object { $_ -match '^\{' } | Select-Object -Last 1
        if (-not $line) {
            Assert-Check 'browser self-test ran' @{ Ok = $false; Out = ($raw -join "`n") }
        } else {
            $st = $line | ConvertFrom-Json
            $sites = @('www.alpha-selftest.example', 'www.beta-selftest.example')
            $ev = @($st.socks)
            $hosts = @($ev | ForEach-Object { $_.host } | Sort-Object -Unique)
            Assert-Check 'browser started and reached the (fake) gateway' @{ Ok = ($st.setpass_rc -eq 0 -and $st.browser_running -and $ev.Count -gt 0); Out = ($st.entry_log_tail -join "`n") }
            Assert-Check 'no local DNS lookups' @{ Ok = ($st.dns_listener -and @($st.dns_queries).Count -eq 0); Out = "listener=$($st.dns_listener) queries: $(@($st.dns_queries) -join ', ') $($st.errors -join '; ')" }
            Assert-Check "never uses Tor's default ports (9050/9150 on loopback)" @{ Ok = (@($st.decoy_hits).Count -eq 0); Out = ($st.decoy_hits | ConvertTo-Json -Compress) }
            Assert-Check 'hostnames only (remote DNS), SOCKS5 with credentials' @{ Ok = (-not ($ev | Where-Object { $_.version -ne 5 -or $_.atyp -ne 3 -or -not $_.user })); Out = ($ev | ConvertTo-Json -Compress) }
            Assert-Check 'both test sites requested' @{ Ok = (-not ($sites | Where-Object { $_ -notin $hosts })); Out = "seen: $($hosts -join ', ')" }
            Assert-Check 'no background requests (phone-home)' @{ Ok = (-not ($hosts | Where-Object { $_ -notin $sites })); Out = "unexpected: $(($hosts | Where-Object { $_ -notin $sites }) -join ', ')" }
            $ua = @($ev | Where-Object { $_.host -eq $sites[0] } | ForEach-Object { $_.user } | Sort-Object -Unique)
            $ub = @($ev | Where-Object { $_.host -eq $sites[1] } | ForEach-Object { $_.user } | Sort-Object -Unique)
            Assert-Check 'each site gets its own circuit (SOCKS credentials differ)' @{ Ok = ($ua.Count -gt 0 -and $ub.Count -gt 0 -and -not ($ua | Where-Object { $_ -in $ub })); Out = "a: $($ua -join ',')`nb: $($ub -join ',')" }
            Assert-Check 'nothing listens outside 127.0.0.1' @{ Ok = ($st.listeners.Count -gt 0 -and -not ($st.listeners | Where-Object { $_ -notmatch '^127\.' })); Out = ($st.listeners -join ', ') }
            Assert-Check 'RAM wipe ran on stop' @{ Ok = ($st.wiped -and $st.profile_gone); Out = ($st.entry_log_tail -join "`n") }
        }
    }
}

if ($failed -gt 0) { Stop-Build "$failed verification check(s) failed" }

Write-Step 'Build OK'
Write-Host @"

Images: $(($targets | ForEach-Object { @{ tor = $TorTag; zap = $ZapTag; ids = $IdsTag; browser = $BrowserTag }[$_] }) -join ', ')
Next: start the gateway, then the IDS sensor (ids\run.ps1), and run the leak tests in zap/README.md before using ZAP.
"@
