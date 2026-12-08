# Shared by browser/run.ps1 and zap/run.ps1 (gui mode): shows a container's
# VNC display on Windows WITHOUT publishing a port.
#
#   viewer -> 127.0.0.1:<Port> on Windows (this listener, loopback only)
#          -> `wslc exec -i <container> socat - TCP:127.0.0.1:<inner>`
#          -> the container's own 127.0.0.1
#
# wslc can't publish ports for containers on an --internal network, and a
# container that could publish them would have a route to the internet. So
# each connection is carried over the container's stdin/stdout instead.
# Checked by tests/test_browser.py and tests/test_zap_gui.py.

if (-not ('NightjarRelay' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO;
using System.Net.Sockets;
using System.Threading.Tasks;

public static class NightjarRelay {
    static readonly ConcurrentDictionary<int, Process> Procs = new ConcurrentDictionary<int, Process>();

    // Copies with a flush after every chunk: the pipe to wslc is buffered,
    // and VNC needs small messages delivered at once.
    static async Task Copy(Stream src, Stream dst) {
        var buf = new byte[65536];
        int n;
        while ((n = await src.ReadAsync(buf, 0, buf.Length).ConfigureAwait(false)) > 0) {
            await dst.WriteAsync(buf, 0, n).ConfigureAwait(false);
            await dst.FlushAsync().ConfigureAwait(false);
        }
    }

    public static void Pump(TcpClient client, string container, int innerPort) {
        var psi = new ProcessStartInfo("wslc") {
            RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true,
            UseShellExecute = false, CreateNoWindow = true
        };
        foreach (var a in new[] { "exec", "-i", container, "socat", "-", "TCP:127.0.0.1:" + innerPort })
            psi.ArgumentList.Add(a);
        Process p;
        try { p = Process.Start(psi); } catch { client.Close(); return; }
        Procs[p.Id] = p;
        p.ErrorDataReceived += (s, e) => { };
        p.BeginErrorReadLine();
        client.NoDelay = true;
        var ns = client.GetStream();
        var up = Copy(ns, p.StandardInput.BaseStream);
        var down = Copy(p.StandardOutput.BaseStream, ns);
        Task.WhenAny(up, down).ContinueWith(_ => {
            try { client.Close(); } catch { }
            try { if (!p.HasExited) p.Kill(); } catch { }
            Process gone; Procs.TryRemove(p.Id, out gone);
        });
    }

    public static void KillAll() {
        foreach (var p in Procs.Values) { try { if (!p.HasExited) p.Kill(); } catch { } }
        Procs.Clear();
    }
}
'@
}

# Binds 127.0.0.1:<Port> (loopback ONLY). Returns $null if the port is busy.
function New-LoopbackListener([int]$Port) {
    $l = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, $Port)
    try { $l.Start(); return $l } catch { return $null }
}

# Random VNC password (VNC uses 8 characters), handed to the container on
# stdin only: never in an env var, an argument or the container's config.
function Set-VncPassword([string]$Container, [string[]]$Command) {
    $alphabet = 'abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789'
    $password = -join (1..8 | ForEach-Object { $alphabet[[Security.Cryptography.RandomNumberGenerator]::GetInt32($alphabet.Length)] })
    $psi = [Diagnostics.ProcessStartInfo]::new('wslc')
    foreach ($a in @('exec', '-i', $Container) + $Command) { $psi.ArgumentList.Add($a) }
    $psi.RedirectStandardInput = $true; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
    $psi.UseShellExecute = $false
    $sp = [Diagnostics.Process]::Start($psi)
    $sp.StandardInput.WriteLine($password); $sp.StandardInput.Close()
    $out = $sp.StandardOutput.ReadToEnd() + $sp.StandardError.ReadToEnd(); $sp.WaitForExit()
    if ($sp.ExitCode -ne 0) { throw "could not set the VNC password: $out" }
    return $password
}

# Waits until something answers on 127.0.0.1:<Port> inside the container.
function Wait-InnerPort([string]$Container, [int]$Port, [int]$Seconds = 60) {
    for ($i = 0; $i -lt $Seconds; $i++) {
        Start-Sleep -Seconds 1
        wslc exec $Container socat -u OPEN:/dev/null "TCP:127.0.0.1:$Port" *> $null
        if ($LASTEXITCODE -eq 0) { return $true }
    }
    return $false
}

# Serves viewer connections until the container stops (or Ctrl+C). $OnTick
# runs about every $TickSeconds while serving (e.g. a settings check).
function Invoke-RelayLoop($Listener, [string]$Container, [int]$InnerPort, [scriptblock]$OnTick, [int]$TickSeconds = 15) {
    $lastCheck = [DateTime]::UtcNow
    $lastTick = [DateTime]::UtcNow
    while ($true) {
        if ($Listener.Pending()) {
            [NightjarRelay]::Pump($Listener.AcceptTcpClient(), $Container, $InnerPort)
            continue
        }
        Start-Sleep -Milliseconds 50
        $now = [DateTime]::UtcNow
        if (($now - $lastCheck).TotalSeconds -ge 5) {
            $lastCheck = $now
            wslc container inspect $Container *> $null
            if ($LASTEXITCODE -ne 0) { Write-Host "The $Container container has stopped."; return }
        }
        if ($OnTick -and ($now - $lastTick).TotalSeconds -ge $TickSeconds) {
            $lastTick = $now
            & $OnTick
        }
    }
}

function Stop-Relay($Listener) {
    if ($Listener) { $Listener.Stop() }
    [NightjarRelay]::KillAll()
}
