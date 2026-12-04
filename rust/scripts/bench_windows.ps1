param(
    [string]$RustBin = $env:RUST_HARNESS_BIN,
    [int]$Port = 18783
)

$ErrorActionPreference = 'Stop'

if (-not $RustBin) {
    $targetRoot = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $PSScriptRoot '..\target' }
    $RustBin = Join-Path $targetRoot 'release\rust-harness.exe'
}
if (-not (Test-Path -LiteralPath $RustBin)) {
    throw "Release binary not found at $RustBin"
}

function Get-StatsSummary([double[]]$Samples) {
    $sorted = @($Samples | Sort-Object)
    $n = $sorted.Count
    $mid = [int][Math]::Floor($n / 2)
    $p50 = if ($n % 2 -eq 1) { $sorted[$mid] } else { ($sorted[$mid - 1] + $sorted[$mid]) / 2.0 }
    $idx95 = [Math]::Max(0, [Math]::Min($n - 1, [int][Math]::Ceiling(0.95 * $n) - 1))
    $p95 = $sorted[$idx95]
    $mean = ($sorted | Measure-Object -Average).Average
    $sumSq = 0.0
    foreach ($x in $sorted) { $sumSq += [Math]::Pow($x - $mean, 2) }
    $std = if ($n -gt 1) { [Math]::Sqrt($sumSq / ($n - 1)) } else { 0.0 }
    return @{
        p50_ms = [Math]::Round($p50, 3)
        p95_ms = [Math]::Round($p95, 3)
        mean_ms = [Math]::Round($mean, 3)
        stddev_ms = [Math]::Round($std, 3)
        n = $n
    }
}

# 1. Cold CLI --version (1 warmup + 5 timed)
$cliSamples = @()
for ($i = 0; $i -lt 6; $i++) {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    & $RustBin --version | Out-Null
    $sw.Stop()
    if ($LASTEXITCODE -ne 0) { throw "CLI exited $LASTEXITCODE" }
    if ($i -gt 0) { $cliSamples += $sw.Elapsed.TotalMilliseconds }
}

# 2. Boot to /health + API latency (1 warmup + 5 timed boots)
$bootSamples = @()
$finalProc = $null
$finalRoot = $null
for ($i = 0; $i -lt 6; $i++) {
    $root = Join-Path ([System.IO.Path]::GetTempPath()) ("rh-win-bench-" + [guid]::NewGuid().ToString('N'))
    $cfg = Join-Path $root 'cfg'
    $data = Join-Path $root 'data'
    New-Item -ItemType Directory -Force -Path $cfg, $data | Out-Null
    $db = Join-Path $data 'chat.db'

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $RustBin
    $psi.Arguments = "server start --host 127.0.0.1 --port $Port --database-uri `"sqlite:///$($db.Replace('\', '/'))`" --data-dir `"$data`" --no-open"
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.Environment['OMNIGENT_CONFIG_HOME'] = $cfg
    $psi.Environment['OMNIGENT_DATA_DIR'] = $data

    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $proc = [System.Diagnostics.Process]::Start($psi)
    $healthy = $false
    $deadline = (Get-Date).AddSeconds(30)
    while ((Get-Date) -lt $deadline) {
        if ($proc.HasExited) { throw "rust-harness.exe exited early ($($proc.ExitCode))" }
        try {
            $resp = Invoke-WebRequest -UseBasicParsing -Uri "http://127.0.0.1:$Port/health" -TimeoutSec 1
            if ($resp.StatusCode -eq 200) { $healthy = $true; break }
        } catch { Start-Sleep -Milliseconds 15 }
    }
    $sw.Stop()
    if (-not $healthy) { $proc.Kill(); throw "Server boot timed out" }
    if ($i -gt 0) { $bootSamples += $sw.Elapsed.TotalMilliseconds }

    if ($i -lt 5) {
        $proc.Kill()
        $proc.WaitForExit(5000) | Out-Null
        Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
    } else {
        $finalProc = $proc
        $finalRoot = $root
    }
}

try {
    $finalProc.Refresh()
    $idleRssMb = [Math]::Round($finalProc.WorkingSet64 / 1MB, 2)
    $base = "http://127.0.0.1:$Port"
    $sess = (Invoke-RestMethod -Method Post -Uri "$base/v1/sessions" -ContentType 'application/json' -Body '{"title":"WinBench"}')
    $sid = $sess.id

    function Measure-Endpoint([scriptblock]$Op, [int]$Reqs = 20) {
        & $Op | Out-Null
        $medians = @()
        for ($r = 0; $r -lt 5; $r++) {
            $lats = @()
            for ($k = 0; $k -lt $Reqs; $k++) {
                $t = [System.Diagnostics.Stopwatch]::StartNew()
                & $Op | Out-Null
                $t.Stop()
                $lats += $t.Elapsed.TotalMilliseconds
            }
            $s = @($lats | Sort-Object)
            $medians += $s[[int][Math]::Floor($s.Count / 2)]
        }
        return Get-StatsSummary $medians
    }

    $listStats = Measure-Endpoint { Invoke-WebRequest -UseBasicParsing -Uri "$base/v1/sessions?limit=50" } 20
    $postStats = Measure-Endpoint { Invoke-WebRequest -UseBasicParsing -Method Post -Uri "$base/v1/sessions/$sid/events" -ContentType 'application/json' -Body '{"type":"external_conversation_item","data":{"item_type":"message","item_data":{"role":"user","content":[{"type":"input_text","text":"win_bench_needle"}]}}}' } 10
    $itemsStats = Measure-Endpoint { Invoke-WebRequest -UseBasicParsing -Uri "$base/v1/sessions/$sid/items?limit=50" } 20
    $searchStats = Measure-Endpoint { Invoke-WebRequest -UseBasicParsing -Uri "$base/v1/sessions?limit=20&search_query=win_bench_needle&visibility=all" } 20

    $finalProc.Refresh()
    $peakRssMb = [Math]::Round($finalProc.PeakWorkingSet64 / 1MB, 2)

    $result = @{
        platform = 'Windows 11 native x86_64-pc-windows-gnu'
        binary_bytes = (Get-Item -LiteralPath $RustBin).Length
        cli_version = Get-StatsSummary $cliSamples
        boot_to_health = Get-StatsSummary $bootSamples
        list_sessions = $listStats
        get_items = $itemsStats
        search_fts = $searchStats
        post_event = $postStats
        idle_rss_mb = $idleRssMb
        peak_rss_mb = $peakRssMb
    }
    $result | ConvertTo-Json -Depth 4
} finally {
    if ($finalProc -and -not $finalProc.HasExited) {
        $finalProc.Kill()
        $finalProc.WaitForExit(5000) | Out-Null
    }
    if ($finalRoot) {
        Remove-Item -LiteralPath $finalRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
