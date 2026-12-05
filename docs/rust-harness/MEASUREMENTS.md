# Rust Harness benchmark notes

## WSL2 paired runtime comparison

Measured Python Omnigent v0.24.0 (source commit [`0814a55`](https://github.com/omnigent-ai/omnigent/commit/0814a5599d516862ab6e1bfd5e5c09a31f76c559)) against the Rust preview candidate with binary SHA-256 `c0a3e300124ae80a3ff8026c0562708c31cc054d0d0119c9f47bc406ca3273f2`. Both arms ran on the same WSL2 Ubuntu 24.04 x86-64 host with an identical seeded SQLite database of 15 sessions. Run order alternated across three repetitions. Each arm used 15 warm-up requests and 100 timed requests per repetition.

The mixed loopback workload exercised health, server info, session listing, the agent catalog, and session items. Startup was measured to the health endpoint. RSS describes the server process and excludes WSL virtual machine memory. Request latency and throughput measurements exclude vendor model execution.

| Metric | Python | Rust |
| --- | ---: | ---: |
| Cold start median | 10,190.95 ms | 78.13 ms |
| Idle RSS median | 196.48 MB | 14.30 MB |
| Peak RSS median | 202.19 MB | 15.96 MB |
| API latency P50 | 4.307 ms | 0.670 ms |
| API latency P95 | 8.880 ms | 2.096 ms |
| API latency P99 | 9.255 ms | 2.406 ms |
| Throughput median | 213.44 req/s | 1,083.21 req/s |

| Repetition | Python boot (ms) | Rust boot (ms) | Python throughput (req/s) | Rust throughput (req/s) |
| --- | ---: | ---: | ---: | ---: |
| 1 | 10,190.95 | 74.74 | 223.95 | 1,097.24 |
| 2 | 9,983.15 | 80.00 | 213.44 | 1,083.21 |
| 3 | 10,402.33 | 78.13 | 212.04 | 1,053.70 |

The native executable packages startup and request handlers without requiring the legacy Python daemon. The paired test measures the combined effect of the port and its startup path. It does not isolate the implementation language, nor estimate vendor response latency or subscription usage.

## Native Windows

The separate x86-64 Windows 11 Rust baseline used five runs of [`bench_windows.ps1`](../../rust/scripts/bench_windows.ps1) and the release artifact with SHA-256 `5d071544e5fbce9e9b540469df187ed955d8a0895b1812491dc3d68aea62ccee`. The table reports a native Windows working set. The paired comparison above uses Linux RSS inside WSL2.

| Metric | Rust result |
| --- | ---: |
| CLI version command P50 | 11.209 ms |
| Server boot P50 | 520.925 ms |
| Session list request P95 | 9.731 ms |
| Idle working set | 12.30 MB |
| Peak working set | 13.84 MB |
