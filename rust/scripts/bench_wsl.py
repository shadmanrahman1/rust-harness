#!/usr/bin/env python3
"""Same-platform WSL/Linux comparison benchmark: Python omnigent vs release rust-harness."""

from __future__ import annotations

import http.client
import json
import math
import os
import shutil
import sqlite3
import statistics
import subprocess
import tempfile
import time
import urllib.parse
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SEED_N_CONVS = 500
ITEMS_PER_CONV = 10


def resolve_rust_bin() -> str:
    if env_bin := os.environ.get("RUST_HARNESS_BIN"):
        return env_bin
    target_dir = Path(os.environ.get("CARGO_TARGET_DIR", str(REPO_ROOT / "rust" / "target")))
    cand = target_dir / "release" / "rust-harness"
    return str(cand) if cand.is_file() else "rust-harness"


def stats_summary(samples_ms: list[float]) -> dict[str, float | int]:
    s = sorted(samples_ms)
    n = len(s)
    p50 = statistics.median(s)
    idx95 = max(0, min(n - 1, math.ceil(0.95 * n) - 1))
    p95 = s[idx95]
    mean = statistics.mean(s)
    stddev = statistics.stdev(s) if n > 1 else 0.0
    return {
        "p50_ms": round(p50, 3),
        "p95_ms": round(p95, 3),
        "mean_ms": round(mean, 3),
        "stddev_ms": round(stddev, 3),
        "n": n,
    }


def read_proc_rss_mb(pid: int) -> tuple[float, float]:
    rss_kb = 0
    hwm_kb = 0
    try:
        with open(f"/proc/{pid}/status", encoding="utf-8") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    rss_kb = int(line.split()[1])
                elif line.startswith("VmHWM:"):
                    hwm_kb = int(line.split()[1])
    except FileNotFoundError:
        pass
    return round(rss_kb / 1024.0, 2), round(hwm_kb / 1024.0, 2)


def http_req(conn: http.client.HTTPConnection, method: str, path: str, body: dict | None = None) -> tuple[int, bytes]:
    headers = {}
    raw = None
    if body is not None:
        raw = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    conn.request(method, path, body=raw, headers=headers)
    resp = conn.getresponse()
    data = resp.read()
    return resp.status, data


def build_seed_db(db_path: str) -> tuple[str, str]:
    py_exe = str(REPO_ROOT / ".venv" / "bin" / "python")
    seed_script = str(REPO_ROOT / "dev" / "benchmarks" / "omnigent" / "seed.py")
    subprocess.run(
        [py_exe, seed_script, "--database-uri", f"sqlite:///{db_path}", "--sessions", str(SEED_N_CONVS), "--items-per-session", str(ITEMS_PER_CONV), "--projects", "5"],
        check=True,
        stdout=subprocess.DEVNULL,
    )
    conn = sqlite3.connect(db_path)
    row = conn.execute("SELECT lower(hex(id)) FROM conversations ORDER BY updated_at DESC LIMIT 1").fetchone()
    tok_row = conn.execute("SELECT search_text FROM conversation_items WHERE length(search_text) > 15 LIMIT 1").fetchone()
    conn.close()
    assert row is not None
    search_token = "runner"
    if tok_row and tok_row[0]:
        for w in str(tok_row[0]).split():
            clean = "".join(ch for ch in w if ch.isalnum())
            if len(clean) >= 5:
                search_token = clean
                break
    return row[0], search_token


def bench_cold_cli(bin_path: str, args: list[str], env: dict[str, str]) -> dict[str, float | int]:
    samples = []
    for run_idx in range(6):
        t0 = time.perf_counter()
        r = subprocess.run([bin_path] + args, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        assert r.returncode == 0
        dt_ms = (time.perf_counter() - t0) * 1000.0
        if run_idx > 0:
            samples.append(dt_ms)
    return stats_summary(samples)


def bench_server(name: str, cmd_builder, seed_db: str, search_token: str, port: int, base_env: dict[str, str]) -> dict:
    boot_samples: list[float] = []
    final_proc = None
    final_root = None

    for run_idx in range(6):
        root = tempfile.mkdtemp(prefix=f"rh-bench-{name}-")
        cfg = os.path.join(root, "cfg")
        data = os.path.join(root, "data")
        arts = os.path.join(root, "artifacts")
        os.makedirs(cfg, exist_ok=True)
        os.makedirs(data, exist_ok=True)
        os.makedirs(arts, exist_ok=True)
        db_copy = os.path.join(data, "chat.db")
        shutil.copy2(seed_db, db_copy)

        env = base_env.copy()
        env["HOME"] = root
        env["OMNIGENT_CONFIG_HOME"] = cfg
        env["OMNIGENT_DATA_DIR"] = data
        env["OMNIGENT_DATABASE_URI"] = f"sqlite:///{db_copy}"
        cmd = cmd_builder(db_copy, arts, port)

        t0 = time.perf_counter()
        proc = subprocess.Popen(cmd, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        deadline = time.perf_counter() + 120.0
        while time.perf_counter() < deadline:
            if proc.poll() is not None:
                err = proc.stderr.read() if proc.stderr else ""
                raise RuntimeError(f"{name} exited early ({proc.returncode}): {err[:500]}")
            try:
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=1.0)
                st, _ = http_req(c, "GET", "/health")
                c.close()
                if st == 200:
                    break
            except Exception:
                time.sleep(0.02)
        else:
            proc.terminate()
            raise RuntimeError(f"{name} boot timed out (>120s)")
        boot_ms = (time.perf_counter() - t0) * 1000.0
        if run_idx > 0:
            boot_samples.append(boot_ms)

        if run_idx < 5:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
            shutil.rmtree(root, ignore_errors=True)
        else:
            final_proc = proc
            final_root = root

    assert final_proc is not None and final_root is not None
    idle_rss_mb, _ = read_proc_rss_mb(final_proc.pid)
    try:
        hc = http.client.HTTPConnection("127.0.0.1", port, timeout=10.0)
        st, body = http_req(hc, "GET", "/v1/sessions?limit=5")
        assert st == 200
        target_sid = json.loads(body)["data"][0]["id"]

        def measure_http(fn, reqs_per_run: int = 20) -> dict[str, float | int]:
            fn(hc)
            run_medians = []
            for _ in range(5):
                lat = []
                for _ in range(reqs_per_run):
                    t0 = time.perf_counter()
                    fn(hc)
                    lat.append((time.perf_counter() - t0) * 1000.0)
                run_medians.append(statistics.median(lat))
            return stats_summary(run_medians)

        def check_get(path: str) -> None:
            st_code, data_b = http_req(hc, "GET", path)
            assert st_code == 200, f"GET {path} -> {st_code}: {data_b[:200]}"

        def check_post_ev() -> None:
            st_code, data_b = http_req(
                hc,
                "POST",
                f"/v1/sessions/{target_sid}/events",
                {"type": "external_conversation_item", "data": {"item_type": "message", "item_data": {"role": "user", "content": [{"type": "input_text", "text": "bench event"}]}}},
            )
            assert st_code in (200, 202), f"POST events -> {st_code}: {data_b[:200]}"

        q_enc = urllib.parse.urlencode({"limit": 20, "search_query": search_token, "visibility": "all"})
        list_stats = measure_http(lambda _: check_get("/v1/sessions?limit=50"), 20)
        items_stats = measure_http(lambda _: check_get(f"/v1/sessions/{target_sid}/items?limit=50"), 20)
        search_stats = measure_http(lambda _: check_get(f"/v1/sessions?{q_enc}"), 20)
        events_stats = measure_http(lambda _: check_post_ev(), 10)
        hc.close()
        post_rss_mb, peak_rss_mb = read_proc_rss_mb(final_proc.pid)
    finally:
        final_proc.terminate()
        try:
            final_proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            final_proc.kill()
            final_proc.wait(timeout=5)
        shutil.rmtree(final_root, ignore_errors=True)

    return {
        "boot_to_health": stats_summary(boot_samples),
        "list_sessions": list_stats,
        "get_items": items_stats,
        "search_fts": search_stats,
        "post_event": events_stats,
        "idle_rss_mb": idle_rss_mb,
        "post_load_rss_mb": post_rss_mb,
        "peak_rss_mb": peak_rss_mb,
    }


def main() -> None:
    rust_bin = resolve_rust_bin()
    py_bin = str(REPO_ROOT / ".venv" / "bin" / "omnigent")
    tmp = tempfile.mkdtemp(prefix="rh-v07-seed-")
    try:
        seed_db = os.path.join(tmp, "seed.db")
        _, search_token = build_seed_db(seed_db)
        env = os.environ.copy()
        env["PATH"] = "/usr/bin:/bin"

        rust_cli = bench_cold_cli(rust_bin, ["--version"], env)
        py_cli = bench_cold_cli(py_bin, ["--version"], env)
        py_res = bench_server(
            "python",
            lambda db, arts, port: [py_bin, "server", "--host", "127.0.0.1", "--port", str(port), "--database-uri", f"sqlite:///{db}", "--artifact-location", arts],
            seed_db,
            search_token,
            int(os.environ.get("RH_BENCH_PY_PORT", "18781")),
            env,
        )
        rust_res = bench_server(
            "rust",
            lambda db, _arts, port: [rust_bin, "server", "start", "--host", "127.0.0.1", "--port", str(port), "--database-uri", f"sqlite:///{db}", "--data-dir", os.path.dirname(db), "--no-open"],
            seed_db,
            search_token,
            int(os.environ.get("RH_BENCH_RUST_PORT", "18782")),
            env,
        )
        out = {
            "platform": "WSL2 Linux x86_64",
            "seed_rows": {"conversations": SEED_N_CONVS, "conversation_items": SEED_N_CONVS * ITEMS_PER_CONV},
            "rust_binary_bytes": os.path.getsize(rust_bin),
            "rust_binary_mb": round(os.path.getsize(rust_bin) / (1024 * 1024), 2),
            "python": {"cli_version": py_cli, **py_res},
            "rust": {"cli_version": rust_cli, **rust_res},
        }
        print(json.dumps(out, indent=2))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
