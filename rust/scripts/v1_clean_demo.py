#!/usr/bin/env python3
"""Clean-install preview/release demonstration against an empty temporary directory."""

from __future__ import annotations

import http.client
import json
import os
import shutil
import socket
import subprocess
import tempfile
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]


def resolve_rust_bin() -> str:
    if env_bin := os.environ.get("RUST_HARNESS_BIN"):
        return env_bin
    target_dir = Path(os.environ.get("CARGO_TARGET_DIR", str(REPO_ROOT / "rust" / "target")))
    for profile in ("release", "debug"):
        cand = target_dir / profile / "rust-harness"
        if cand.is_file():
            return str(cand)
    return "rust-harness"


def main() -> None:
    bin_path = resolve_rust_bin()
    web_ui = str(REPO_ROOT / "omnigent" / "server" / "static" / "web-ui")
    port = int(os.environ.get("RH_DEMO_PORT", "18786"))
    root = tempfile.mkdtemp(prefix="rh-v1-demo-")
    cfg = os.path.join(root, "cfg")
    data = os.path.join(root, "data")
    db = os.path.join(data, "chat.db")
    os.makedirs(cfg, exist_ok=True)
    os.makedirs(data, exist_ok=True)
    env = {"PATH": "/usr/bin:/bin", "HOME": root, "OMNIGENT_CONFIG_HOME": cfg, "OMNIGENT_DATA_DIR": data}

    def req(method: str, path: str, body: dict | None = None) -> tuple[int, bytes]:
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
        hdrs = {}
        raw = None
        if body is not None:
            raw = json.dumps(body).encode()
            hdrs["Content-Type"] = "application/json"
        c.request(method, path, body=raw, headers=hdrs)
        r = c.getresponse()
        b = r.read()
        c.close()
        return r.status, b

    def start_srv() -> subprocess.Popen[bytes]:
        p = subprocess.Popen(
            [bin_path, "server", "start", "--host", "127.0.0.1", "--port", str(port), "--database-uri", f"sqlite:///{db}", "--web-ui-dir", web_ui, "--no-open"],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        for _ in range(100):
            try:
                st, _ = req("GET", "/health")
                if st == 200:
                    return p
            except Exception:
                time.sleep(0.05)
        raise RuntimeError("Demo server failed to boot")

    try:
        p = start_srv()
        try:
            st, info_b = req("GET", "/v1/info")
            assert st == 200 and json.loads(info_b)["server_version"] == "0.24.0"
            st, logo_b = req("GET", "/v1/branding/logo/light")
            assert st == 200 and b"Rust Harness" in logo_b
            st, spa_b = req("GET", "/")
            assert st == 200 and b"<!doctype html" in spa_b.lower()

            st, ag_b = req("POST", "/api/agents", {"name": "v1-demo-agent", "description": "demo"})
            assert st == 201
            aid = json.loads(ag_b)["id"]

            st, sess_b = req("POST", "/v1/sessions", {"agent_id": aid, "title": "V1 Demo", "workspace": root})
            assert st == 201
            sid = json.loads(sess_b)["id"]

            st, _ = req(
                "POST",
                f"/v1/sessions/{sid}/events",
                {"type": "message", "data": {"role": "user", "content": [{"type": "input_text", "text": "v1_demo_search_needle"}]}},
            )
            assert st == 202

            st, fork_b = req("POST", f"/v1/sessions/{sid}/fork", {"title": "V1 Demo Fork"})
            assert st == 201 and len(json.loads(fork_b)["items"]) == 1

            st, _ = req("POST", f"/v1/sessions/{sid}/resources/terminals", {"terminal_name": "demo"})
            assert st == 201
            with socket.create_connection(("127.0.0.1", port), timeout=3) as s:
                s.sendall(
                    (
                        f"GET /v1/sessions/{sid}/resources/terminals/demo/attach HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
                    ).encode()
                )
                assert s.recv(256).decode(errors="ignore").startswith("HTTP/1.1 101")
        finally:
            p.terminate()
            p.wait(timeout=5)

        p2 = start_srv()
        try:
            st, s_after = req("GET", f"/v1/sessions/{sid}")
            assert st == 200 and len(json.loads(s_after)["items"]) == 1
            st, hits = req("GET", "/v1/sessions/search?q=v1_demo_search_needle")
            assert st == 200 and len(json.loads(hits)["data"]) >= 1
        finally:
            p2.terminate()
            p2.wait(timeout=5)
        print("V1.0 CLEAN-INSTALL DEMO PASSED")
    finally:
        shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    main()
