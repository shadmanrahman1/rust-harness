#!/usr/bin/env python3
"""Live end-to-end server, CLI alias, SDK, SSE, elicitation, WS terminal, and restart check."""

from __future__ import annotations

import asyncio
import io
import os
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path

import httpx

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "sdks" / "python-client"))
from omnigent_client import OmnigentClient  # noqa: E402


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
    port = int(os.environ.get("RH_VERIFY_PORT", "18765"))
    tmp = tempfile.mkdtemp(prefix="rh-v04-smoke-")
    db_path = os.path.join(tmp, "chat.db")
    data_dir = os.path.join(tmp, "data")
    cfg_dir = os.path.join(tmp, "cfg")
    os.makedirs(data_dir, exist_ok=True)
    os.makedirs(cfg_dir, exist_ok=True)

    # 1. Verify multi-call aliases via symlinks
    bin_dir = os.path.join(tmp, "bin")
    os.makedirs(bin_dir, exist_ok=True)
    for alias in ("rust-harness", "rh", "omnigent", "omni"):
        link = os.path.join(bin_dir, alias)
        os.symlink(bin_path, link)
        out = subprocess.check_output([link, "--version"], text=True).strip()
        assert out == f"{alias} 0.24.0", f"unexpected version for {alias}: {out}"
    print("CLI aliases verified: rust-harness, rh, omnigent, omni")

    # 2. Boot isolated server
    env = os.environ.copy()
    env["OMNIGENT_CONFIG_HOME"] = cfg_dir
    env["OMNIGENT_DATA_DIR"] = data_dir
    proc = subprocess.Popen(
        [
            bin_path,
            "server",
            "start",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--database-uri",
            f"sqlite:///{db_path}",
            "--web-ui-dir",
            web_ui,
            "--no-open",
        ],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    base = f"http://127.0.0.1:{port}"
    try:
        for _ in range(100):
            try:
                if httpx.get(f"{base}/health", timeout=1.0).status_code == 200:
                    break
            except Exception:
                time.sleep(0.05)
        else:
            raise RuntimeError("Server failed to boot")

        assert httpx.get(f"{base}/health").json()["service"] == "rust-harness"
        info = httpx.get(f"{base}/v1/info").json()
        assert info["server_version"] == "0.24.0"
        assert info["product_name"] == "Rust Harness"
        assert "claude-native" in info["installable_harnesses"]
        wk = httpx.get(f"{base}/.well-known/omnigent.json").json()
        assert wk["server_version"] == "0.24.0"
        logo = httpx.get(f"{base}/v1/branding/logo/light")
        assert logo.status_code == 200 and b"Rust Harness" in logo.content
        spa = httpx.get(f"{base}/")
        assert spa.status_code == 200 and "<!doctype html" in spa.text.lower()
        print("Core discovery, branding, well-known, and built SPA verified")

        def make_bundle() -> bytes:
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w:gz") as tf:
                data = (
                    b"spec_version: 1\nname: v04-sdk-agent\ndescription: e2e\n"
                    b"executor:\n  type: omnigent\n  config:\n    harness: claude-native\n"
                )
                ti = tarfile.TarInfo("config.yaml")
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
            return buf.getvalue()

        async def run_sdk() -> str:
            bundle = make_bundle()
            async with OmnigentClient(base_url=base) as client:
                sdk_info = await client.info()
                assert sdk_info["server_version"] == "0.24.0"
                hosts = await client.list_hosts()
                assert len(hosts) >= 1 and hosts[0]["status"] == "online"
                usage = await client.usage()
                assert usage.object == "usage_report"
                sess = await client.sessions.create(bundle, title="SDK live session", workspace=tmp)
                fetched = await client.sessions.get(sess.id)
                assert fetched.id == sess.id
                return sess.id

        sid = asyncio.run(run_sdk())
        print(f"OmnigentClient SDK live roundtrip verified (session={sid})")

        r = httpx.post(
            f"{base}/v1/sessions/{sid}/events",
            json={"type": "message", "data": {"role": "user", "content": [{"type": "input_text", "text": "v04_e2e_marker"}]}},
        )
        assert r.status_code == 202

        r_big = httpx.post(
            f"{base}/v1/sessions/{sid}/events",
            json=[{"type": "external_conversation_item", "data": {"type": "message", "role": "user", "text": f"x{i}"}} for i in range(101)],
        )
        assert r_big.status_code == 400

        async def run_fork() -> str:
            async with OmnigentClient(base_url=base) as client:
                forked = await client.sessions.fork(sid, title="SDK forked session")
                fork_id = forked["id"] if isinstance(forked, dict) else forked.id
                assert fork_id and fork_id != sid
                fork_detail = await client.sessions.get(fork_id)
                assert len(fork_detail.items) >= 1
                return fork_id

        fork_id = asyncio.run(run_fork())
        print(f"OmnigentClient.sessions.fork verified ({sid} -> {fork_id})")

        async def run_sse_and_elicitation() -> None:
            seen_lines: list[str] = []
            async with httpx.AsyncClient(timeout=10.0) as hc:
                async with hc.stream("GET", f"{base}/v1/sessions/{sid}/stream") as stream:
                    assert stream.status_code == 200

                    async def post_after_connect() -> None:
                        await asyncio.sleep(0.15)
                        r_el = await hc.post(f"{base}/v1/sessions/{sid}/events", json={"type": "mcp_elicitation", "data": {"message": "Approve action?"}})
                        assert r_el.status_code in (200, 201, 202), r_el.text
                        el_id = r_el.json()["elicitation_id"]
                        r_res = await hc.post(
                            f"{base}/v1/sessions/{sid}/elicitations/{el_id}/resolve",
                            json={"action": "accept", "content": {"approved": True}},
                        )
                        assert r_res.status_code in (200, 202), r_res.text
                        r_ev = await hc.post(
                            f"{base}/v1/sessions/{sid}/events",
                            json={"type": "message", "data": {"role": "assistant", "content": [{"type": "output_text", "text": "v04_live_sse_marker"}]}},
                        )
                        assert r_ev.status_code == 202
                        r_done = await hc.post(f"{base}/v1/sessions/{sid}/events", json={"type": "stop_session", "data": {}})
                        assert r_done.status_code == 202

                    poster = asyncio.create_task(post_after_connect())
                    async for line in stream.aiter_lines():
                        if line:
                            seen_lines.append(line)
                        if line.strip() == "data: [DONE]":
                            break
                    await poster
            joined = "\n".join(seen_lines)
            assert "v04_e2e_marker" not in joined
            assert "v04_live_sse_marker" in joined
            assert "response.elicitation_request" in joined
            assert "response.elicitation_resolved" in joined
            assert "[DONE]" in joined

        asyncio.run(run_sse_and_elicitation())
        print("Live SSE tail (no replay + elicitation resolve + [DONE]) verified")

        pol = httpx.post(
            f"{base}/v1/sessions/{sid}/policies/evaluate",
            json={"phase": "tool_call", "tool_name": "sys_os_read", "data": {"path": "README.md"}},
        ).json()
        assert pol["decision"] == "ALLOW"

        term = httpx.post(f"{base}/v1/sessions/{sid}/resources/terminals", json={"terminal_name": "t1"})
        assert term.status_code == 201
        with socket.create_connection(("127.0.0.1", port), timeout=3) as s:
            s.sendall(
                (
                    f"GET /v1/sessions/{sid}/resources/terminals/t1/attach HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                    "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
                ).encode()
            )
            hs = s.recv(512).decode(errors="ignore")
            assert hs.startswith("HTTP/1.1 101"), hs

        proc.terminate()
        proc.wait(timeout=5)
        proc = subprocess.Popen(
            [
                bin_path,
                "server",
                "start",
                "--host",
                "127.0.0.1",
                "--port",
                str(port),
                "--database-uri",
                f"sqlite:///{db_path}",
                "--web-ui-dir",
                web_ui,
                "--no-open",
            ],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        for _ in range(100):
            try:
                if httpx.get(f"{base}/health", timeout=1.0).status_code == 200:
                    break
            except Exception:
                time.sleep(0.05)
        reopened = httpx.get(f"{base}/v1/sessions/{sid}").json()
        assert len(reopened["items"]) >= 2
        hits = httpx.get(f"{base}/v1/sessions/search?q=v04_e2e_marker").json()
        assert len(hits["data"]) >= 1
        print("Restart recovery + FTS persistence verified")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()
        shutil.rmtree(tmp, ignore_errors=True)
    print("V0.4 E2E SMOKE PASSED")


if __name__ == "__main__":
    main()
