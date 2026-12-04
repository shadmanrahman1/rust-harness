#!/usr/bin/env python3
"""Verify zero Python fallback, fresh install + extended SDK, and synthetic v0.23->v0.24->V1 upgrade."""

from __future__ import annotations

import asyncio
import io
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import time
import uuid
from pathlib import Path

import httpx
import zstandard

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


BIN = resolve_rust_bin()
WEB_UI = str(REPO_ROOT / "omnigent" / "server" / "static" / "web-ui")
BASE_PORT = int(os.environ.get("RH_VERIFY_PORT_BASE", "18775"))


def wait_health(base: str, timeout: float = 8.0) -> dict:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            r = httpx.get(f"{base}/health", timeout=1.0)
            if r.status_code == 200:
                return r.json()
        except Exception:
            time.sleep(0.1)
    raise RuntimeError(f"Server at {base} did not become healthy within {timeout}s")


def stop_proc(p: subprocess.Popen[str]) -> None:
    if p.poll() is None:
        p.terminate()
        try:
            p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait(timeout=5)


def make_bundle() -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        data = (
            b"spec_version: 1\nname: v06-agent\ndescription: v06 integration agent\n"
            b"executor:\n  type: omnigent\n  config:\n    harness: claude-native\n"
        )
        ti = tarfile.TarInfo("config.yaml")
        ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def test_zero_python_fallback() -> None:
    root = tempfile.mkdtemp(prefix="rh-v06-nopython-")
    try:
        shim_bin = os.path.join(root, "bin")
        cfg = os.path.join(root, "cfg")
        data = os.path.join(root, "data")
        db_path = os.path.join(root, "chat.db")
        os.makedirs(shim_bin, exist_ok=True)
        os.makedirs(cfg, exist_ok=True)
        os.makedirs(data, exist_ok=True)
        for name in ("python", "python3", "python3.12", "pip"):
            p = os.path.join(shim_bin, name)
            with open(p, "w", encoding="utf-8") as f:
                f.write("#!/bin/sh\necho PYTHON_FORBIDDEN >&2\nexit 99\n")
            os.chmod(p, 0o755)

        env = {
            "PATH": f"{shim_bin}:/usr/bin:/bin",
            "HOME": root,
            "OMNIGENT_CONFIG_HOME": cfg,
            "OMNIGENT_DATA_DIR": data,
            "PYTHONPATH": "",
        }
        ver = subprocess.check_output([BIN, "--version"], env=env, text=True).strip()
        assert ver == "rust-harness 0.24.0", ver
        doc = json.loads(subprocess.check_output([BIN, "doctor"], env=env, text=True))
        assert doc["status"] == "ok"

        port = BASE_PORT
        proc = subprocess.Popen(
            [BIN, "server", "start", "--host", "127.0.0.1", "--port", str(port), "--database-uri", f"sqlite:///{db_path}", "--web-ui-dir", WEB_UI, "--no-open"],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        base = f"http://127.0.0.1:{port}"
        try:
            h = wait_health(base)
            assert h["service"] == "rust-harness"
            assert httpx.get(f"{base}/v1/info").json()["server_version"] == "0.24.0"
            s = httpx.post(f"{base}/v1/sessions", json={"title": "NoPython Session"}).json()
            sid = s["id"]
            ev = httpx.post(
                f"{base}/v1/sessions/{sid}/events",
                json={"type": "message", "data": {"role": "user", "content": [{"type": "input_text", "text": "zero_python_token"}]}},
            )
            assert ev.status_code == 202
            hits = httpx.get(f"{base}/v1/sessions/search?q=zero_python_token").json()
            assert len(hits["data"]) == 1
        finally:
            stop_proc(proc)
        print("V0.6 ZERO PYTHON FALLBACK PASSED")
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_fresh_install_and_extended_sdk() -> None:
    root = tempfile.mkdtemp(prefix="rh-v06-fresh-")
    try:
        cfg = os.path.join(root, "cfg")
        data = os.path.join(root, "data")
        db_path = os.path.join(data, "chat.db")
        os.makedirs(cfg, exist_ok=True)
        os.makedirs(data, exist_ok=True)
        env = os.environ.copy()
        env["OMNIGENT_CONFIG_HOME"] = cfg
        env["OMNIGENT_DATA_DIR"] = data

        port = BASE_PORT + 1
        base = f"http://127.0.0.1:{port}"
        proc = subprocess.Popen(
            [BIN, "server", "start", "--host", "127.0.0.1", "--port", str(port), "--database-uri", f"sqlite:///{db_path}", "--web-ui-dir", WEB_UI, "--no-open"],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        wait_health(base)
        try:
            spa = httpx.get(f"{base}/")
            assert spa.status_code == 200 and "<!doctype html" in spa.text.lower()

            async def run_sdk() -> str:
                bundle = make_bundle()
                async with OmnigentClient(base_url=base) as c:
                    info = await c.info()
                    assert info["server_version"] == "0.24.0"
                    hosts = await c.list_hosts()
                    assert len(hosts) >= 1
                    usage = await c.usage()
                    assert usage.object == "usage_report"
                    s = await c.sessions.create(bundle, title="Fresh Install Session", workspace=root)
                    got = await c.sessions.get(s.id)
                    assert got.title == "Fresh Install Session"
                    lst = await c.sessions.list()
                    items = lst if isinstance(lst, list) else lst.data
                    assert any(x.id == s.id for x in items)
                    labeled = await c.sessions.set_labels(s.id, {"env": "v06"})
                    assert labeled.id == s.id
                    forked = await c.sessions.fork(s.id, title="Fresh Fork")
                    fid = forked["id"] if isinstance(forked, dict) else forked.id
                    assert fid and fid != s.id
                    await c.sessions.delete(fid)
                    return s.id

            sid = asyncio.run(run_sdk())
            upd = httpx.patch(f"{base}/v1/sessions/{sid}", json={"title": "Fresh Install Renamed"})
            assert upd.status_code == 200 and upd.json()["title"] == "Fresh Install Renamed"

            assert httpx.get(f"{base}/v1/conversations").status_code == 200
            assert httpx.post(f"{base}/api/agents", json={"name": "a1", "description": "d"}).status_code == 201
            assert httpx.post(f"{base}/v1/projects", json={"name": "P1"}).status_code == 201
            assert httpx.post(f"{base}/v1/workflows", json={"name": "W1", "plan": {"steps": []}}).status_code == 201
            assert httpx.post(f"{base}/v1/scheduled-tasks", json={"name": "S1", "prompt": "hi", "rrule": "FREQ=HOURLY;INTERVAL=1"}).status_code == 201
            assert httpx.post(f"{base}/v1/memory", json={"path": "k1", "content": "v1", "description": "d"}).status_code == 201
            assert httpx.post(f"{base}/v1/policies", json={"name": "pol1", "type": "python", "handler": "true"}).status_code == 201
            assert httpx.get(f"{base}/v1/mcp/servers").status_code == 200

            stop_proc(proc)
            conn = sqlite3.connect(db_path)
            tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            conn.close()
            assert {"conversations", "conversation_items", "alembic_version"}.issubset(tables)

            proc = subprocess.Popen(
                [BIN, "server", "start", "--host", "127.0.0.1", "--port", str(port), "--database-uri", f"sqlite:///{db_path}", "--web-ui-dir", WEB_UI, "--no-open"],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
            )
            wait_health(base)
            s_after = httpx.get(f"{base}/v1/sessions/{sid}").json()
            assert s_after["title"] == "Fresh Install Renamed"
        finally:
            stop_proc(proc)
        print("V0.6 FRESH INSTALL & EXTENDED SDK PASSED")
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_synthetic_v023_v024_upgrade() -> None:
    root = tempfile.mkdtemp(prefix="rh-v06-upgrade-")
    try:
        cfg = os.path.join(root, "cfg")
        data = os.path.join(root, "data")
        db_path = os.path.join(data, "chat.db")
        os.makedirs(cfg, exist_ok=True)
        os.makedirs(data, exist_ok=True)

        conn = sqlite3.connect(db_path)
        conn.executescript(
            """
            CREATE TABLE alembic_version (version_num VARCHAR(32) NOT NULL PRIMARY KEY);
            INSERT INTO alembic_version (version_num) VALUES ('43fb65b29464');
            CREATE TABLE conversations (
                workspace_id INTEGER NOT NULL DEFAULT 0,
                id BLOB NOT NULL,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                title VARCHAR(768) NOT NULL DEFAULT '',
                parent_conversation_id BLOB,
                root_conversation_id BLOB NOT NULL,
                PRIMARY KEY (workspace_id, id)
            );
            CREATE TABLE conversation_items (
                workspace_id INTEGER NOT NULL DEFAULT 0,
                conversation_id BLOB NOT NULL,
                id BLOB NOT NULL,
                response_id VARCHAR(64) NOT NULL,
                created_at INTEGER NOT NULL,
                status INTEGER NOT NULL DEFAULT 1,
                position INTEGER NOT NULL,
                type INTEGER NOT NULL,
                data TEXT NOT NULL,
                search_text TEXT NOT NULL,
                PRIMARY KEY (workspace_id, conversation_id, id, created_at)
            );
            CREATE TABLE omnigent_conversation_metadata (
                workspace_id INTEGER NOT NULL DEFAULT 0,
                id BLOB NOT NULL,
                kind INTEGER NOT NULL DEFAULT 1,
                runner_id VARCHAR(64),
                host_id BLOB,
                sub_agent_name VARCHAR(128),
                external_session_id VARCHAR(128),
                session_state BLOB,
                session_usage BLOB,
                workspace VARCHAR(2048),
                git_branch VARCHAR(255),
                PRIMARY KEY (workspace_id, id)
            );
            """
        )
        conv_uuid = uuid.uuid4()
        conv_hex = conv_uuid.hex
        now = int(time.time())
        item1_json = json.dumps({"id": "msg_raw", "type": "message", "role": "user", "content": [{"type": "input_text", "text": "legacy_raw_v023_needle"}]})
        big_text = "legacy_zstd_v024_needle " + ("padding " * 30)
        item2_json = json.dumps({"id": "msg_zstd", "type": "message", "role": "assistant", "content": [{"type": "output_text", "text": big_text}]})
        zstd_state = b"\x00\x01" + zstandard.ZstdCompressor(level=19).compress(
            json.dumps({"cwd": root, "note": "legacy_zstd_state_" + ("x" * 100)}).encode("utf-8")
        )
        conn.execute(
            "INSERT INTO conversations (workspace_id, id, created_at, updated_at, title, root_conversation_id) VALUES (0, ?, ?, ?, ?, ?)",
            (conv_uuid.bytes, now - 100, now - 100, "Legacy v0.23 Session", conv_uuid.bytes),
        )
        conn.execute(
            "INSERT INTO omnigent_conversation_metadata (workspace_id, id, kind, session_state, workspace) VALUES (0, ?, 1, ?, ?)",
            (conv_uuid.bytes, zstd_state, root),
        )
        conn.execute(
            "INSERT INTO conversation_items (workspace_id, conversation_id, id, response_id, created_at, status, position, type, data, search_text) VALUES (0, ?, ?, 'resp_1', ?, 1, 0, 1, ?, ?)",
            (conv_uuid.bytes, uuid.uuid4().bytes, now - 90, item1_json, "legacy_raw_v023_needle"),
        )
        conn.execute(
            "INSERT INTO conversation_items (workspace_id, conversation_id, id, response_id, created_at, status, position, type, data, search_text) VALUES (0, ?, ?, 'resp_2', ?, 1, 1, 1, ?, ?)",
            (conv_uuid.bytes, uuid.uuid4().bytes, now - 80, item2_json, big_text),
        )
        conn.commit()
        conn.close()

        env = os.environ.copy()
        env["OMNIGENT_CONFIG_HOME"] = cfg
        env["OMNIGENT_DATA_DIR"] = data
        port = BASE_PORT + 2
        base = f"http://127.0.0.1:{port}"
        proc = subprocess.Popen(
            [BIN, "server", "start", "--host", "127.0.0.1", "--port", str(port), "--database-uri", f"sqlite:///{db_path}", "--no-open"],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        wait_health(base)
        try:
            got = httpx.get(f"{base}/v1/sessions/{conv_hex}").json()
            assert got["title"] == "Legacy v0.23 Session"
            assert len(got["items"]) == 2
            texts = json.dumps(got["items"])
            assert "legacy_raw_v023_needle" in texts
            assert "legacy_zstd_v024_needle" in texts
            assert len(httpx.get(f"{base}/v1/sessions/search?q=legacy_raw_v023_needle").json()["data"]) >= 1
            assert len(httpx.get(f"{base}/v1/sessions/search?q=legacy_zstd_v024_needle").json()["data"]) >= 1
            r_ev = httpx.post(
                f"{base}/v1/sessions/{conv_hex}/events",
                json={"type": "message", "data": {"role": "user", "content": [{"type": "input_text", "text": "upgraded_v1_marker"}]}},
            )
            assert r_ev.status_code == 202
            assert len(httpx.get(f"{base}/v1/sessions/{conv_hex}").json()["items"]) == 3
        finally:
            stop_proc(proc)
        print("V0.6 SYNTHETIC v0.23 -> v0.24 -> V1 UPGRADE PASSED")
    finally:
        shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    test_zero_python_fallback()
    test_fresh_install_and_extended_sdk()
    test_synthetic_v023_v024_upgrade()
    print("ALL V0.6 VERIFICATION CHECKS PASSED")
