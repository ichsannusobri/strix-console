from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

import httpx
import pytest

from app.config import Settings
from app.models import Guardrail
from app.proxy.manager import ProxyManager
from app.runner.killswitch import kill_process_tree
from app.scope.compiler import atomic_write_scope, compile_scope, write_empty_scope


@pytest.mark.asyncio
async def test_native_guard_proxy_enforcement(test_env: Settings) -> None:
    # Use dedicated ports to avoid collisions
    test_env.proxy_port = 18899
    test_env.proxy_health_port = 18898
    dummy_port = 19001

    # Start local dummy target
    dummy_script = Path(__file__).resolve().parents[2] / "tools" / "dummy_target.py"
    dummy_code = (
        f"import uvicorn, sys; sys.path.insert(0, r'{dummy_script.parent.parent}'); "
        f"from tools.dummy_target import app; "
        f"uvicorn.run(app, host='127.0.0.1', port={dummy_port}, log_level='error')"
    )
    dummy_proc = await asyncio.create_subprocess_exec(
        sys.executable,
        "-c",
        dummy_code,
        stdout=asyncio.subprocess.DEVNULL,
        stderr=asyncio.subprocess.DEVNULL,
    )
    proxy_mgr = ProxyManager()

    try:
        # Wait for dummy target
        for _ in range(30):
            try:
                async with httpx.AsyncClient(timeout=1.0, trust_env=False) as c:
                    if (await c.get(f"http://127.0.0.1:{dummy_port}/health")).status_code == 200:
                        break
            except Exception:
                await asyncio.sleep(0.2)

        # Start native mitmproxy guard proxy with local dummy test port override
        await proxy_mgr.start(allow_local_test_port=dummy_port)
        health = await proxy_mgr.check_health()
        assert health is not None

        proxy_url = f"http://127.0.0.1:{test_env.proxy_port}"

        # 1. Empty scope blocks everything
        write_empty_scope(test_env.scope_file)
        async with httpx.AsyncClient(proxy=proxy_url, timeout=5.0, trust_env=False) as c:
            r_empty = await c.get(f"http://127.0.0.1:{dummy_port}/api/items")
            assert r_empty.status_code == 403
            assert "empty_or_inactive_scope" in r_empty.headers.get("x-strix-guard", "")

        # 2. Write active scope allowing dummy_port + staging.example.com, denying /admin & DELETE, max_rps=2
        g = Guardrail(
            project_id=1,
            allow_domains_json=json.dumps(["staging.example.com"]),
            allow_ports_json=json.dumps([80, 443, dummy_port]),
            deny_paths_json=json.dumps(["/admin"]),
            deny_methods_json=json.dumps(["DELETE"]),
            non_destructive=True,
            max_rps=2,
            max_requests=50,
        )
        snap, sha = compile_scope(g, run_id=1)
        atomic_write_scope(test_env.scope_file, snap)

        health2 = await proxy_mgr.check_health()
        assert health2 is not None
        assert health2["scope_sha256"] == sha

        async with httpx.AsyncClient(proxy=proxy_url, timeout=5.0, trust_env=False) as c:
            # In-scope GET -> 200
            r_ok = await c.get(f"http://127.0.0.1:{dummy_port}/api/items")
            assert r_ok.status_code == 200

            # Deny path -> 403
            r_admin = await c.get(f"http://127.0.0.1:{dummy_port}/admin")
            assert r_admin.status_code == 403
            assert "denied_path:/admin" in r_admin.headers.get("x-strix-guard", "")

            # Non-destructive DELETE -> 403
            r_del = await c.delete(f"http://127.0.0.1:{dummy_port}/api/items/1")
            assert r_del.status_code == 403
            assert "denied_method:DELETE" in r_del.headers.get("x-strix-guard", "")

            # Out-of-scope domain -> 403
            r_ext = await c.get("http://example.com/")
            assert r_ext.status_code == 403
            assert "domain_not_in_scope" in r_ext.headers.get("x-strix-guard", "")

            # Cloud metadata IP -> 403
            r_meta = await c.get("http://169.254.169.254/latest/meta-data/")
            assert r_meta.status_code == 403
            assert "always_denied_ip" in r_meta.headers.get("x-strix-guard", "")

            # Rate limit exceeded (burst > 2 rps) -> 429
            statuses = []
            for _ in range(5):
                resp = await c.get(f"http://127.0.0.1:{dummy_port}/")
                statuses.append(resp.status_code)
            assert 429 in statuses

        # Verify JSONL decision log recorded events
        log_file = test_env.proxy_log_dir / "proxy-events.jsonl"
        assert log_file.exists()
        lines = log_file.read_text(encoding="utf-8").splitlines()
        assert len(lines) >= 6
    finally:
        await proxy_mgr.stop()
        await kill_process_tree(dummy_proc.pid)
