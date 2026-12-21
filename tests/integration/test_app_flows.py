from __future__ import annotations

import time

from fastapi.testclient import TestClient

from app.config import Settings


def _wait_for_run_done(client: TestClient, run_url: str, timeout: float = 15.0) -> str:
    deadline = time.monotonic() + timeout
    html = ""
    while time.monotonic() < deadline:
        html = client.get(run_url).text
        if 'data-active="false"' in html:
            return html
        time.sleep(0.15)
    return html


def _setup_and_login(client: TestClient) -> str:
    r = client.get("/setup")
    assert r.status_code == 200
    csrf = client.cookies.get("strix_csrf")
    assert csrf

    r = client.post(
        "/setup",
        data={
            "csrf_token": csrf,
            "username": "admin",
            "password": "VeryStrongPassword!2026",
        },
        follow_redirects=False,
    )
    assert r.status_code == 303
    assert r.headers["location"] == "/dashboard"
    return client.cookies.get("strix_csrf") or ""


def test_auth_headers_csrf_and_lockout(client: TestClient) -> None:
    # Protected route redirects to login when unauthenticated
    r = client.get("/projects", follow_redirects=False)
    assert r.status_code == 303
    assert r.headers["location"] == "/login"

    # Security headers present
    h = client.get("/healthz")
    assert h.status_code == 200
    assert "default-src 'self'" in h.headers["content-security-policy"]
    assert h.headers["x-content-type-options"] == "nosniff"
    assert h.headers["x-frame-options"] == "DENY"
    assert h.headers["referrer-policy"] == "no-referrer"

    # Missing CSRF rejected
    bad_csrf = client.post("/setup", data={"username": "admin", "password": "VeryStrongPassword!2026"})
    assert bad_csrf.status_code == 403

    csrf = _setup_and_login(client)

    # Logout and test account lockout after 5 bad attempts
    r_out = client.post("/logout", data={"csrf_token": csrf}, follow_redirects=False)
    assert r_out.status_code == 303

    client.get("/login")
    login_csrf = client.cookies.get("strix_csrf") or ""
    for _ in range(5):
        bad = client.post(
            "/login",
            data={"csrf_token": login_csrf, "username": "admin", "password": "wrong-password"},
        )
        assert bad.status_code == 401

    locked = client.post(
        "/login",
        data={"csrf_token": login_csrf, "username": "admin", "password": "VeryStrongPassword!2026"},
    )
    assert locked.status_code == 423


def test_full_dashboard_flow_findings_xss_and_exports(client: TestClient, test_env: Settings) -> None:
    csrf = _setup_and_login(client)

    # Create project
    r = client.post(
        "/projects",
        data={"csrf_token": csrf, "name": "Staging App", "description": "Lab test"},
        follow_redirects=False,
    )
    assert r.status_code == 303
    proj_url = r.headers["location"]
    proj_id = int(proj_url.rsplit("/", 1)[-1])

    # Save Gemini settings (write-only key)
    r_llm = client.post(
        "/settings/llm",
        data={
            "csrf_token": csrf,
            "model": "gemini/gemini-2.5-pro",
            "api_key": "AIzaSyTestSecretKeyForUnitTest9876",
        },
        follow_redirects=False,
    )
    assert r_llm.status_code == 303
    settings_html = client.get("/settings").text
    assert "AIzaSyTestSecretKeyForUnitTest9876" not in settings_html
    assert "9876" in settings_html

    # Attest authorization
    r_att = client.post(
        f"/projects/{proj_id}/attest",
        data={"csrf_token": csrf, "confirm": "yes", "statement": "Authorized owner"},
        follow_redirects=False,
    )
    assert r_att.status_code == 303

    # Add valid target & guardrails
    r_tgt = client.post(
        f"/projects/{proj_id}/targets",
        data={
            "csrf_token": csrf,
            "kind": "url",
            "value": "https://staging.example.com/",
            "ports": "80,443",
            "behind_cloudflare": "on",
        },
        follow_redirects=False,
    )
    assert r_tgt.status_code == 303

    r_grd = client.post(
        f"/projects/{proj_id}/guardrails",
        data={
            "csrf_token": csrf,
            "allow_domains": "staging.example.com",
            "allow_cidrs": "192.168.50.0/24",
            "allow_ports": "80, 443",
            "deny_paths": "/admin, /billing",
            "deny_methods": "DELETE, PUT",
            "non_destructive": "on",
            "scan_mode": "quick",
            "max_duration_min": "5",
            "max_rps": "5",
            "max_requests": "500",
            "extra_instructions": "Focus on auth headers",
        },
        follow_redirects=False,
    )
    assert r_grd.status_code == 303

    # Run mock fixture with findings (including XSS test payload)
    r_run = client.post(
        f"/projects/{proj_id}/runs/start",
        data={"csrf_token": csrf, "fixture_name": "sample-findings"},
        follow_redirects=False,
    )
    assert r_run.status_code == 303
    run_url = r_run.headers["location"]
    run_id = int(run_url.rsplit("/", 1)[-1])

    run_html = _wait_for_run_done(client, run_url)
    assert "Missing Content-Security-Policy Header" in run_html

    # Check finding detail renders XSS payload inert
    finding_html = client.get("/findings/1").text
    assert "<script>window.__xss_test=1</script>" not in finding_html

    # Export JSON, MD, SARIF
    assert client.get(f"/runs/{run_id}/export/json").status_code == 200
    assert client.get(f"/runs/{run_id}/export/md").status_code == 200
    assert client.get(f"/runs/{run_id}/export/sarif").status_code == 200
    assert client.get(f"/runs/{run_id}/export/../../etc/passwd").status_code == 404


def test_tripwire_and_kill_switch(client: TestClient, test_env: Settings) -> None:
    csrf = _setup_and_login(client)
    r = client.post("/projects", data={"csrf_token": csrf, "name": "Tripwire Lab"}, follow_redirects=False)
    proj_id = int(r.headers["location"].rsplit("/", 1)[-1])
    client.post(f"/projects/{proj_id}/attest", data={"csrf_token": csrf, "confirm": "yes"})
    client.post(
        f"/projects/{proj_id}/guardrails",
        data={
            "csrf_token": csrf,
            "allow_domains": "staging.example.com",
            "allow_ports": "80, 443",
            "non_destructive": "on",
            "scan_mode": "quick",
            "max_duration_min": "5",
            "max_rps": "5",
            "max_requests": "500",
        },
    )

    # Start tripwire fixture -> should auto-kill
    r_run = client.post(
        f"/projects/{proj_id}/runs/start",
        data={"csrf_token": csrf, "fixture_name": "sample-tripwire"},
        follow_redirects=False,
    )
    run_url = r_run.headers["location"]
    html = _wait_for_run_done(client, run_url)
    assert "tripwire" in html.lower()
    assert "10.99.99.5" in html

    # Scope file must be reset to deny-all after run
    assert '"active": false' in test_env.scope_file.read_text(encoding="utf-8")

    # Test manual kill switch on slow fixture
    r_slow = client.post(
        f"/projects/{proj_id}/runs/start",
        data={"csrf_token": csrf, "fixture_name": "sample-slow"},
        follow_redirects=False,
    )
    slow_url = r_slow.headers["location"]
    r_kill = client.post("/runs/kill", data={"csrf_token": csrf}, follow_redirects=False)
    assert r_kill.status_code == 303
    slow_html = _wait_for_run_done(client, slow_url)
    assert "killed" in slow_html.lower()


def test_human_approval_gate_and_six_agent_pipeline(client: TestClient, test_env: Settings) -> None:
    csrf = _setup_and_login(client)
    r = client.post("/projects", data={"csrf_token": csrf, "name": "HITL Lab"}, follow_redirects=False)
    proj_id = int(r.headers["location"].rsplit("/", 1)[-1])
    client.post(f"/projects/{proj_id}/attest", data={"csrf_token": csrf, "confirm": "yes"})
    client.post(
        f"/projects/{proj_id}/guardrails",
        data={
            "csrf_token": csrf,
            "allow_domains": "staging.example.com",
            "allow_ports": "80, 443",
            "non_destructive": "on",
            "require_approval": "on",
            "scan_mode": "quick",
            "max_duration_min": "5",
            "max_rps": "5",
            "max_requests": "500",
        },
    )
    # Apply Production-Safe Read-Only Preset (sets 3 passive playbooks + GET/HEAD/OPTIONS only)
    r_preset = client.post(
        f"/projects/{proj_id}/guardrails/preset/production-safe",
        data={"csrf_token": csrf},
        follow_redirects=False,
    )
    assert r_preset.status_code == 303

    # Start run -> must pause in awaiting_approval with deny-all scope
    r_run = client.post(
        f"/projects/{proj_id}/runs/start",
        data={"csrf_token": csrf, "fixture_name": "sample-findings"},
        follow_redirects=False,
    )
    run_url = r_run.headers["location"]
    run_id = int(run_url.rsplit("/", 1)[-1])

    html = client.get(run_url).text
    assert "awaiting_approval" in html
    assert "6-Agent Orchestration Pipeline" in html
    assert "Agent 4 — Per-Task Permission Gate" in html
    assert '"active": false' in test_env.scope_file.read_text(encoding="utf-8")

    # Approve task 1, reject tasks 2 & 3, then execute approved
    assert (
        client.post(f"/runs/{run_id}/tasks/1/approve", data={"csrf_token": csrf}, follow_redirects=False).status_code
        == 303
    )
    assert (
        client.post(f"/runs/{run_id}/tasks/2/reject", data={"csrf_token": csrf}, follow_redirects=False).status_code
        == 303
    )
    assert (
        client.post(f"/runs/{run_id}/tasks/3/reject", data={"csrf_token": csrf}, follow_redirects=False).status_code
        == 303
    )

    r_exec = client.post(f"/runs/{run_id}/execute-approved", data={"csrf_token": csrf}, follow_redirects=False)
    assert r_exec.status_code == 303

    done_html = _wait_for_run_done(client, run_url)
    assert "Missing Content-Security-Policy Header" in done_html

    # Verify enterprise overview pages render cleanly
    dash = client.get("/dashboard")
    assert dash.status_code == 200
    assert "Attack Surface Summary" in dash.text
    assert "Scan Activity" in dash.text
    assert client.get("/scans").status_code == 200
    assert client.get("/findings").status_code == 200
