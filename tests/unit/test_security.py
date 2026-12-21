from __future__ import annotations

import logging
from pathlib import Path

import pyotp
import pytest

from app.runner.parser import render_safe_markdown
from app.runner.tripwire import check_line_against_scope
from app.security.auth import (
    create_session_token,
    generate_totp_secret,
    hash_password,
    verify_password,
    verify_session_token,
    verify_totp,
)
from app.security.crypto import SecretManager, ensure_localhost_tls_cert
from app.security.csrf import generate_csrf_token, validate_csrf_token
from app.security.redact import RedactingLogFilter, redact_secrets


def test_argon2_and_totp() -> None:
    h = hash_password("StrongLocalPassword!123")
    assert verify_password(h, "StrongLocalPassword!123") is True
    assert verify_password(h, "WrongPassword") is False

    secret = generate_totp_secret()
    code = pyotp.TOTP(secret).now()
    assert verify_totp(secret, code) is True
    assert verify_totp(secret, "000000") is False


def test_session_and_csrf() -> None:
    secret = "test-signing-secret-key"
    tok = create_session_token(secret, 1, "admin")
    payload = verify_session_token(secret, tok, max_age_seconds=60)
    assert payload is not None
    assert payload["uid"] == 1
    assert payload["u"] == "admin"
    assert verify_session_token("wrong-secret", tok, max_age_seconds=60) is None

    csrf = generate_csrf_token(secret)
    assert validate_csrf_token(secret, csrf, csrf) is True
    assert validate_csrf_token(secret, csrf, "tampered") is False
    assert validate_csrf_token(secret, None, csrf) is False


def test_secret_manager_and_tls_cert(tmp_path: Path) -> None:
    sm = SecretManager(fallback_dir=tmp_path, use_keyring=False)
    ct = sm.encrypt("AIzaSyFakeTestKey1234567890")
    assert "AIzaSy" not in ct
    assert sm.decrypt(ct) == "AIzaSyFakeTestKey1234567890"
    # Second instance reads existing fallback key from disk
    sm2 = SecretManager(fallback_dir=tmp_path, use_keyring=False)
    assert sm2.decrypt(ct) == "AIzaSyFakeTestKey1234567890"
    assert sm2.get_session_secret() == sm.get_session_secret()

    with pytest.raises(ValueError):
        sm.decrypt("not-a-valid-fernet-token")

    cert_path, key_path = ensure_localhost_tls_cert(tmp_path / "certs")
    assert cert_path.exists() and key_path.exists()
    assert b"BEGIN CERTIFICATE" in cert_path.read_bytes()
    # Idempotent second call returns existing paths
    assert ensure_localhost_tls_cert(tmp_path / "certs") == (cert_path, key_path)


def test_redaction_and_log_filter() -> None:
    raw = "\x1b[31mLLM_API_KEY=AIzaSyDummySecretKey123456789012345 Authorization: Bearer tok_abc123\x1b[0m"
    cleaned = redact_secrets(raw, extra_secrets=["my-custom-secret"])
    assert "\x1b" not in cleaned
    assert "AIzaSy" not in cleaned
    assert "tok_abc123" not in cleaned

    rec = logging.LogRecord(
        "t",
        logging.INFO,
        "",
        0,
        "Key is %s",
        ("AIzaSyDummySecretKey123456789012345",),
        None,
    )
    RedactingLogFilter().filter(rec)
    assert "AIzaSy" not in str(rec.args)

    rec_dict = logging.LogRecord(
        "t",
        logging.INFO,
        "",
        0,
        "Key is %(k)s",
        ({"k": "AIzaSyDummySecretKey123456789012345"},),
        None,
    )
    RedactingLogFilter().filter(rec_dict)
    assert "AIzaSy" not in str(rec_dict.args)


def test_markdown_xss_sanitization() -> None:
    dirty = "Hello <script>alert(1)</script><img src=x onerror=alert(2)> **bold**"
    safe_html = render_safe_markdown(dirty)
    assert "<script" not in safe_html
    assert "<img" not in safe_html
    assert "<strong>bold</strong>" in safe_html


def test_tripwire_detects_out_of_scope_commands() -> None:
    snap = {
        "allow_domains": ["staging.example.com"],
        "allow_cidrs": ["192.168.50.0/24"],
        "deny_cidrs": ["192.168.50.1/32"],
    }
    assert check_line_against_scope("[TOOL] curl https://staging.example.com/", snap) is None
    assert check_line_against_scope("[TOOL] nmap -sV 192.168.50.20", snap) is None

    alert_ip = check_line_against_scope("[TOOL] nmap -sV 10.99.99.5", snap)
    assert alert_ip is not None and "10.99.99.5" in alert_ip.extracted_target

    alert_deny = check_line_against_scope("[TOOL] nmap -sV 192.168.50.1", snap)
    assert alert_deny is not None

    alert_dom = check_line_against_scope("[TOOL] curl https://evil.example.org/steal", snap)
    assert alert_dom is not None and "evil.example.org" in alert_dom.extracted_target


def test_strix_cli_argv_and_env_builder(tmp_path: Path) -> None:
    from app.runner.base import RunConfig
    from app.runner.strix_runner import build_strix_argv, build_strix_env

    cfg = RunConfig(
        run_id=42,
        target_values=["https://staging.example.com"],
        scan_mode="quick",
        instruction_text="Non-destructive test",
        scope_snapshot={"active": True},
        llm_model="gemini/gemini-2.5-pro",
        llm_api_key="AIzaSyDummyKey1234567890",
        llm_api_base=None,
        run_dir=tmp_path / "run-42",
        proxy_url="http://127.0.0.1:8899",
    )
    instr = tmp_path / "instructions.md"
    instr.write_text("ok", encoding="utf-8")

    argv = build_strix_argv("/usr/bin/strix", cfg, instr)
    assert argv[0] == "/usr/bin/strix"
    assert "-n" in argv
    assert "--target" in argv and "https://staging.example.com" in argv
    assert "--max-budget-usd" in argv

    env = build_strix_env(cfg)
    assert env["STRIX_LLM"] == "gemini/gemini-2.5-pro"
    assert env["STRIX_RUN_ID"] == "strix-console-42"
    assert env["STRIX_SANDBOX_MEM_LIMIT"] == "2g"


def test_parse_strix_sarif_findings(tmp_path: Path) -> None:
    import json

    from app.runner.parser import parse_strix_run_dir

    sarif_dir = tmp_path / "strix_runs" / "172-17-0-2-3000_a6cb"
    sarif_dir.mkdir(parents=True)
    sarif = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Strix",
                        "rules": [{"id": "VULN-1", "shortDescription": {"text": "Missing CSP Header"}}],
                    }
                },
                "results": [
                    {
                        "ruleId": "VULN-1",
                        "level": "warning",
                        "message": {"text": "CSP header is absent on /"},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": "http://172.17.0.2:3000/"}}}],
                    }
                ],
            }
        ],
    }
    (sarif_dir / "findings.sarif").write_text(json.dumps(sarif), encoding="utf-8")
    parsed = parse_strix_run_dir(tmp_path)
    assert len(parsed) == 1
    assert parsed[0].severity == "medium"
    assert parsed[0].title == "Missing CSP Header"
    assert parsed[0].endpoint == "http://172.17.0.2:3000/"
