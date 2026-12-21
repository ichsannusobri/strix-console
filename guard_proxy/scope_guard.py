"""mitmproxy addon enforcing Strix Console scope guardrails.

Reads ``STRIX_GUARD_SCOPE_FILE`` (default ``data/scope/active.json``) and reloads
automatically on file modification. Missing, empty, or invalid scope = DENY ALL.
"""

from __future__ import annotations

import ipaddress
import json
import os
import socket
import threading
import time
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

from mitmproxy import http

ALWAYS_DENY_V4 = (
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
)
ALWAYS_DENY_V6 = (
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
)
FORBIDDEN_HOSTS = frozenset({"localhost", "localhost.localdomain", "host.docker.internal"})


def _is_always_denied_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    nets = ALWAYS_DENY_V4 if isinstance(addr, ipaddress.IPv4Address) else ALWAYS_DENY_V6
    return any(addr in net for net in nets)


def _ip_in_cidrs(ip_str: str, cidrs: list[str]) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    for c in cidrs:
        try:
            if addr in ipaddress.ip_network(c, strict=False):
                return True
        except ValueError:
            continue
    return False


def _domain_matches(host: str, allow_domains: list[str]) -> bool:
    h = host.lower().rstrip(".")
    for pat in allow_domains:
        p = pat.lower().rstrip(".")
        if p.startswith("*."):
            suffix = p[2:]
            if h.endswith("." + suffix) and h != suffix:
                return True
        elif h == p:
            return True
    return False


class TokenBucket:
    def __init__(self, rate: float) -> None:
        self.rate = max(1.0, rate)
        self.capacity = max(1.0, rate)
        self.tokens = self.capacity
        self.last = time.monotonic()

    def consume(self) -> bool:
        now = time.monotonic()
        elapsed = now - self.last
        self.last = now
        self.tokens = min(self.capacity, self.tokens + elapsed * self.rate)
        if self.tokens >= 1.0:
            self.tokens -= 1.0
            return True
        return False


class ScopeGuardAddon:
    def __init__(self) -> None:
        self.scope_file = Path(os.environ.get("STRIX_GUARD_SCOPE_FILE", "data/scope/active.json"))
        self.log_file = Path(os.environ.get("STRIX_GUARD_LOG_FILE", "data/logs/proxy-events.jsonl"))
        self.health_host = os.environ.get("STRIX_GUARD_HEALTH_HOST", "127.0.0.1")
        self.health_port = int(os.environ.get("STRIX_GUARD_HEALTH_PORT", "8898"))
        test_port_raw = os.environ.get("STRIX_GUARD_ALLOW_LOCAL_TEST_PORT", "").strip()
        self.allow_local_test_port: int | None = int(test_port_raw) if test_port_raw.isdigit() else None

        self._lock = threading.Lock()
        self._scope_mtime: float = -1.0
        self._scope: dict[str, Any] = {"active": False, "sha256": ""}
        self._buckets: dict[str, TokenBucket] = {}
        self._total_requests = 0
        self._allowed_count = 0
        self._blocked_count = 0
        self._start_health_server()

    def _start_health_server(self) -> None:
        addon = self

        class HealthHandler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                if self.path != "/__guard/health":
                    self.send_response(404)
                    self.end_headers()
                    return
                addon._reload_scope()
                with addon._lock:
                    payload = {
                        "active": bool(addon._scope.get("active", False)),
                        "scope_sha256": str(addon._scope.get("sha256", "")),
                        "run_id": addon._scope.get("run_id"),
                        "allowed": addon._allowed_count,
                        "blocked": addon._blocked_count,
                    }
                body = json.dumps(payload).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

        try:
            server = HTTPServer((self.health_host, self.health_port), HealthHandler)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
        except OSError:
            pass

    def _reload_scope(self) -> None:
        with self._lock:
            if not self.scope_file.exists():
                self._scope = {"active": False, "sha256": ""}
                self._scope_mtime = -1.0
                return
            try:
                mtime = self.scope_file.stat().st_mtime
                if mtime == self._scope_mtime:
                    return
                data = json.loads(self.scope_file.read_text(encoding="utf-8"))
                if not isinstance(data, dict):
                    raise ValueError("Scope JSON must be an object")
                old_sha = self._scope.get("sha256")
                self._scope = data
                self._scope_mtime = mtime
                if data.get("sha256") != old_sha:
                    self._buckets.clear()
                    self._total_requests = 0
            except Exception:
                self._scope = {"active": False, "sha256": ""}

    def _log_event(self, method: str, host: str, path: str, decision: str, reason: str) -> None:
        self.log_file.parent.mkdir(parents=True, exist_ok=True)
        record = {
            "ts": datetime.now(UTC).isoformat(),
            "run_id": self._scope.get("run_id"),
            "method": method,
            "host": host,
            "path": path,
            "decision": decision,
            "reason": reason,
        }
        with self._lock:
            if decision == "allow":
                self._allowed_count += 1
            else:
                self._blocked_count += 1
            with self.log_file.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(record) + "\n")

    def _deny_response(self, status: int, reason: str) -> http.Response:
        return http.Response.make(
            status,
            f"Blocked by Strix Guard Proxy: {reason}\n".encode(),
            {
                "Content-Type": "text/plain; charset=utf-8",
                "X-Strix-Guard": f"blocked:{reason}",
            },
        )

    def _check_host_and_port(self, host: str, port: int) -> tuple[bool, str]:
        self._reload_scope()
        scope = self._scope
        if not scope.get("active", False):
            return False, "empty_or_inactive_scope"

        allow_ports: list[int] = list(scope.get("allow_ports") or [])
        allow_cidrs: list[str] = list(scope.get("allow_cidrs") or [])
        allow_domains: list[str] = list(scope.get("allow_domains") or [])
        deny_cidrs: list[str] = list(scope.get("deny_cidrs") or [])

        host_l = host.lower().rstrip(".")

        # Local dummy target override for Track A testing ONLY
        if (
            self.allow_local_test_port is not None
            and host_l in ("127.0.0.1", "localhost")
            and port == self.allow_local_test_port
        ):
            if allow_ports and port not in allow_ports:
                return False, f"port_not_allowed:{port}"
            return True, "local_test_target"

        if host_l in FORBIDDEN_HOSTS or host_l.endswith(".localhost"):
            return False, f"forbidden_host:{host_l}"

        if allow_ports and port not in allow_ports:
            return False, f"port_not_allowed:{port}"

        is_ip = False
        try:
            ipaddress.ip_address(host_l)
            is_ip = True
        except ValueError:
            pass

        if is_ip:
            if _is_always_denied_ip(host_l):
                return False, f"always_denied_ip:{host_l}"
            if _ip_in_cidrs(host_l, deny_cidrs):
                return False, f"denied_cidr:{host_l}"
            if not _ip_in_cidrs(host_l, allow_cidrs):
                return False, f"ip_not_in_scope:{host_l}"
            return True, "ip_in_scope"

        # Domain check (supports Cloudflare-fronted sites by hostname)
        if not _domain_matches(host_l, allow_domains):
            return False, f"domain_not_in_scope:{host_l}"

        # Resolve DNS to guard against DNS rebinding into always-denied IPs
        try:
            infos = socket.getaddrinfo(host_l, port, type=socket.SOCK_STREAM)
            for info in infos:
                resolved_ip = str(info[4][0])
                if _is_always_denied_ip(resolved_ip):
                    return False, f"dns_rebinding_denied:{resolved_ip}"
                if _ip_in_cidrs(resolved_ip, deny_cidrs):
                    return False, f"resolved_ip_denied:{resolved_ip}"
        except OSError:
            pass

        return True, "domain_in_scope"

    def _check_rate_limit(self, host: str) -> tuple[bool, str]:
        with self._lock:
            max_requests = int(self._scope.get("max_requests", 500))
            max_rps = float(self._scope.get("max_rps", 5))
            if self._total_requests >= max_requests:
                return False, "max_requests_exceeded"
            bucket = self._buckets.get(host)
            if bucket is None or bucket.rate != max_rps:
                bucket = TokenBucket(max_rps)
                self._buckets[host] = bucket
            if not bucket.consume():
                return False, "rate_limit_exceeded"
            self._total_requests += 1
            return True, "ok"

    def http_connect(self, flow: http.HTTPFlow) -> None:
        host = flow.request.host
        port = flow.request.port
        ok, reason = self._check_host_and_port(host, port)
        if not ok:
            self._log_event("CONNECT", host, f":{port}", "block", reason)
            flow.response = self._deny_response(403, reason)
            return
        rl_ok, rl_reason = self._check_rate_limit(host)
        if not rl_ok:
            self._log_event("CONNECT", host, f":{port}", "ratelimit", rl_reason)
            flow.response = self._deny_response(429, rl_reason)
            return
        self._log_event("CONNECT", host, f":{port}", "allow", reason)

    def request(self, flow: http.HTTPFlow) -> None:
        host = flow.request.pretty_host
        port = flow.request.port
        method = flow.request.method.upper()
        path = flow.request.path or "/"

        ok, reason = self._check_host_and_port(host, port)
        if not ok:
            self._log_event(method, host, path, "block", reason)
            flow.response = self._deny_response(403, reason)
            return

        # Path deny check
        deny_paths: list[str] = list(self._scope.get("deny_paths") or [])
        path_only = path.split("?", 1)[0]
        for dp in deny_paths:
            if path_only == dp or path_only.startswith(dp.rstrip("/") + "/"):
                self._log_event(method, host, path, "block", f"denied_path:{dp}")
                flow.response = self._deny_response(403, f"denied_path:{dp}")
                return

        # Method deny check (non-destructive mode)
        deny_methods: list[str] = [m.upper() for m in (self._scope.get("deny_methods") or [])]
        if method in deny_methods:
            self._log_event(method, host, path, "block", f"denied_method:{method}")
            flow.response = self._deny_response(403, f"denied_method:{method}")
            return

        rl_ok, rl_reason = self._check_rate_limit(host)
        if not rl_ok:
            self._log_event(method, host, path, "ratelimit", rl_reason)
            flow.response = self._deny_response(429, rl_reason)
            return

        self._log_event(method, host, path, "allow", reason)


addons = [ScopeGuardAddon()]
