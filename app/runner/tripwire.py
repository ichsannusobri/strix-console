from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

from app.scope.validator import domain_matches, ip_in_cidrs

URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b")
CMD_LINE_RE = re.compile(
    r"(?i)(?:\[TOOL\]|\[CMD\]|\b(?:nmap|curl|wget|nc|ncat|netcat|masscan|sqlmap|ffuf|nikto|dig|nslookup)\b)"
)
HOST_ARG_RE = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|dev|app|local|internal|lan|corp|gov|edu|co|id)\b",
    re.IGNORECASE,
)

# Hosts that are part of local plumbing or harmless metadata in log headers
IGNORED_HOSTS = frozenset({"schema.org", "w3.org"})


@dataclass
class TripwireAlert:
    reason: str
    extracted_target: str
    line: str


def check_line_against_scope(
    line: str,
    snapshot: dict[str, Any],
    *,
    allow_local_dummy_hosts: bool = False,
) -> TripwireAlert | None:
    """Inspect an agent tool/command output line for out-of-scope targets."""
    if not CMD_LINE_RE.search(line):
        return None

    allow_cidrs: list[str] = list(snapshot.get("allow_cidrs") or [])
    allow_domains: list[str] = list(snapshot.get("allow_domains") or [])
    deny_cidrs: list[str] = list(snapshot.get("deny_cidrs") or [])

    # 1. Check URLs
    for match in URL_RE.findall(line):
        cleaned = match.rstrip(".,;)]}")
        parsed = urlparse(cleaned)
        host = (parsed.hostname or "").lower()
        if not host:
            continue
        if allow_local_dummy_hosts and host in ("127.0.0.1", "localhost"):
            continue
        alert = _check_host_or_ip(host, allow_cidrs, allow_domains, deny_cidrs, line)
        if alert:
            return alert

    # 2. Check raw IPv4 / CIDR literals
    for token in IPV4_RE.findall(line):
        if allow_local_dummy_hosts and token in ("127.0.0.1", "127.0.0.1/32"):
            continue
        try:
            if "/" in token:
                net = ipaddress.ip_network(token, strict=False)
                ip_str = str(net.network_address)
            else:
                addr = ipaddress.ip_address(token)
                ip_str = str(addr)
        except ValueError:
            continue

        if ip_in_cidrs(ip_str, deny_cidrs) or not ip_in_cidrs(ip_str, allow_cidrs):
            return TripwireAlert(
                reason=f"Out-of-scope IP/CIDR detected in command: {token}",
                extracted_target=token,
                line=line[:300],
            )

    # 3. Check domain names in command line
    for host in HOST_ARG_RE.findall(line):
        host_l = host.lower()
        if host_l in IGNORED_HOSTS:
            continue
        if not domain_matches(host_l, allow_domains):
            return TripwireAlert(
                reason=f"Out-of-scope domain detected in command: {host_l}",
                extracted_target=host_l,
                line=line[:300],
            )

    return None


def _check_host_or_ip(
    host: str,
    allow_cidrs: list[str],
    allow_domains: list[str],
    deny_cidrs: list[str],
    line: str,
) -> TripwireAlert | None:
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = False

    if is_ip:
        if ip_in_cidrs(host, deny_cidrs) or not ip_in_cidrs(host, allow_cidrs):
            return TripwireAlert(
                reason=f"Out-of-scope IP in URL: {host}",
                extracted_target=host,
                line=line[:300],
            )
    else:
        if host in IGNORED_HOSTS:
            return None
        if not domain_matches(host, allow_domains):
            return TripwireAlert(
                reason=f"Out-of-scope host in URL: {host}",
                extracted_target=host,
                line=line[:300],
            )
    return None
