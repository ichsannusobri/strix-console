from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

ALWAYS_DENY_NETWORKS_V4 = (
    ipaddress.ip_network("169.254.0.0/16"),  # AWS/cloud metadata & link-local
    ipaddress.ip_network("127.0.0.0/8"),  # Loopback
    ipaddress.ip_network("0.0.0.0/8"),  # Unspecified / "this" network
    ipaddress.ip_network("224.0.0.0/4"),  # Multicast
    ipaddress.ip_network("240.0.0.0/4"),  # Reserved
    ipaddress.ip_network("100.64.0.0/10"),  # CGNAT (often cloud/VPN internal)
)

ALWAYS_DENY_NETWORKS_V6 = (
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
)

FORBIDDEN_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "host.docker.internal",
        "gateway.docker.internal",
        "metadata.google.internal",
        "metadata",
    }
)

VALID_HTTP_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE", "TRACE"})

DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
IP_TRICK_RE = re.compile(r"^(?:0x[0-9a-f]+|0[0-7]+|\d+)(?:\.(?:0x[0-9a-f]+|0[0-7]+|\d+))*$", re.IGNORECASE)
CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")


class ScopeValidationError(ValueError):
    """Raised when a target, CIDR, domain, URL, or port fails strict validation."""


def _check_not_always_denied(net: ipaddress.IPv4Network | ipaddress.IPv6Network) -> None:
    deny_list = ALWAYS_DENY_NETWORKS_V4 if isinstance(net, ipaddress.IPv4Network) else ALWAYS_DENY_NETWORKS_V6
    for forbidden in deny_list:
        if net.overlaps(forbidden):
            raise ScopeValidationError(f"Network {net} overlaps forbidden range {forbidden}")


def validate_cidr(raw: str, *, allow_wide: bool = False) -> str:
    value = raw.strip()
    if not value or CONTROL_CHAR_RE.search(value):
        raise ScopeValidationError("CIDR must be a non-empty printable string")
    if "/" not in value:
        try:
            addr = ipaddress.ip_address(value)
        except ValueError as exc:
            raise ScopeValidationError(f"Invalid IP or CIDR: {value!r}") from exc
        net: ipaddress.IPv4Network | ipaddress.IPv6Network = ipaddress.ip_network(
            f"{addr}/{addr.max_prefixlen}", strict=True
        )
    else:
        try:
            net = ipaddress.ip_network(value, strict=False)
        except ValueError as exc:
            raise ScopeValidationError(f"Invalid CIDR: {value!r}") from exc

    if net.prefixlen == 0:
        raise ScopeValidationError("Wildcard network 0.0.0.0/0 or ::/0 is forbidden")

    if isinstance(net, ipaddress.IPv4Network):
        if net.prefixlen < 8:
            raise ScopeValidationError(f"CIDR {net} is too wide (minimum prefix /8)")
        if net.prefixlen < 16 and not allow_wide:
            raise ScopeValidationError(f"CIDR {net} is wider than /16; explicit wide-scope confirmation required")
    else:
        if net.prefixlen < 48 and not allow_wide:
            raise ScopeValidationError(f"IPv6 CIDR {net} is wider than /48")

    _check_not_always_denied(net)
    return str(net)


def validate_ip_address(raw: str) -> str:
    value = raw.strip()
    if not value or CONTROL_CHAR_RE.search(value):
        raise ScopeValidationError("IP address must be non-empty")
    try:
        addr = ipaddress.ip_address(value)
    except ValueError as exc:
        raise ScopeValidationError(f"Invalid IP address: {value!r}") from exc
    net = ipaddress.ip_network(f"{addr}/{addr.max_prefixlen}", strict=True)
    _check_not_always_denied(net)
    return str(addr)


def validate_domain(raw: str) -> str:
    value = raw.strip().lower().rstrip(".")
    if not value or len(value) > 253 or CONTROL_CHAR_RE.search(value):
        raise ScopeValidationError("Domain must be 1-253 printable characters")
    if any(ch in value for ch in (" ", "/", "\\", "@", ":", "?", "#", "%")):
        raise ScopeValidationError(f"Domain contains illegal characters: {value!r}")

    wildcard = False
    check_host = value
    if value.startswith("*."):
        wildcard = True
        check_host = value[2:]
    elif "*" in value:
        raise ScopeValidationError(f"Invalid wildcard placement in domain: {value!r}")

    if check_host in FORBIDDEN_HOSTNAMES or check_host.endswith(".localhost") or check_host.endswith(".internal"):
        raise ScopeValidationError(f"Hostname {value!r} is forbidden")

    # Reject raw IPs and decimal/octal/hex IP-literal tricks
    if IP_TRICK_RE.match(check_host):
        raise ScopeValidationError(f"IP-literal or numeric trick rejected as domain: {value!r}")
    try:
        ipaddress.ip_address(check_host)
        raise ScopeValidationError(f"IP address is not a domain: {value!r}")
    except ValueError:
        pass

    try:
        ascii_host = check_host.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ScopeValidationError(f"Invalid IDNA domain: {value!r}") from exc

    labels = ascii_host.split(".")
    if len(labels) < 2:
        raise ScopeValidationError(f"Domain must have at least two labels: {value!r}")
    if wildcard and len(labels) < 2:
        raise ScopeValidationError(f"Wildcard domain too broad: {value!r}")
    for label in labels:
        if not DOMAIN_LABEL_RE.match(label):
            raise ScopeValidationError(f"Invalid domain label {label!r} in {value!r}")

    return f"*.{ascii_host}" if wildcard else ascii_host


def domain_matches(host: str, allow_domains: list[str]) -> bool:
    host_l = host.strip().lower().rstrip(".")
    for pattern in allow_domains:
        pat = pattern.strip().lower().rstrip(".")
        if pat.startswith("*."):
            suffix = pat[2:]
            if host_l.endswith("." + suffix) and host_l != suffix:
                return True
        elif host_l == pat:
            return True
    return False


def ip_in_cidrs(ip_str: str, cidrs: list[str]) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    for cidr in cidrs:
        try:
            net = ipaddress.ip_network(cidr, strict=False)
            if addr in net:
                return True
        except ValueError:
            continue
    return False


def validate_url(
    raw: str,
    *,
    allow_domains: list[str] | None = None,
    allow_cidrs: list[str] | None = None,
) -> str:
    value = raw.strip()
    if not value or len(value) > 2048 or CONTROL_CHAR_RE.search(value):
        raise ScopeValidationError("URL must be 1-2048 printable characters")

    parsed = urlparse(value)
    if parsed.scheme not in ("http", "https"):
        raise ScopeValidationError(f"URL scheme must be http or https, got {parsed.scheme!r}")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ScopeValidationError("URL must not contain userinfo (user@host)")
    if not parsed.hostname:
        raise ScopeValidationError("URL missing hostname")

    host = parsed.hostname.lower()
    if parsed.port is not None and not (1 <= parsed.port <= 65535):
        raise ScopeValidationError(f"Invalid URL port: {parsed.port}")

    # Validate host as either IP or domain
    is_ip = False
    try:
        validate_ip_address(host)
        is_ip = True
    except ScopeValidationError:
        validate_domain(host)

    if allow_domains is not None or allow_cidrs is not None:
        doms = allow_domains or []
        cidrs = allow_cidrs or []
        in_scope = ip_in_cidrs(host, cidrs) if is_ip else domain_matches(host, doms)
        if not in_scope:
            raise ScopeValidationError(f"URL host {host!r} is not in allow-listed domains or CIDRs")

    return value


def validate_ports(raw_ports: list[int | str] | str) -> list[int]:
    tokens: list[int | str]
    if isinstance(raw_ports, str):
        tokens = [p.strip() for p in raw_ports.split(",") if p.strip()]
    else:
        tokens = list(raw_ports)

    if not tokens:
        raise ScopeValidationError("At least one port must be specified")

    result: set[int] = set()
    for item in tokens:
        if isinstance(item, int):
            if not (1 <= item <= 65535):
                raise ScopeValidationError(f"Port out of range: {item}")
            result.add(item)
        else:
            s = str(item).strip()
            if "-" in s:
                parts = s.split("-", 1)
                if not (parts[0].isdigit() and parts[1].isdigit()):
                    raise ScopeValidationError(f"Invalid port range: {s!r}")
                start, end = int(parts[0]), int(parts[1])
                if not (1 <= start <= end <= 65535):
                    raise ScopeValidationError(f"Port range out of bounds: {s!r}")
                if (end - start + 1) > 100:
                    raise ScopeValidationError(f"Port range too wide (max 100 ports): {s!r}")
                result.update(range(start, end + 1))
            elif s.isdigit():
                port = int(s)
                if not (1 <= port <= 65535):
                    raise ScopeValidationError(f"Port out of range: {port}")
                result.add(port)
            else:
                raise ScopeValidationError(f"Invalid port value: {s!r}")

        if len(result) > 100:
            raise ScopeValidationError("Maximum 100 allowed ports permitted")

    return sorted(result)


def validate_deny_paths(paths: list[str]) -> list[str]:
    cleaned: list[str] = []
    for p in paths:
        s = p.strip()
        if not s:
            continue
        if CONTROL_CHAR_RE.search(s) or len(s) > 256:
            raise ScopeValidationError(f"Invalid deny path: {s!r}")
        if not s.startswith("/"):
            s = "/" + s
        cleaned.append(s)
    return sorted(set(cleaned))


def validate_deny_methods(methods: list[str]) -> list[str]:
    cleaned: list[str] = []
    for m in methods:
        u = m.strip().upper()
        if not u:
            continue
        if u not in VALID_HTTP_METHODS:
            raise ScopeValidationError(f"Unsupported HTTP method: {u!r}")
        cleaned.append(u)
    return sorted(set(cleaned))
