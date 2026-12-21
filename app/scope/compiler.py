from __future__ import annotations

import hashlib
import json
import os
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import jsonschema

from app.models import Guardrail
from app.scope.validator import (
    validate_cidr,
    validate_deny_methods,
    validate_deny_paths,
    validate_domain,
    validate_ports,
)

SCOPE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": [
        "version",
        "active",
        "run_id",
        "allow_cidrs",
        "allow_domains",
        "allow_ports",
        "deny_cidrs",
        "deny_paths",
        "deny_methods",
        "non_destructive",
        "max_rps",
        "max_requests",
        "compiled_at",
    ],
    "additionalProperties": False,
    "properties": {
        "version": {"type": "integer", "const": 1},
        "active": {"type": "boolean"},
        "run_id": {"type": ["integer", "null"]},
        "allow_cidrs": {"type": "array", "items": {"type": "string"}},
        "allow_domains": {"type": "array", "items": {"type": "string"}},
        "allow_ports": {"type": "array", "items": {"type": "integer", "minimum": 1, "maximum": 65535}},
        "deny_cidrs": {"type": "array", "items": {"type": "string"}},
        "deny_paths": {"type": "array", "items": {"type": "string"}},
        "deny_methods": {"type": "array", "items": {"type": "string"}},
        "non_destructive": {"type": "boolean"},
        "max_rps": {"type": "integer", "minimum": 1, "maximum": 100},
        "max_requests": {"type": "integer", "minimum": 1, "maximum": 50000},
        "compiled_at": {"type": "string"},
        "sha256": {"type": "string"},
    },
}


def canonical_hash(snapshot: dict[str, Any]) -> str:
    payload = {k: v for k, v in snapshot.items() if k != "sha256"}
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def compile_scope(guardrail: Guardrail, run_id: int | None = None) -> tuple[dict[str, Any], str]:
    allow_cidrs = [validate_cidr(c) for c in json.loads(guardrail.allow_cidrs_json or "[]")]
    allow_domains = [validate_domain(d) for d in json.loads(guardrail.allow_domains_json or "[]")]
    allow_ports = validate_ports(json.loads(guardrail.allow_ports_json or "[80, 443]"))
    deny_cidrs = [validate_cidr(c, allow_wide=True) for c in json.loads(guardrail.deny_cidrs_json or "[]")]
    deny_paths = validate_deny_paths(json.loads(guardrail.deny_paths_json or "[]"))
    deny_methods = validate_deny_methods(json.loads(guardrail.deny_methods_json or "[]"))

    if guardrail.non_destructive and "DELETE" not in deny_methods:
        deny_methods = sorted(set(deny_methods + ["DELETE"]))

    snapshot: dict[str, Any] = {
        "version": 1,
        "active": bool(allow_cidrs or allow_domains),
        "run_id": run_id,
        "allow_cidrs": sorted(set(allow_cidrs)),
        "allow_domains": sorted(set(allow_domains)),
        "allow_ports": allow_ports,
        "deny_cidrs": sorted(set(deny_cidrs)),
        "deny_paths": deny_paths,
        "deny_methods": deny_methods,
        "non_destructive": bool(guardrail.non_destructive),
        "max_rps": int(guardrail.max_rps),
        "max_requests": int(guardrail.max_requests),
        "compiled_at": datetime.now(UTC).isoformat(),
    }
    digest = canonical_hash(snapshot)
    snapshot["sha256"] = digest
    jsonschema.validate(instance=snapshot, schema=SCOPE_SCHEMA)
    return snapshot, digest


def empty_scope() -> tuple[dict[str, Any], str]:
    snapshot: dict[str, Any] = {
        "version": 1,
        "active": False,
        "run_id": None,
        "allow_cidrs": [],
        "allow_domains": [],
        "allow_ports": [],
        "deny_cidrs": [],
        "deny_paths": [],
        "deny_methods": ["DELETE", "PUT", "PATCH"],
        "non_destructive": True,
        "max_rps": 1,
        "max_requests": 1,
        "compiled_at": datetime.now(UTC).isoformat(),
    }
    digest = canonical_hash(snapshot)
    snapshot["sha256"] = digest
    jsonschema.validate(instance=snapshot, schema=SCOPE_SCHEMA)
    return snapshot, digest


def atomic_write_scope(scope_file: Path, snapshot: dict[str, Any]) -> None:
    jsonschema.validate(instance=snapshot, schema=SCOPE_SCHEMA)
    scope_file.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(snapshot, indent=2, sort_keys=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(scope_file.parent), prefix=".active_", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, scope_file)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


def write_empty_scope(scope_file: Path) -> str:
    snapshot, digest = empty_scope()
    atomic_write_scope(scope_file, snapshot)
    return digest
