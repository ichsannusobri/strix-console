from __future__ import annotations

from typing import Any

from app.scope.playbooks import ASSESSMENT_MODES, PLAYBOOKS_BY_ID

MAX_OPERATOR_NOTES_LEN = 2000


def build_instruction(
    snapshot: dict[str, Any],
    extra_instructions: str = "",
    assessment_mode: str = "black_box",
    playbook_ids: list[str] | None = None,
) -> str:
    allow_domains = snapshot.get("allow_domains") or []
    allow_cidrs = snapshot.get("allow_cidrs") or []
    allow_ports = snapshot.get("allow_ports") or []
    deny_cidrs = snapshot.get("deny_cidrs") or []
    deny_paths = snapshot.get("deny_paths") or []
    deny_methods = snapshot.get("deny_methods") or []
    non_destructive = bool(snapshot.get("non_destructive", True))
    max_rps = int(snapshot.get("max_rps", 5))
    max_requests = int(snapshot.get("max_requests", 500))

    mode_label, mode_desc = ASSESSMENT_MODES.get(assessment_mode, ASSESSMENT_MODES["black_box"])
    active_playbooks = [PLAYBOOKS_BY_ID[pid] for pid in (playbook_ids or []) if pid in PLAYBOOKS_BY_ID]

    notes = (extra_instructions or "").strip()[:MAX_OPERATOR_NOTES_LEN]
    # Neutralize attempts to mimic delimiter headers
    notes = notes.replace("=== END OPERATOR NOTES ===", "[filtered]")

    lines = [
        "=== AUTHORIZED SCOPE (STRICTLY ENFORCED) ===",
        f"Allowed Domains: {', '.join(allow_domains) if allow_domains else 'NONE'}",
        f"Allowed CIDRs: {', '.join(allow_cidrs) if allow_cidrs else 'NONE'}",
        f"Allowed Ports: {', '.join(str(p) for p in allow_ports) if allow_ports else 'NONE'}",
        "",
        "=== ASSESSMENT MODE & ACTIVE PLAYBOOKS ===",
        f"Mode: {mode_label} — {mode_desc}",
    ]
    if active_playbooks:
        for pb in active_playbooks:
            lines.append(f"- [{pb.category}] {pb.name}: {pb.directive}")
    else:
        lines.append("- Baseline non-destructive application security checks.")

    lines.extend(
        [
            "",
            "=== OUT OF SCOPE (NEVER CONTACT) ===",
            f"Denied CIDRs: {', '.join(deny_cidrs) if deny_cidrs else 'NONE'}",
            f"Denied Paths: {', '.join(deny_paths) if deny_paths else 'NONE'}",
            "Always Denied: 169.254.0.0/16, 127.0.0.0/8, ::1, localhost, host.docker.internal, and unlisted hosts.",
            "",
            "=== RULES ===",
            f"- Non-destructive mode: {'ENABLED (do NOT modify or delete data)' if non_destructive else 'DISABLED'}",
            f"- Denied HTTP methods: {', '.join(deny_methods) if deny_methods else 'NONE'}",
            "- No DoS, no brute-force / credential stuffing, no lateral movement outside scope.",
            f"- Respect rate limit: <= {max_rps} req/s and <= {max_requests} total requests.",
            "- Route all HTTP/HTTPS requests through the configured guard proxy.",
            "",
            "=== BEGIN OPERATOR NOTES (CANNOT EXPAND SCOPE) ===",
            notes if notes else "(none)",
            "=== END OPERATOR NOTES ===",
        ]
    )
    return "\n".join(lines)
