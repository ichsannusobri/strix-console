from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from app.models import ApprovalTask, Guardrail, Target
from app.scope.playbooks import PLAYBOOKS_BY_ID


@dataclass(frozen=True)
class AgentRole:
    number: int
    name: str
    tag: str
    summary: str


SIX_AGENT_ROLES: tuple[AgentRole, ...] = (
    AgentRole(1, "Scope & Policy Guardian", "Deterministic", "Validates whitelist/blocklist & compiles active.json"),
    AgentRole(2, "Recon & Surface Mapper", "Read-Only", "Maps in-scope endpoints and headers without mutation"),
    AgentRole(3, "Scenario & Risk Reviewer", "Safety Critic", "Scores risk & enforces non-destructive rules"),
    AgentRole(4, "Human Approval Gate", "HITL Control", "Pauses every task until you click Approve or Reject"),
    AgentRole(5, "Controlled Executor", "Sandboxed", "Executes ONLY approved tasks via guard proxy + tripwire"),
    AgentRole(6, "Evidence & Report Writer", "Reporter", "Verifies evidence, sanitizes HTML, exports reports"),
)


def compute_stage_states(run_status: str, tasks: list[ApprovalTask]) -> list[dict[str, object]]:
    """Return status ('done', 'active', 'pending', 'blocked') for each of the 6 agents."""
    states: list[str]
    if run_status == "awaiting_approval":
        states = ["done", "done", "done", "active", "pending", "pending"]
    elif run_status in ("queued", "running"):
        gate_state = "done" if tasks else "done"
        states = ["done", "done", "done", gate_state, "active", "pending"]
    elif run_status == "succeeded":
        states = ["done", "done", "done", "done", "done", "done"]
    elif run_status in ("killed", "tripwire", "timeout", "failed", "rejected"):
        states = ["done", "done", "done", "blocked" if run_status == "rejected" else "done", "blocked", "pending"]
    else:
        states = ["pending"] * 6

    return [
        {
            "number": role.number,
            "name": role.name,
            "tag": role.tag,
            "summary": role.summary,
            "state": states[idx],
        }
        for idx, role in enumerate(SIX_AGENT_ROLES)
    ]


def draft_reviewed_tasks(
    run_id: int,
    project_id: int,
    guardrail: Guardrail,
    targets: list[Target],
    snapshot: dict[str, Any],
) -> list[ApprovalTask]:
    """Agent 2 (Recon Planner) + Agent 3 (Scenario Reviewer) draft tailored tasks per selected playbook."""
    primary_target = (
        targets[0].value
        if targets
        else (
            f"https://{snapshot['allow_domains'][0]}"
            if snapshot.get("allow_domains")
            else (snapshot["allow_cidrs"][0] if snapshot.get("allow_cidrs") else "in-scope target")
        )
    )
    deny_methods = {m.upper() for m in (snapshot.get("deny_methods") or [])}
    is_read_only = {"POST", "PUT", "PATCH", "DELETE"}.issubset(deny_methods)
    mode_tag = "STRICT READ-ONLY (GET/HEAD/OPTIONS)" if is_read_only else (
        "Non-destructive" if guardrail.non_destructive else "Standard"
    )

    selected_ids: list[str] = json.loads(guardrail.playbooks_json or "[]")
    selected_playbooks = [PLAYBOOKS_BY_ID[pid] for pid in selected_ids if pid in PLAYBOOKS_BY_ID]

    if not selected_playbooks:
        return [
            ApprovalTask(
                run_id=run_id,
                project_id=project_id,
                agent_stage="Agent 2 (Recon) -> Agent 3 (Reviewer)",
                title="Passive HTTP Security Headers & TLS Baseline",
                target=primary_target,
                proposed_action=f"{mode_tag}: inspect CSP, HSTS, X-Frame-Options, and cookie security flags.",
                risk_level="low",
                reviewer_notes="PASS — Zero state mutation; strictly within whitelist scope and rate limit.",
                status="pending",
            )
        ]

    high_risk_ids = {"business_logic", "llm_agentic_security"}
    medium_risk_ids = {"owasp_web_top10", "api_security"}
    tasks: list[ApprovalTask] = []

    for pb in selected_playbooks:
        if is_read_only:
            risk = "low"
            note = (
                f"PASS (PRODUCTION-SAFE) — Read-only gap analysis ({guardrail.max_rps} RPS max). "
                "Mutating HTTP methods (POST/PUT/PATCH/DELETE) are blocked."
            )
        elif pb.id in high_risk_ids:
            risk = "high"
            note = "FLAGGED — Deeper logic/AI checks may trigger WAF alerts on production. Approve for staging."
        elif pb.id in medium_risk_ids:
            risk = "medium"
            note = "PASS WITH GATE — Bounded checks within whitelist & rate limit; requires your approval."
        else:
            risk = "low"
            note = "PASS — Passive / low-impact configuration and compliance verification."

        tasks.append(
            ApprovalTask(
                run_id=run_id,
                project_id=project_id,
                agent_stage=f"Agent 2 ({guardrail.assessment_mode}) -> Agent 3 (Reviewer)",
                title=f"[{pb.category}] {pb.name}",
                target=primary_target,
                proposed_action=f"{mode_tag} (<= {guardrail.max_rps} RPS): {pb.directive}",
                risk_level=risk,
                reviewer_notes=note,
                status="pending",
            )
        )
    return tasks
