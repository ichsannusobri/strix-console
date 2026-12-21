from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from app.models import ApprovalTask, Guardrail, Target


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
    """Simulate Agent 2 (Recon Planner) + Agent 3 (Scenario Reviewer) drafting vetted tasks."""
    primary_target = (
        targets[0].value
        if targets
        else (
            f"https://{snapshot['allow_domains'][0]}"
            if snapshot.get("allow_domains")
            else (snapshot["allow_cidrs"][0] if snapshot.get("allow_cidrs") else "in-scope target")
        )
    )
    non_dest = "Read-only GET/HEAD only" if guardrail.non_destructive else "Standard checks"

    return [
        ApprovalTask(
            run_id=run_id,
            project_id=project_id,
            agent_stage="Agent 2 (Recon) -> Agent 3 (Reviewer)",
            title="Passive HTTP Security Headers & TLS Baseline",
            target=primary_target,
            proposed_action=f"{non_dest}: inspect CSP, HSTS, X-Frame-Options, and cookie security flags.",
            risk_level="low",
            reviewer_notes="PASS — Zero state mutation; strictly within whitelist scope and rate limit.",
            status="pending",
        ),
        ApprovalTask(
            run_id=run_id,
            project_id=project_id,
            agent_stage="Agent 2 (Recon) -> Agent 3 (Reviewer)",
            title="Endpoint Authorization & Access Control Verification",
            target=primary_target,
            proposed_action=(
                f"Verify non-denied API routes enforce authentication and reject unauthorized reads "
                f"(<= {guardrail.max_rps} RPS)."
            ),
            risk_level="medium",
            reviewer_notes="PASS WITH GATE — Non-destructive read checks; requires your explicit approval.",
            status="pending",
        ),
        ApprovalTask(
            run_id=run_id,
            project_id=project_id,
            agent_stage="Agent 2 (Recon) -> Agent 3 (Reviewer)",
            title="Rate-Limit & Input Validation Probe",
            target=primary_target,
            proposed_action=(
                f"Send bounded validation probes within {guardrail.max_rps} RPS cap "
                "(skipping all blocklisted paths & methods)."
            ),
            risk_level="high",
            reviewer_notes="FLAGGED — May trigger WAF/Cloudflare alerts on production. Approve only for staging.",
            status="pending",
        ),
    ]
