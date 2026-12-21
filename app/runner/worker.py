from __future__ import annotations

import asyncio
import json
import logging
from datetime import UTC, datetime

from sqlmodel import Session, select

from app.config import get_settings
from app.db import get_engine
from app.models import ApprovalTask, Finding, Guardrail, LlmProfile, Project, Run, Target
from app.proxy.manager import ProxyManager
from app.runner.base import RunConfig, Runner
from app.runner.killswitch import execute_kill_switch
from app.runner.mock_runner import MockStrixRunner
from app.runner.parser import parse_strix_run_dir
from app.runner.pipeline import draft_reviewed_tasks
from app.runner.report_writer import enrich_deterministic
from app.runner.strix_runner import StrixCliRunner
from app.runner.tripwire import check_line_against_scope
from app.scope.compiler import atomic_write_scope, compile_scope, write_empty_scope
from app.scope.instructions import build_instruction
from app.security.audit import log_audit
from app.security.crypto import SecretManager

logger = logging.getLogger(__name__)


class RunWorker:
    """Single-concurrency in-process scan worker with SSE broadcasting, tripwire, and kill switch."""

    def __init__(self, secret_manager: SecretManager, proxy_manager: ProxyManager) -> None:
        self._secrets = secret_manager
        self._proxy = proxy_manager
        self._lock = asyncio.Lock()
        self._active_run_id: int | None = None
        self._active_runner: Runner | None = None
        self._active_task: asyncio.Task[None] | None = None
        self._subscribers: dict[int, list[asyncio.Queue[str | None]]] = {}
        self._killed_flag = False
        self._kill_reason = ""

    @property
    def active_run_id(self) -> int | None:
        return self._active_run_id

    def subscribe(self, run_id: int) -> asyncio.Queue[str | None]:
        q: asyncio.Queue[str | None] = asyncio.Queue(maxsize=500)
        self._subscribers.setdefault(run_id, []).append(q)
        return q

    def unsubscribe(self, run_id: int, q: asyncio.Queue[str | None]) -> None:
        subs = self._subscribers.get(run_id, [])
        if q in subs:
            subs.remove(q)

    def _broadcast(self, run_id: int, line: str | None) -> None:
        for q in list(self._subscribers.get(run_id, [])):
            try:
                q.put_nowait(line)
            except asyncio.QueueFull:
                pass

    def _build_runner(self) -> Runner:
        settings = get_settings()
        if settings.runner == "mock":
            return MockStrixRunner(settings.fixtures_dir)
        return StrixCliRunner()

    async def start_run(
        self,
        project_id: int,
        username: str,
        fixture_name: str = "sample-findings",
        require_proxy_hash: bool = False,
    ) -> Run:
        async with self._lock:
            if self._active_run_id is not None:
                raise RuntimeError(f"Another run (#{self._active_run_id}) is already active")

            settings = get_settings()
            with Session(get_engine()) as session:
                project = session.get(Project, project_id)
                if project is None:
                    raise ValueError("Project not found")
                if not project.authorization_attested:
                    raise ValueError("Project authorization attestation is required before running a scan")

                guardrail = session.exec(select(Guardrail).where(Guardrail.project_id == project_id)).first()
                if guardrail is None:
                    raise ValueError("Project guardrail configuration not found")

                targets = list(session.exec(select(Target).where(Target.project_id == project_id)).all())
                llm_model = "gemini/gemini-2.5-pro"
                llm_api_base: str | None = None
                llm_api_key = ""
                if project.llm_profile_id:
                    profile = session.get(LlmProfile, project.llm_profile_id)
                    if profile:
                        llm_model = profile.model
                        llm_api_base = profile.api_base
                        if profile.api_key_encrypted:
                            llm_api_key = self._secrets.decrypt(profile.api_key_encrypted)

                run = Run(
                    project_id=project_id,
                    runner_mode=settings.runner,
                    fixture_name=fixture_name,
                    status="queued",
                )
                session.add(run)
                session.commit()
                session.refresh(run)
                assert run.id is not None

                snapshot, scope_hash = compile_scope(guardrail, run_id=run.id)
                playbook_ids = json.loads(guardrail.playbooks_json or "[]")
                instruction = build_instruction(
                    snapshot,
                    guardrail.extra_instructions,
                    assessment_mode=guardrail.assessment_mode,
                    playbook_ids=playbook_ids,
                )
                run_dir = settings.runs_dir / f"run-{run.id}"

                run.scope_snapshot_json = json.dumps(snapshot, sort_keys=True)
                run.scope_sha256 = scope_hash
                run.instruction_text = instruction
                run.run_dir = str(run_dir)
                session.add(run)
                session.commit()
                session.refresh(run)

                # If Human-in-the-Loop approval gate is enabled, draft reviewed tasks and pause
                # with scope kept in DENY-ALL state until operator explicitly approves tasks.
                if guardrail.require_approval:
                    tasks = draft_reviewed_tasks(run.id, project_id, guardrail, targets, snapshot)
                    for task in tasks:
                        session.add(task)
                    run.status = "awaiting_approval"
                    session.add(run)
                    session.commit()
                    session.refresh(run)
                    write_empty_scope(settings.scope_file)
                    log_audit(
                        session,
                        username=username,
                        action="run.awaiting_approval",
                        object_ref=f"run:{run.id}",
                        details=f"tasks={len(tasks)} scope_sha256={scope_hash[:12]}",
                    )
                    session.refresh(run)
                    return run

                # Write active scope atomically
                atomic_write_scope(settings.scope_file, snapshot)

                # Pre-flight proxy hash verification (when proxy is running or required)
                if require_proxy_hash or self._proxy.is_running():
                    health = await self._proxy.check_health()
                    if health is None:
                        write_empty_scope(settings.scope_file)
                        run.status = "failed"
                        run.kill_reason = "Guard proxy unreachable during pre-flight check"
                        session.add(run)
                        session.commit()
                        raise RuntimeError(run.kill_reason)
                    if health.get("scope_sha256") != scope_hash:
                        write_empty_scope(settings.scope_file)
                        run.status = "failed"
                        run.kill_reason = "Scope hash mismatch between dashboard and guard proxy"
                        session.add(run)
                        session.commit()
                        raise RuntimeError(run.kill_reason)

                log_audit(
                    session,
                    username=username,
                    action="run.start",
                    object_ref=f"run:{run.id}",
                    details=f"project={project_id} mode={settings.runner} scope_sha256={scope_hash[:12]}",
                )

                target_values = [t.value for t in targets] or list(snapshot.get("allow_domains") or [])
                run_config = RunConfig(
                    run_id=run.id,
                    target_values=target_values,
                    scan_mode=guardrail.scan_mode,
                    instruction_text=instruction,
                    scope_snapshot=snapshot,
                    llm_model=llm_model,
                    llm_api_key=llm_api_key,
                    llm_api_base=llm_api_base,
                    run_dir=run_dir,
                    proxy_url=f"http://{settings.proxy_host}:{settings.proxy_port}",
                    fixture_name=fixture_name,
                )
                timeout_seconds = max(5, int(guardrail.max_duration_min) * 60)

                self._active_run_id = run.id
                self._killed_flag = False
                self._kill_reason = ""
                self._active_task = asyncio.create_task(self._execute(run.id, run_config, timeout_seconds, username))
                return run

    async def _execute(
        self,
        run_id: int,
        config: RunConfig,
        timeout_seconds: int,
        username: str,
    ) -> None:
        settings = get_settings()
        runner = self._build_runner()
        self._active_runner = runner
        log_lines: list[str] = []
        final_status = "failed"
        exit_code: int | None = None
        kill_reason = ""

        with Session(get_engine()) as session:
            run = session.get(Run, run_id)
            if run:
                run.status = "running"
                run.started_at = datetime.now(UTC)
                session.add(run)
                session.commit()

        try:
            await runner.start(config)

            async def _consume() -> int:
                nonlocal kill_reason
                async for line in runner.stream():
                    log_lines.append(line)
                    self._broadcast(run_id, line)
                    alert = check_line_against_scope(line, config.scope_snapshot)
                    if alert is not None:
                        kill_reason = f"Tripwire: {alert.reason}"
                        self._killed_flag = True
                        self._kill_reason = kill_reason
                        self._broadcast(run_id, f"[TRIPWIRE] {alert.reason} — killing run immediately!")
                        await execute_kill_switch(settings.scope_file, runner.pid(), settings.runner, run_id=run_id)
                        return -9
                return await runner.wait()

            try:
                exit_code = await asyncio.wait_for(_consume(), timeout=float(timeout_seconds))
                if self._killed_flag:
                    final_status = "tripwire" if self._kill_reason.startswith("Tripwire:") else "killed"
                    kill_reason = self._kill_reason
                elif exit_code == 0:
                    final_status = "succeeded"
                else:
                    final_status = "failed"
            except TimeoutError:
                kill_reason = f"Hard timeout exceeded ({timeout_seconds}s)"
                self._broadcast(run_id, f"[TIMEOUT] {kill_reason} — killing run.")
                await execute_kill_switch(settings.scope_file, runner.pid(), settings.runner, run_id=run_id)
                final_status = "timeout"
                exit_code = -15
        except Exception as exc:
            logger.exception("Run #%s crashed: %s", run_id, exc)
            kill_reason = f"Runner error: {type(exc).__name__}"
            final_status = "failed"
        finally:
            # Always reset scope to empty (deny-all)
            write_empty_scope(settings.scope_file)
            await runner.kill()

            # Parse findings if run produced output
            parsed_findings = parse_strix_run_dir(config.run_dir)
            with Session(get_engine()) as session:
                run = session.get(Run, run_id)
                if run:
                    run.status = final_status
                    run.ended_at = datetime.now(UTC)
                    run.exit_code = exit_code
                    run.kill_reason = kill_reason
                    run.log_text = "\n".join(log_lines)
                    session.add(run)

                for pf in parsed_findings:
                    enriched = enrich_deterministic(pf.title, pf.endpoint, pf.description_md, pf.severity)
                    session.add(
                        Finding(
                            run_id=run_id,
                            severity=pf.severity,
                            title=pf.title,
                            endpoint=pf.endpoint,
                            owasp_category=enriched.owasp_category,
                            description_md=enriched.description_md,
                            impact_md=enriched.impact_md,
                            remediation_md=enriched.remediation_md,
                            poc_md=pf.poc_md,
                            raw_path=pf.raw_path,
                        )
                    )
                session.commit()

                # Import any proxy events for this run
                self._proxy.import_logs_to_db(session, run_id=run_id)

                log_audit(
                    session,
                    username=username,
                    action=f"run.{final_status}",
                    object_ref=f"run:{run_id}",
                    details=f"findings={len(parsed_findings)} reason={kill_reason}",
                )

            self._broadcast(run_id, None)
            self._active_runner = None
            self._active_run_id = None

    async def resume_approved_run(
        self,
        run_id: int,
        username: str,
        require_proxy_hash: bool = False,
    ) -> Run:
        async with self._lock:
            if self._active_run_id is not None:
                raise RuntimeError(f"Another run (#{self._active_run_id}) is already active")

            settings = get_settings()
            with Session(get_engine()) as session:
                run = session.get(Run, run_id)
                if run is None:
                    raise ValueError("Run not found")
                if run.status != "awaiting_approval":
                    raise ValueError(f"Run #{run_id} is not awaiting approval (status={run.status})")

                tasks = list(session.exec(select(ApprovalTask).where(ApprovalTask.run_id == run_id)).all())
                pending = [t for t in tasks if t.status == "pending"]
                if pending:
                    raise ValueError(
                        f"{len(pending)} task(s) are still pending. Approve or reject every task before executing."
                    )

                approved = [t for t in tasks if t.status == "approved"]
                if not approved:
                    run.status = "rejected"
                    run.ended_at = datetime.now(UTC)
                    run.kill_reason = "All proposed tasks were rejected by operator (zero execution)"
                    session.add(run)
                    session.commit()
                    session.refresh(run)
                    write_empty_scope(settings.scope_file)
                    log_audit(session, username, "run.rejected", f"run:{run_id}", run.kill_reason)
                    return run

                project = session.get(Project, run.project_id)
                guardrail = session.exec(select(Guardrail).where(Guardrail.project_id == run.project_id)).first()
                if project is None or guardrail is None:
                    raise ValueError("Project or guardrail missing")

                targets = list(session.exec(select(Target).where(Target.project_id == run.project_id)).all())
                snapshot = json.loads(run.scope_snapshot_json)
                scope_hash = run.scope_sha256

                approved_block = "\n".join(
                    f"- [APPROVED TASK #{t.id}] {t.title}: {t.proposed_action}" for t in approved
                )
                instruction = (
                    f"{run.instruction_text}\n\n"
                    "=== APPROVED TASKS ONLY (DO NOT EXECUTE REJECTED TASKS) ===\n"
                    f"{approved_block}"
                )
                run.instruction_text = instruction
                session.add(run)
                session.commit()

                llm_model = "gemini/gemini-2.5-pro"
                llm_api_base: str | None = None
                llm_api_key = ""
                if project.llm_profile_id:
                    profile = session.get(LlmProfile, project.llm_profile_id)
                    if profile:
                        llm_model = profile.model
                        llm_api_base = profile.api_base
                        if profile.api_key_encrypted:
                            llm_api_key = self._secrets.decrypt(profile.api_key_encrypted)

                atomic_write_scope(settings.scope_file, snapshot)
                if require_proxy_hash or self._proxy.is_running():
                    health = await self._proxy.check_health()
                    if health is None or health.get("scope_sha256") != scope_hash:
                        write_empty_scope(settings.scope_file)
                        raise RuntimeError("Guard proxy unreachable or scope hash mismatch")

                log_audit(
                    session,
                    username=username,
                    action="run.execute_approved",
                    object_ref=f"run:{run_id}",
                    details=f"approved_tasks={len(approved)}/{len(tasks)}",
                )

                target_values = [t.value for t in targets] or list(snapshot.get("allow_domains") or [])
                run_config = RunConfig(
                    run_id=run_id,
                    target_values=target_values,
                    scan_mode=guardrail.scan_mode,
                    instruction_text=instruction,
                    scope_snapshot=snapshot,
                    llm_model=llm_model,
                    llm_api_key=llm_api_key,
                    llm_api_base=llm_api_base,
                    run_dir=settings.runs_dir / f"run-{run_id}",
                    proxy_url=f"http://{settings.proxy_host}:{settings.proxy_port}",
                    fixture_name=run.fixture_name,
                )
                timeout_seconds = max(5, int(guardrail.max_duration_min) * 60)

                self._active_run_id = run_id
                self._killed_flag = False
                self._kill_reason = ""
                self._active_task = asyncio.create_task(self._execute(run_id, run_config, timeout_seconds, username))
                session.refresh(run)
                return run

    async def kill_active_run(self, username: str, reason: str = "Manual kill switch") -> bool:
        settings = get_settings()
        run_id = self._active_run_id
        runner = self._active_runner
        if run_id is None:
            write_empty_scope(settings.scope_file)
            return False

        self._killed_flag = True
        self._kill_reason = reason
        self._broadcast(run_id, f"[KILL SWITCH] {reason}")
        pid = runner.pid() if runner else None
        await execute_kill_switch(settings.scope_file, pid, settings.runner, run_id=run_id)

        with Session(get_engine()) as session:
            log_audit(
                session,
                username=username,
                action="run.kill_switch",
                object_ref=f"run:{run_id}",
                details=reason,
            )
        return True

    async def wait_for_active(self, timeout: float = 30.0) -> None:
        if self._active_task is not None:
            await asyncio.wait_for(self._active_task, timeout=timeout)
