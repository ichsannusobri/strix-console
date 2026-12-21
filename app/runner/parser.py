from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

import bleach
from markdown_it import MarkdownIt

_md = MarkdownIt("commonmark", {"html": False, "linkify": False})

ALLOWED_TAGS = [
    "p",
    "br",
    "strong",
    "em",
    "code",
    "pre",
    "ul",
    "ol",
    "li",
    "h1",
    "h2",
    "h3",
    "h4",
    "blockquote",
    "hr",
    "table",
    "thead",
    "tbody",
    "tr",
    "th",
    "td",
]
ALLOWED_ATTRS: dict[str, list[str]] = {}


def render_safe_markdown(md_text: str) -> str:
    """Render Markdown to strictly sanitized HTML (prevents stored XSS from LLM output)."""
    raw_html = _md.render(md_text or "")
    return bleach.clean(raw_html, tags=ALLOWED_TAGS, attributes=ALLOWED_ATTRS, strip=True)


@dataclass
class ParsedFinding:
    severity: str
    title: str
    endpoint: str
    description_md: str
    poc_md: str
    raw_path: str


def _parse_sarif(sarif_path: Path, run_dir: Path) -> list[ParsedFinding]:
    findings: list[ParsedFinding] = []
    data = json.loads(sarif_path.read_text(encoding="utf-8", errors="replace"))
    level_map = {"error": "high", "warning": "medium", "note": "low", "none": "info"}
    for run in data.get("runs", []):
        if not isinstance(run, dict):
            continue
        rules_by_id: dict[str, dict[str, object]] = {}
        driver = run.get("tool", {}).get("driver", {})
        if isinstance(driver, dict):
            for rule in driver.get("rules", []) or []:
                if isinstance(rule, dict) and rule.get("id"):
                    rules_by_id[str(rule["id"])] = rule

        for res in run.get("results", []) or []:
            if not isinstance(res, dict):
                continue
            rule_id = str(res.get("ruleId", ""))
            rule_meta = rules_by_id.get(rule_id, {})
            raw_props = res.get("properties")
            props: dict[str, object] = raw_props if isinstance(raw_props, dict) else {}
            raw_sev = str(props.get("severity") or level_map.get(str(res.get("level", "")).lower(), "medium")).lower()
            if raw_sev not in ("critical", "high", "medium", "low", "info"):
                raw_sev = "medium"

            msg = res.get("message", {})
            msg_text = str(msg.get("text", "")) if isinstance(msg, dict) else str(msg)
            short_desc = rule_meta.get("shortDescription")
            rule_title = short_desc.get("text") if isinstance(short_desc, dict) else None
            title = str(rule_title or rule_id or msg_text[:80] or "Strix Finding")[:255]

            endpoint = ""
            locs = res.get("locations")
            if isinstance(locs, list) and locs and isinstance(locs[0], dict):
                phys = locs[0].get("physicalLocation", {})
                if isinstance(phys, dict):
                    art = phys.get("artifactLocation", {})
                    if isinstance(art, dict):
                        endpoint = str(art.get("uri", ""))[:512]

            findings.append(
                ParsedFinding(
                    severity=raw_sev,
                    title=title,
                    endpoint=endpoint,
                    description_md=msg_text,
                    poc_md=str(props.get("poc", "")),
                    raw_path=str(sarif_path.relative_to(run_dir)),
                )
            )
    return findings


def parse_strix_run_dir(run_dir: Path) -> list[ParsedFinding]:
    """Parse findings from a Strix run output directory.

    Supports:
    - ``findings.json`` (mock / structured JSON)
    - ``findings.sarif`` or ``strix_runs/*/findings.sarif`` (real strix-agent 1.8.1 output)
    - ``vulnerabilities/*.md`` fallback
    """
    if not run_dir.exists() or not run_dir.is_dir():
        return []

    findings: list[ParsedFinding] = []
    json_path = run_dir / "findings.json"
    if json_path.is_file():
        data = json.loads(json_path.read_text(encoding="utf-8"))
        items = data.get("findings", data) if isinstance(data, dict) else data
        if isinstance(items, list):
            for item in items:
                if not isinstance(item, dict):
                    continue
                sev = str(item.get("severity", "info")).lower()
                if sev not in ("critical", "high", "medium", "low", "info"):
                    sev = "info"
                findings.append(
                    ParsedFinding(
                        severity=sev,
                        title=str(item.get("title", "Untitled Finding"))[:255],
                        endpoint=str(item.get("endpoint", ""))[:512],
                        description_md=str(item.get("description_md", "")),
                        poc_md=str(item.get("poc_md", "")),
                        raw_path=str(json_path.relative_to(run_dir)),
                    )
                )
        return findings

    sarif_candidates = [run_dir / "findings.sarif", *sorted(run_dir.glob("strix_runs/*/findings.sarif"))]
    for sarif_path in sarif_candidates:
        if sarif_path.is_file():
            return _parse_sarif(sarif_path, run_dir)

    vuln_dir = run_dir / "vulnerabilities"
    if not vuln_dir.is_dir():
        nested = sorted(run_dir.glob("strix_runs/*/vulnerabilities"))
        if nested:
            vuln_dir = nested[-1]
    if vuln_dir.is_dir():
        for md_file in sorted(vuln_dir.glob("*.md")):
            content = md_file.read_text(encoding="utf-8", errors="replace")
            first_line = content.splitlines()[0].lstrip("# ").strip() if content.strip() else md_file.stem
            findings.append(
                ParsedFinding(
                    severity="medium",
                    title=first_line[:255],
                    endpoint="",
                    description_md=content,
                    poc_md="",
                    raw_path=str(md_file.relative_to(run_dir)),
                )
            )

    return findings
