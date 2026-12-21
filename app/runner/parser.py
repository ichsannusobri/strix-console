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


def parse_strix_run_dir(run_dir: Path) -> list[ParsedFinding]:
    """Parse findings from a Strix run output directory.

    Supports:
    - ``findings.json`` (structured list of finding objects)
    - ``vulnerabilities/*.md`` or ``report.md`` fallback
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
