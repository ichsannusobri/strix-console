"""Push local strix-console workspace files to GitHub using the GitHub REST/Git Data API.

Requires either ``gh`` CLI authentication (``.tools/gh/bin/gh.exe auth token``)
or ``GITHUB_PAT`` environment variable. Strictly excludes secrets, venvs, and local data.
"""

from __future__ import annotations

import base64
import os
import subprocess
import sys
from pathlib import Path

import httpx

EXCLUDED_DIRS = frozenset(
    {
        ".venv",
        ".venv-strix",
        ".tools",
        ".git",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "__pycache__",
        "data",
        "certs",
        "strix_runs",
        "htmlcov",
        "strix_console.egg-info",
    }
)
EXCLUDED_FILES = frozenset({".env", ".github_token", ".coverage"})
EXCLUDED_SUFFIXES = frozenset({".pyc", ".db", ".db-shm", ".db-wal", ".pem", ".key", ".crt"})


def get_token(root: Path) -> str:
    env_tok = os.environ.get("GITHUB_PAT", "").strip()
    if env_tok:
        return env_tok
    gh_exe = root / ".tools" / "gh" / "bin" / "gh.exe"
    cmd = [str(gh_exe) if gh_exe.exists() else "gh", "auth", "token"]
    res = subprocess.run(cmd, capture_output=True, text=True, check=False)  # noqa: S603
    if res.returncode == 0 and res.stdout.strip():
        return res.stdout.strip()
    raise RuntimeError("No GitHub token found. Run gh auth login first.")


def collect_files(root: Path) -> list[Path]:
    files: list[Path] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(root)
        if any(part in EXCLUDED_DIRS or part.endswith(".egg-info") for part in rel.parts):
            continue
        if rel.name in EXCLUDED_FILES or path.suffix.lower() in EXCLUDED_SUFFIXES:
            continue
        files.append(rel)
    return files


def push_repo(
    root: Path, owner: str, repo: str, branch: str = "main", message: str = "Initial Strix Console commit"
) -> None:
    token = get_token(root)
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    base = f"https://api.github.com/repos/{owner}/{repo}"

    files = collect_files(root)
    print(f"Found {len(files)} files to push to {owner}/{repo} ({branch})")

    with httpx.Client(headers=headers, timeout=30.0) as client:
        # Check if repo is completely empty (no commits yet)
        ref_resp = client.get(f"{base}/git/ref/heads/{branch}")
        parent_sha: str | None = None
        if ref_resp.status_code == 200:
            parent_sha = ref_resp.json()["object"]["sha"]
        elif ref_resp.status_code in (404, 409):
            # Initialize empty repo with README via Contents API so Git Data API works
            readme_content = base64.b64encode(b"# Strix Console\n").decode("ascii")
            init_resp = client.put(
                f"{base}/contents/README.md",
                json={"message": "Initialize repository", "content": readme_content, "branch": branch},
            )
            if init_resp.status_code not in (200, 201):
                raise RuntimeError(f"Failed to initialize empty repo: {init_resp.status_code} {init_resp.text}")
            parent_sha = init_resp.json()["commit"]["sha"]
        else:
            raise RuntimeError(f"GitHub API error checking branch: {ref_resp.status_code} {ref_resp.text}")

        # Upload blobs and construct tree
        tree_entries = []
        for rel in files:
            raw = (root / rel).read_bytes()
            b64 = base64.b64encode(raw).decode("ascii")
            blob_resp = client.post(
                f"{base}/git/blobs",
                json={"content": b64, "encoding": "base64"},
            )
            if blob_resp.status_code != 201:
                raise RuntimeError(f"Failed creating blob for {rel}: {blob_resp.status_code} {blob_resp.text}")
            mode = "100755" if rel.suffix == ".sh" else "100644"
            tree_entries.append(
                {
                    "path": rel.as_posix(),
                    "mode": mode,
                    "type": "blob",
                    "sha": blob_resp.json()["sha"],
                }
            )

        tree_resp = client.post(f"{base}/git/trees", json={"tree": tree_entries})
        if tree_resp.status_code != 201:
            raise RuntimeError(f"Failed creating tree: {tree_resp.status_code} {tree_resp.text}")
        tree_sha = tree_resp.json()["sha"]

        commit_payload: dict[str, object] = {
            "message": message,
            "tree": tree_sha,
            "parents": [parent_sha] if parent_sha else [],
        }
        commit_resp = client.post(f"{base}/git/commits", json=commit_payload)
        if commit_resp.status_code != 201:
            raise RuntimeError(f"Failed creating commit: {commit_resp.status_code} {commit_resp.text}")
        commit_sha = commit_resp.json()["sha"]

        upd_resp = client.patch(f"{base}/git/refs/heads/{branch}", json={"sha": commit_sha, "force": True})
        if upd_resp.status_code != 200:
            raise RuntimeError(f"Failed updating branch ref: {upd_resp.status_code} {upd_resp.text}")
        print(f"SUCCESS: Pushed {len(files)} files to https://github.com/{owner}/{repo} (commit {commit_sha[:10]})")


if __name__ == "__main__":
    project_root = Path(__file__).resolve().parents[1]
    owner_arg = sys.argv[1] if len(sys.argv) > 1 else "ichsannusobri"
    repo_arg = sys.argv[2] if len(sys.argv) > 2 else "strix-console"
    push_repo(project_root, owner_arg, repo_arg)
