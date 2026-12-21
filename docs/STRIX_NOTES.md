# Strix Source Study Notes (Phase A0)

- **Inspected package:** `strix-agent==1.8.1` (installed in `.venv-strix`, read-only study, no Docker required).
- **Windows compatibility:** Ships a native Windows wheel (`win_amd64`) with `docker>=7.1.0` + `pywin32`. `strix.exe --help` runs natively on Windows. (Full container execution will be validated in Track B once Docker Desktop with Hyper-V or remote Docker host is available.)

## 1. Verified CLI Flags (`strix.exe --help`)
- `--target <val>` (repeatable): URLs, domains, IPs, local paths, Git repos, OpenAPI/Postman specs.
- `--target-list <file>`: one target per line.
- `--instruction <text>` / `--instruction-file <path>`: operator/guardrail instructions.
- `-m, --scan-mode {quick,standard,deep}`: scan depth (default: `deep`; dashboard defaults to `quick`).
- `-n, --non-interactive`: headless mode; streams stdout and exits `2` on findings (`--fail-on SEVERITY` supported).
- `--max-budget-usd <USD>` and `--max-turns <N>`: built-in cost/turn caps we can wire in Track B.
- `--config <path>`: custom JSON config instead of `~/.strix/cli-config.json`.
- `-r, --resume [RUN_NAME]`: resume prior run under `./strix_runs/`.

## 2. Verified Environment Variables (`strix/config/settings.py`, `strix/runtime/docker_client.py`)
- **LLM:** `STRIX_LLM` (e.g. `gemini/gemini-2.5-pro`), `LLM_API_KEY`, `LLM_API_BASE`, `LLM_TIMEOUT`.
- **Sandbox networking & limits:**
  - `STRIX_DOCKER_SANDBOX_NETWORK`: attaches sandbox to a named Docker network.
  - `STRIX_SANDBOX_MEM_LIMIT`, `STRIX_SANDBOX_CPUS`, `STRIX_SANDBOX_PIDS_LIMIT`, `STRIX_SANDBOX_LOG_MAX_SIZE`.
  - `STRIX_RUN_ID`: adds Docker label `strix-run-id=<id>` to the sandbox container — ideal for surgical Track B kill-switch cleanup (`docker rm -f` by label).

## 3. Sandbox Creation & Proxy Injection Plan (Track B)
- `StrixDockerSandboxClient` (`strix/runtime/docker_client.py`) subclasses `openai-agents`'s `DockerSandboxClient`, preserves the image entrypoint (which starts `caido-cli`), adds `NET_ADMIN`/`NET_RAW`, and maps `host.docker.internal -> host-gateway`.
- Because `host.docker.internal` is already mapped, the sandbox can reach our guard proxy on `http://host.docker.internal:8899`.
- **Track B proxy injection options (to finalize in Phase B1):**
  1. Build a thin derived sandbox image (`FROM ghcr.io/usestrix/strix-sandbox`) that sets `HTTP_PROXY`/`HTTPS_PROXY=http://host.docker.internal:8899` (and configures Caido upstream proxy if needed), OR
  2. Configure Docker Desktop container proxy defaults.

## 4. Run Output & Findings Format (`strix/report/writer.py`, `strix/report/sarif.py`)
- Artifacts are written under `./strix_runs/<run_name>/` including run record metadata, vulnerability Markdown/JSON reports, CSV (with CWE-1236 formula neutralization), and SARIF.
- Track A fixtures in `fixtures/strix_runs/` (`sample-clean`, `sample-findings`, `sample-tripwire`, `sample-slow`) mirror this directory layout and stdout tool-call stream so the dashboard parser, tripwire, and export routes can be verified end-to-end before Track B.
