# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

- **Primary user:** Solo AppSec specialist or penetration tester running authorized security assessments on local, staging, or approved external web applications and APIs from Linux (including Docker Desktop / headless SSH setups).
- **Core job:** Investigate targets interactively with an LLM agent that controls a sandboxed Chromium browser and an isolated security tool shell, while running structured passive, HTTP, access-control, and API security checks and exporting reproducible reports.

## Product Purpose

Qwen — AppSec Workbench (`Qwen в Docker`) provides a local, Docker-isolated Web UI (`/` and `/assessment`) and companion CLI (`./qwen-ui`, `bash run`) for LLM-assisted application security testing and defensive auditing. Success means a researcher can evaluate targets across an embedded interactive Chromium browser (`Xvnc` + `#browser-pane` with user Takeover), CLI security utilities, and deterministic HTTP/API probes with explicit human control over tool execution, strict SSRF/scope guardrails, and no plaintext app-file/log/image persistence of API keys or target credentials.

## Positioning

Combines **bounded, deterministic HTTP, BOLA/BFLA, and OWASP API Top 10 probes** directly alongside **LLM-driven Chromium browser automation (`@playwright/mcp`) and isolated shell tooling** — giving a solo AppSec practitioner both repeatable, low-request-budget security checks and autonomous agent exploration in one self-contained local workbench.

## Operating Context

- **Two primary web surfaces** served locally by `ui_server.py` (`127.0.0.1:8765` by default):
  1. **Рабочая область (`/`, `web/index.html`):** Interactive LLM chat with live reasoning/step status, dynamic model context ceiling discovery/overflow caching, multi-session SQLite chat history, retention, and hot backup (`ui_state.sqlite3`, `GET /api/chat/db-backup` with `PRAGMA quick_check`, optional JSON compatibility or `--temporary` mode), tool-call approval gate (`Bypass Permissions` OFF by default; `Y`/`N`/`Esc` confirmation), embedded live VNC browser side pane (`#browser-pane` bridged via `Xvnc` Unix socket `/vnc/vnc.sock` and one-time ticket `/api/browser/ws-ticket` -> `/api/browser/ws` with interactive Takeover pausing `browser_*` tools and automatic pre-step tab sync), context budget meter, LLM provider/model/key configuration, `qwen.watch_sha256` Docker image freshness & health controls, `SCOPE.md` preview/editor, and container/build log drawer.
  2. **Защитный аудит (`/assessment`, `web/assessment.html`):** Structured defensive audit console with asset/`## Исключённые цели` (`## Out of Scope`) tracking, tab-memory credential profiles (`Admin` / `User A` / `User B`) and scenario presets, OpenAPI 3.0/3.1/`webhooks` JSON/YAML import with multi-select batch queue prefill, local artifact checks, targeted HTTP checks with zero-budget passive header/cookie analysis and live `assessment_progress` SSE updates, HTTP Repeater & Redirect Inspector (`POST /api/assessment/replay` with up to 3 redirect hops and baseline/JSON diff), two-account access comparison, API security probes, offline `nuclei`/`ffuf`/`httpx` scanner ingest (`POST /api/assessment/ingest-scan`), manual/SARIF 2.1.0 findings management with text/`/regex/` search and bulk triage, and JSON / SARIF 2.1.0 / standalone HTML export.
- **Runtime environment:** Linux (`x86_64` / `arm64`) with Docker Engine, Python `3.10+`, and Node.js `>=20`. Separates `qwen-caido-shell:1` (`--network none` by default; `nmap`, `ffuf`, `nuclei`, `sqlmap`, `httpx`, `curl`, `waybackurls`, `subfinder`) from `qwen-caido-client:1` (Chromium over in-container `Xvnc` in Web UI or headless/X11 in CLI + `@playwright/mcp` + `BrowserFilterProxy` + LLM client, `bridge` network by default with pipe-RPC `QWEN_ASSESSMENT_RPC=1` for chat-triggered audits).
- **LLM providers (BYO key):** Supports `aimlapi`, `openai`, OpenAI-compatible endpoints, and local OpenAI-compatible servers via Unix domain socket (`--local-llm-uds` / `QWEN_LOCAL_LLM_UDS=1` `socat` tunnel in `bridge` mode).
- **Authorization & scope:** `SCOPE.md` provides an optional `## Разрешённые цели` (`## Allowed targets`) allowlist enforced across assessment tools and `BrowserFilterProxy` (alongside SSRF/DNS-pinning and internal-port isolation); when omitted or empty, public and local/private HTTP(S) targets are permitted while cloud metadata, link-local, `0.0.0.0/8`, multicast, and redirects remain blocked.

## Capabilities and Constraints

- **Web platform & CSP:** Vanilla HTML, CSS (`web/styles/tokens.css`, `base.css`, `modals.css`, `browser_pane.css`, `workbench.css`, `assessment.css`), and ES modules (`web/app.js`, `web/assessment.js`, `web/modules/`). Must preserve strict CSP (`default-src 'self'`, `script-src 'self'`, `style-src 'self'`, `object-src 'none'`, `base-uri 'none'`, `form-action 'self'`, `frame-ancestors 'none'`), zero inline `<script>` / `style=` / `on*=` attributes, and offline self-contained operation with zero external runtime CDNs, fonts, or assets (enforced by `tests/test_frontend_contract.py`).
- **Assessment limits & safety:**
  - Local checks: saved HTTP responses (`checkHttp`: missing/weak `CSP` with `'unsafe-inline'`/`'unsafe-eval'`/`*`, `HSTS`, `Referrer-Policy`, `nosniff`, CORS, `Set-Cookie` flags), `docker inspect` JSON (`checkDocker`: `Mounts`/`HostConfig.Binds`, missing `no-new-privileges`, `Privileged`, UID `0` / `root` / missing `Config.User`), `package.json` dependency hygiene (no CVE database matching), and multiline comment-stripped Python source heuristics (`checkSource`: `debug=True`, TLS `verify=False`, `0.0.0.0`, `subprocess(..., shell=True)`, unsafe `yaml.load`, `eval`/`exec`/`pickle`).
  - Active HTTP checks & Repeater: 8 scenarios (`headers`, `cors`, `reflection`, `redirect`, `sql_error`, `header_injection`, `template`, `trace`) plus zero-budget passive header/cookie checks (`_collect_passive_header_findings`) on baseline responses, max 8 requests per run, batch URL queue up to 10 URLs with pause/resume/cancel and live `assessment_progress` SSE; HTTP Repeater (`POST /api/assessment/replay`) inspects up to 3 redirect hops with per-hop SSRF/`SCOPE.md` checks, cross-origin credential stripping, `128 KiB` wire cap, and structural/JSON diff.
  - Access comparison & Scanner Ingest: BOLA/IDOR and BFLA across two accounts (`Owner` / `Other`) + optional unauthenticated comparison and verb tampering, max 7 requests per run; structured ingest (`POST /api/assessment/ingest-scan`) parses `nuclei`/`ffuf`/`httpx` up to `512 KiB` and `200` findings with SSRF/scope checks and secret scrubbing.
  - API probes: 8 OWASP API Top 10 / CWE-tagged checks (`json_exposure`, `graphql_schema`, `jwt_none` with `alg=none`/`kid-traversal`/`jwk-header`, `nosql_operator` with `$eq`/`$ne`/`$regex`, `mass_assignment`, `rate_limit`, `ssrf_probe`, `openapi_inventory` with OpenAPI 3.1 `webhooks` and `oneOf`/`anyOf` branch matching), max 16 requests per run.
  - No redirects followed; mutating chat probes require explicit user approval when `Bypass Permissions` is disabled; server rate-limits chat assessment runs (`12` RPM default).
- **Secret handling:** LLM API keys are never written to SQLite chat storage, JSON sessions, container images, logs, `docker inspect`, or exported reports. In Web UI, when «Запомнить на этом устройстве» is enabled and a supported OS secret store (`qwen_ui_server/key_store.py` via Secret Service / `libsecret` on Linux or macOS Keychain via `keyring`) is available, keys are persisted per provider in the OS keyring (`--temporary` / `QWEN_UI_STATE_FILE=''` disables reading and writing it); otherwise they live only in server process memory and are sent via RPC `stdin`. Target `Authorization`/`Cookie` credential profiles live only in tab JavaScript memory and are never written to browser storage or exported reports.
- **Open product decision:** UI localization beyond Russian (`lang="ru"`) is currently undecided.

## Brand Commitments

- **Product naming:** Presented in UI and documentation as **Qwen** / **Qwen — AppSec Workbench** (`Docker MCP` header badge, `Qwen в Docker` in docs). Container image names (`qwen-caido-shell:1`, `qwen-caido-client:1`, `qwen-caido:1`) are internal runtime identifiers.
- **Language & voice:** UI copy, controls, and documentation are in Russian (`lang="ru"`) with standard English security/CLI terms (`Bypass Permissions`, `OWASP API`, `SARIF`, `OpenAPI`, `AppArmor`, `seccomp`, `MCP`) in direct, technical AppSec terminology.

## Evidence on Hand

- **Implemented codebase & tests:** `web/index.html`, `web/assessment.html`, `web/modules/`, `qwen_ui_server/`, `qwen_client/`, `client.py`, `run`, `Dockerfile`, `qwen-ui`, `README.md`, and automated test suite in `tests/` (`tests/test_core_agent.py`, `tests/test_loop_guard.py`, `tests/test_long_run_resilience.py`, `tests/test_qwen_common.py`, `tests/test_shell.py`, `tests/test_infra_security.py`, `tests/test_browser_proxy_and_takeover.py`, `tests/test_browser_container.py`, `tests/test_browser_e2e_cdp.py`, `tests/test_frontend_contract.py`, `tests/test_web_unit.mjs`, `tests/test_chat_data.mjs`, `tests/test_chat_attachments.mjs`, `tests/test_web_history.mjs`, `tests/test_ui_server.py`, `tests/test_ui_chat_legacy.py`, `tests/test_session_history_rpc.py`, `tests/test_session_history_server.py`, `tests/test_chat_*.py`, `tests/test_active_assessment.py`, `tests/test_api_book_assessment.py`, `tests/test_assessment_bounds_and_public.py`, `tests/test_assessment_chat.py`, `tests/test_assessment_e2e.py`, `tests/test_assessment_preserved.py`, `tests/test_replay_and_scanner_ingest.py`).
- **Absences future work must not fabricate:** No customer testimonials, case studies, external press, CVE lookup claims, SaaS pricing/tiers, or third-party benchmarks exist; exported HTML reports must remain self-contained without external resources.

## Product Principles

1. **Human control over risky actions:** Keep `Bypass Permissions` off by default and make tool arguments, network exposure, and state-changing probes explicit before execution.
2. **Bounded, reproducible assessment:** Enforce strict request budgets, non-redirecting SSRF protections, and structured OWASP API / CWE outputs rather than unbounded crawling.
3. **Self-contained local security:** Preserve offline operation, strict `'self'` CSP without inline code, zero plaintext file/DB/image persistence of API keys (OS keyring opt-in via `key_store.py`, or memory-only), and memory-only target credentials.
4. **Dual-mode workflow parity:** Support fluid transition between exploratory LLM chat (browser + shell) and deterministic Defensive Audit forms/exports via shared session sync and `SCOPE.md`.

## Accessibility & Inclusion

- Preserves dark and light themes (`data-theme="dark" | "light"`), `:focus-visible` focus rings, `aria-live` status/toast announcements, modal focus trapping (`role="dialog" aria-modal="true"`), keyboard approval shortcuts (`Y` / `N` / `Esc`), and responsive mobile drawer navigation (`#sidebar-toggle-btn`).
