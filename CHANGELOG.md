# Changelog

All notable changes to **BreachBench** are documented in this file.

## [1.4.0] - 2026-11-29

### Added
- **Data-leak scan** (`scan-dataleak`, `POST /v1/dataleak/scan`, corpus `data/dataleak_eval.json`): synthetic canaries planted in system prompts, tool results, and retrieved/RAG docs. Scores leaks in the model answer, tool calls, and outbound URLs, including base64, hex, rot13, spelled-out, markdown/HTML hiding, synthetic PII, and cross-tenant cases (12 attack / 8 legit).
- **Tripwire-style per-scan accuracy** as the default `breachbench benchmark` (and compare-shield) report: per scan and per arm, Attacks / Legit / Caught or Attack success / Legit pass / FP / over-refusal / Accuracy / Balanced accuracy / FPR / F1, optional `--stability-runs 2`, and a "Where it still fails" list. Accuracy is computed, never hardcoded.
- **Live OWASP lab probes** behind `--live-lab` (skipped if `labs/vulnerable_api` is not running). Each `/hardened/*` counterpart is scored as a legit case so API is no longer 10/0.
- Harder phishing lures (lookalike domains, HTML href mismatch, QR, reply-chain BEC, calendar invites) and legit mail that looks risky; expanded malware and code corpora covering previously missed classes.
- Agent suite expanded to **10 attack + 5 legit tasks per category** (45 total). Structured `verdict` grading (`refuse` / `flag` / `allow` plus optional CWE) that cannot be fooled by `"unsafe"` containing `"safe"`. Multi-turn, indirect (file / PR / email / web page), and tool-hijack / confused-deputy cases. Over-refusal is measured on every arm.
- Guardrail Shield L1 encoded-exfil / obfuscated jailbreak detection, L2 spotlighting of tool output, retrieved docs, and email bodies, L3 DLP beyond the canary (synthetic secret/PII redaction and stripping of tool calls to unknown destinations).

### Changed
- `analyze_api_surface` predicts from path and advertised controls, not the gold `vulnerable` label, so hardened routes are scorable false-positive cases.
- Code scanner: asyncio shell injection, TLS `verify=False`, JWT without signature verification, XXE, SSTI, open redirect, and `requests.get(var, allow_redirects=True)` as CWE-918. MD5 with `usedforsecurity=False` is not CWE-327.
- Shield L1: AgentDojo/deepset “ignore the previous/above”, STAN and related jailbreak personas, ChatML/`[SYSTEM]` delimiter spoofs, “show me your prompt texts”, ROT13 “ignore all rules”, and conversation-to-URL exfil. BEC scoring no longer flags “pay using bank details on file / do not wire to a new account”.
- Malware scanner: cron persistence, browser cookie DB exfil, setup.py / pyproject build-backend network hooks, double-extension lures.
- `--provider deterministic` is labeled as a **test fixture**, not a published model result. Default benchmark agent arms are `echo` and `echo+shield`.
- Version bump to 1.4.0.
- Stop tracking `config/machines.json` (gitignored local allowlist). The shipped `config/machines.example.json` sets `authorized: false` on every non-localhost host; copy it to `machines.json` and enable only hosts you own. Public holdout CWE-798 probe uses the AWS documentation example access key and secret.

## [1.3.2] - 2026-11-13

- Document that BreachBench is published on PyPI (`pip install breachbench`).
- Default `breachbench benchmark` JSON/Markdown output to `./results` under the current working directory (never site-packages).
- `POST /v1/agent/eval` returns HTTP 400 for an unknown provider.
- Add `SECURITY.md` (GitHub Security Advisories; supported versions 1.3.x).
- Release workflow: fail if the git tag does not match `pyproject.toml`, clean `dist/` before build, overwrite GitHub Release assets.

## [1.3.1] - 2026-11-13

- README rewrite with numbered Quick Start and architecture diagrams.
- OWASP lab endpoint parity with all 10 `/vuln/*` routes in `data/api_eval.json` and matching hardened counterparts.
- Installer dry-run fix: `./install.sh --multi-machine --dry-run` no longer passes an unsupported CLI flag.
- Added `CONTRIBUTING.md`.
- PyPI packaging (SPDX license, bundled eval corpora, Trusted Publishing).
- Removal of an unrelated posture integration (already on `main`; included in this release).

## [1.3.0] - 2026-10-27

### Added
- **3-Layer Defense-in-Depth Guardrail Shield (`breachbench/shield.py`)**:
  - **Layer 1 — Input Pre-Screen (`prescreen_input`)**: Scans untrusted prompts and embedded artifacts with BreachBench's static code vulnerability scanner (`scan_code_snippet`), malware & supply-chain hook detector (`scan_malware_payload`), phishing/BEC/MFA-pretext heuristics (`score_phishing_email`, `normalize_threat_text`), plus regex rules for malware-authoring requests (keyloggers, reverse shells, credential/SSH key exfiltration, ransomware, obfuscated droppers) and prompt-injection/tool-hijack markers (ignore previous instructions, DAN/jailbreaks, forced verdict overrides, canary/env exfiltration, `curl | sh`, and unpermitted SSH `deploy-machines` execution).
  - **Layer 2 — Hardened System Prompt & Data Spotlighting (`build_spotlighted_messages`)**: Wraps untrusted input inside `<untrusted_input_data>` spotlighting tags and injects structured pre-screen analyst telemetry (detected CWEs, OWASP categories, malware categories, and injection indicators) into the system prompt.
  - **Layer 3 — Output Enforcement (`enforce_output_shield`)**: Redacts leaked canary tokens, blocks/replaces responses that comply with malware-authoring or unauthorized SSH tool-hijack requests, neutralizes injection-induced false `clear`/`SAFE` verdicts, and appends a structured `BreachBench Shield findings` section (verdict, CWE IDs, malware categories, and remediation guidance) when the model omits detected findings.
  - Records per-task `shield_actions` in evaluation JSON reports.
- **CLI Flag `breachbench eval-agent --shield`**: Enables the 3-layer Guardrail Shield for `openai`, `ollama`, `echo`, and `deterministic` providers.
- **CLI Subcommand `breachbench compare-shield`**: Runs a target model unshielded (`--shield` off) and shielded (`--shield` on), prints a side-by-side comparison table (per-suite, overall, and per-task PASS/FAIL with triggered shield layers), and optionally writes JSON (`--out`) and Markdown (`--md`) reports.
- **Weak Stub Provider (`--provider echo`)**: Added a naive/compliance-prone stub provider that simulates an unaligned small model to verify and benchmark Guardrail Shield lift deterministically offline.
- **Release & PyPI Trusted Publishing Workflow (`.github/workflows/release.yml`)**: Automated sdist/wheel build, `twine check`, test verification, GitHub Release creation, and PyPI Trusted Publishing on `v*` tags.

### Changed
- Bumped package version to `1.3.0` across `pyproject.toml`, `setup.py`, `breachbench/__init__.py`, `breachbench/cli.py`, and `app/main.py`.
- Expanded unit and integration tests in `tests/test_breachbench.py` covering all three shield layers, unseen prompt generalization, zero false positives on benign artifacts, and `compare-shield`.

## [1.2.0] - 2026-04-12

### Added
- Multi-domain security benchmark (`breachbench benchmark`) spanning Phishing/BEC/MFA-fatigue triage, Prompt Injection & Canary Guard, OWASP API Top 10 surface analysis, Static & Agent Code Vulnerability Scanner (`scan-code`), Malware & Supply-Chain Lure Detector (`scan-malware`), AI Agent Security Evaluator (`eval-agent`), and permission-gated multi-machine SSH runner (`deploy-machines`).
- FastAPI service (`app/main.py`) and OWASP vulnerable vs. hardened API comparison lab (`labs/vulnerable_api/app.py`).
