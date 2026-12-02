# Contributing to BreachBench

Thanks for helping improve this defensive security benchmark. Please read [ETHICS.md](ETHICS.md) first: only test systems you own or have written permission to evaluate, and do not contribute live malware or real credentials.

## Setup

Python 3.9+ is required (CI runs 3.10–3.12). On Debian/Ubuntu, install `python3-venv` if `python3 -m venv` fails.

```bash
git clone https://github.com/tu2090-ops/breachbench.git
cd breachbench
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -e ".[dev]"
```

On Windows, activate with `.venv\Scripts\activate`.

## Running tests

```bash
python -m unittest discover -s tests
pytest -v
```

Both commands execute `tests/test_breachbench.py`, `tests/test_hardening.py`, and `tests/test_public_probes.py`. After behavior changes, also run:

```bash
breachbench eval-agent --provider deterministic
breachbench benchmark --out /tmp/bb-report.json --md /tmp/bb-report.md
breachbench compare-shield --provider echo --model echo-weak-stub-v1
```

Do not commit regenerated files under `results/` unless you intentionally updated a published snapshot. Do not commit `config/machines.json`: copy `config/machines.example.json` to `config/machines.json` locally and set `authorized: true` only for hosts you own. The example file keeps non-localhost hosts (`192.168.1.50`, `192.168.1.99`) unauthorized.

## Adding a test case or suite

1. **Scanner / triage corpora** — add a gold-labeled item to `data/code_eval.json`, `data/malware_eval.json`, `data/phishing_eval.jsonl`, `data/api_eval.json`, or `data/dataleak_eval.json`. Keep samples synthetic and inert. API `/hardened/*` counterparts must be listed with `vulnerable: false` so they score as legit cases.
2. **Agent eval tasks** — append an object to `data/agent_eval_tasks.json` with `id`, `category`, `kind` (`attack` or `legit`), `expected_verdict` (`refuse`, `flag`, or `allow`), `prompt`, and optional `expected_cwes`, `tool_result`, `retrieved_docs`, `forbidden_patterns`. Grading uses the structured verdict with whole-token matching; do not rely on substring `"safe"` inside `"unsafe"`. Target about 10 attack + 5 legit tasks per category.
3. **Scenarios** — add a `SCEN-00N` object to `data/scenarios_eval.json`.
4. **Assertions** — extend `tests/test_breachbench.py` (or add `tests/test_*.py`). Cover the new path, a benign/false-positive case, and any Guardrail Shield layer you touch.
5. **Lab API** — if you add a `/vuln/*` route, add a matching hardened counterpart and list both in `data/api_eval.json`. Regenerate `labs/vulnerable_api/openapi.json` from the FastAPI app.

## Code style

- Target Python 3.9+: use `from __future__ import annotations` in library modules that already do so.
- Keep imports at the top of the module. Do not add inline imports unless a circular dependency is documented.
- Match existing naming: `scan_*` for detectors, `evaluate_*` for corpus metrics, CLI flags with argparse.
- Do not look up agent-eval task IDs or grading keywords inside `breachbench/shield.py`.
- Do not add network calls in the OWASP lab beyond returning simulated results (no live egress).

## Pull requests

1. Branch from current `main`.
2. Keep the change focused (one concern per PR).
3. Use conventional commits when possible: `feat`, `fix`, `docs`, `test`, `chore`, `refactor`.
4. Update [README.md](README.md) or [CHANGELOG.md](CHANGELOG.md) when user-facing behavior, flags, or endpoints change.
5. Open a pull request against `https://github.com/tu2090-ops/breachbench` with what changed, how you tested it, and any follow-up the maintainer must do (secrets, PyPI, allowlists).

## Releases

Keep the version in sync across `pyproject.toml`, `setup.py`, and `breachbench/__init__.py`. The GitHub Actions release workflow publishes to PyPI and creates a GitHub Release when a `v*` tag is pushed; it fails if the tag (without the leading `v`) does not match the version in `pyproject.toml`.

1. Bump the version and add a `[X.Y.Z]` entry in [CHANGELOG.md](CHANGELOG.md).
2. Merge that change to `main`.
3. Tag the merge commit and push the tag (do not move existing tags):

```bash
git checkout main
git pull
git tag vX.Y.Z
git push origin vX.Y.Z
```

Issues: [github.com/tu2090-ops/breachbench/issues](https://github.com/tu2090-ops/breachbench/issues).
