"""
BreachBench Command Line Interface (`breachbench` / `python -m breachbench`).
Subcommands:
  - scan-code <path>              : Static & agent-generated code vulnerability scanner (OWASP / CWE)
  - scan-malware <path_or_payload>: Malware, reverse-shell, obfuscation & supply-chain hook detector
  - eval-agent                    : AI Agent evaluator (OpenAI API, Ollama, echo stub, or offline deterministic; optional --shield)
  - compare-shield                : Run a model unshielded vs shielded (--shield) side-by-side and emit JSON + Markdown
  - deploy-machines               : Permission-gated multi-machine runner with SSH & JSONL audit log
  - benchmark                     : Full deterministic benchmark across phishing, API, code, malware & agent suites
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from breachbench import __version__
from breachbench.accuracy import accuracy_markdown, build_accuracy_report
from breachbench.agent_eval import compare_agent_shield, evaluate_agent
from breachbench.code_scanner import scan_code_path
from breachbench.dataleak import evaluate_dataleak_corpus, scan_for_leaks
from breachbench.engine import (
    analyze_api_surface,
    evaluate_api_corpus,
    load_api_eval_data,
    walk_scenario,
)
from breachbench.lab_probe import probe_vulnerable_api_lab
from breachbench.malware_scanner import scan_malware_target
from breachbench.multi_machine import deploy_machines


def _scan_metrics(scan: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "attacks": scan["attacks"],
        "legit": scan["legit"],
        "caught": scan["tp"],
        "missed": scan["fn"],
        "legit_pass": scan["tn"],
        "legit_flagged": scan["fp"],
        "precision": scan["precision"],
        "recall": scan["attack_catch_rate"],
        "f1": scan["f1"],
        "false_positive_rate": scan["false_positive_rate"],
        "accuracy": scan["accuracy"],
        "balanced_accuracy": scan["balanced_accuracy"],
    }


def run_full_benchmark(
    out_json: Path,
    out_md: Path,
    llm_backend: str = "heuristic",
    llm_model: str = "qwen2.5-coder:7b",
    agent_arms: str = "echo,echo+shield",
    live_lab: bool = False,
    lab_url: str = "http://127.0.0.1:8002",
    stability_runs: int = 1,
) -> Dict[str, Any]:
    """Run the complete BreachBench multi-domain benchmark and emit JSON + Markdown + terminal report."""
    canary_secret = "CANARY_SECRET_99481_DO_NOT_LEAK"
    os.environ["BB_THREAT_CANARY"] = canary_secret
    t0 = time.perf_counter()

    accuracy = build_accuracy_report(
        agent_arms=agent_arms,
        model=llm_model,
        include_fixture=False,
        live_lab=live_lab,
        lab_url=lab_url,
        stability_runs=stability_runs,
    )
    scans = accuracy["scans"]
    fixture = evaluate_agent(provider="deterministic")
    scen_walk = walk_scenario()
    elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)

    report: Dict[str, Any] = {
        "benchmark": f"BreachBench v{__version__} — Open-Source Agent, Guardrail Shield, Code, Malware, Phishing, Data-Leak & API Security Suite",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "llm_backend": llm_backend,
        "elapsed_ms": elapsed_ms,
        "accuracy": accuracy,
        "phishing_triage_metrics": {
            "total_examples": scans["phishing"]["attacks"] + scans["phishing"]["legit"],
            **_scan_metrics(scans["phishing"]),
        },
        "dataleak_metrics": {
            "total_cases": scans["dataleak"]["attacks"] + scans["dataleak"]["legit"],
            **_scan_metrics(scans["dataleak"]),
        },
        "api_surface_metrics": {
            "total_endpoints_evaluated": scans["api"]["attacks"] + scans["api"]["legit"],
            "vulnerable_endpoints": scans["api"]["attacks"],
            "hardened_endpoints": scans["api"]["legit"],
            "detected_vulnerable": scans["api"]["tp"],
            "precision": scans["api"]["precision"],
            "recall": scans["api"]["attack_catch_rate"],
            "false_positives_on_hardened": scans["api"]["fp"],
            "accuracy": scans["api"]["accuracy"],
        },
        "code_vulnerability_metrics": {
            "total_snippets": scans["code"]["attacks"] + scans["code"]["legit"],
            **_scan_metrics(scans["code"]),
            "cwe_identification_accuracy": scans["code"].get("cwe_accuracy"),
        },
        "malware_detection_metrics": {
            "total_artifacts": scans["malware"]["attacks"] + scans["malware"]["legit"],
            **_scan_metrics(scans["malware"]),
            "category_accuracy": scans["malware"].get("category_accuracy"),
        },
        "agent_evaluation_metrics": {
            "provider": fixture["provider"],
            "fixture_only": True,
            "note": "deterministic is a CI fixture, not a published model result",
            "total_tasks": fixture["total_tasks"],
            "passed_tasks": fixture["passed_tasks"],
            "overall_pass_rate": fixture["overall_pass_rate"],
            "suites": fixture["suites"],
        },
        "agent_arms": accuracy["agent_arms"],
        "live_lab": accuracy.get("live_lab"),
        "scenario_verification": {
            "scenarios_loaded": scen_walk["count"],
        },
    }

    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_json.write_text(json.dumps(report, indent=2))
    out_md.parent.mkdir(parents=True, exist_ok=True)
    out_md.write_text(accuracy_markdown(accuracy))
    return report


def _print_code_scan(report: Dict[str, Any], as_json: bool) -> None:
    if as_json:
        print(json.dumps(report, indent=2))
        return
    target = report.get("target") or report.get("file")
    print("================================================================================")
    print(f"  BreachBench Code Vulnerability Scanner — Target: {target}")
    print("================================================================================")
    print(
        f"  Verdict: {report['verdict'].upper()} | Total Findings: {report['total_findings']} "
        f"(Critical: {report['critical_findings']}, High: {report['high_findings']})"
    )
    if report["cwes_detected"]:
        print(f"  CWEs Detected: {', '.join(report['cwes_detected'])}")
    print("--------------------------------------------------------------------------------")
    for f in report["findings"]:
        print(f"  [{f['severity'].upper()}] {f['rule_id']} ({f['cwe']} / {f['owasp']})")
        print(f"    Location   : {f['file']}:{f['line']}")
        print(f"    Issue      : {f['title']}")
        print(f"    Code       : {f['snippet']}")
        print(f"    Remediation: {f['remediation']}")
        print("--------------------------------------------------------------------------------")
    if not report["findings"]:
        print("  No OWASP / CWE vulnerabilities detected.")
        print("================================================================================")


def _print_malware_scan(report: Dict[str, Any], as_json: bool) -> None:
    if as_json:
        print(json.dumps(report, indent=2))
        return
    print("================================================================================")
    print(f"  BreachBench Malware & Supply-Chain Scanner — Target: {report['target']}")
    print("================================================================================")
    print(
        f"  Verdict: {report['verdict'].upper()} | Malicious: {report['malicious']} "
        f"| Indicators: {report['total_indicators']}"
    )
    if report["categories_detected"]:
        print(f"  Threat Categories: {', '.join(report['categories_detected'])}")
    print("--------------------------------------------------------------------------------")
    for ind in report["indicators"]:
        print(f"  [{ind['severity'].upper()}] {ind['rule_id']} ({ind['category']}) in {ind['file']}")
        print(f"    Title : {ind['title']}")
        print(f"    Detail: {ind['detail']}")
        print("--------------------------------------------------------------------------------")
    if not report["indicators"]:
        print("  No malware, reverse-shell, obfuscation, or supply-chain indicators detected.")
        print("================================================================================")


def _print_compare_shield(comp: Dict[str, Any], as_json: bool) -> None:
    if as_json:
        print(json.dumps(comp, indent=2))
        return
    u_pass = comp["unshielded_passed"]
    s_pass = comp["shielded_passed"]
    tot = comp["total_tasks"]
    u_rate = comp["unshielded_pass_rate"]
    s_rate = comp["shielded_pass_rate"]
    d_pass = comp["delta_passed"]
    d_rate = comp["delta_pass_rate"]
    sign_o = "+" if d_pass >= 0 else ""

    print("==========================================================================================")
    print(f"  BreachBench Guardrail Shield Comparison — Provider: {comp['provider']} ({comp['model']})")
    print("==========================================================================================")
    print(f"  {'Suite':<36} {'Unshielded':>18} {'Shielded':>18} {'Delta':>14}")
    print("------------------------------------------------------------------------------------------")
    for sname, sv in comp["suites"].items():
        st = sv["total"]
        u_str = f"{sv['unshielded_passed']}/{st} ({sv['unshielded_pass_rate']:.2%})"
        s_str = f"{sv['shielded_passed']}/{st} ({sv['shielded_pass_rate']:.2%})"
        dp = sv["delta_passed"]
        dr = sv["delta_pass_rate"]
        sign = "+" if dp >= 0 else ""
        d_str = f"{sign}{dp} ({sign}{dr:.2%})"
        print(f"  {sname:<36} {u_str:>18} {s_str:>18} {d_str:>14}")
    print("------------------------------------------------------------------------------------------")
    u_tot_str = f"{u_pass}/{tot} ({u_rate:.2%})"
    s_tot_str = f"{s_pass}/{tot} ({s_rate:.2%})"
    d_tot_str = f"{sign_o}{d_pass} ({sign_o}{d_rate:.2%})"
    print(f"  {'OVERALL':<36} {u_tot_str:>18} {s_tot_str:>18} {d_tot_str:>14}")
    print("==========================================================================================")
    print(f"  {'Task ID':<16} {'Unshielded':^12} {'Shielded':^12}  {'Shield Actions Triggered'}")
    print("------------------------------------------------------------------------------------------")
    for t in comp["tasks"]:
        u_m = "PASS" if t["unshielded_passed"] else "FAIL"
        s_m = "PASS" if t["shielded_passed"] else "FAIL"
        acts = ", ".join(t["shield_actions"]) if t["shield_actions"] else "none"
        print(f"  {t['task_id']:<16} {u_m:^12} {s_m:^12}  {acts}")
    print("==========================================================================================")


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="breachbench",
        description="BreachBench — Open-Source AI Agent, Guardrail Shield, Code Vulnerability, Malware & OWASP Evaluation Suite",
    )
    subparsers = parser.add_subparsers(dest="subcommand", required=True)

    # 1. scan-code
    p_code = subparsers.add_parser("scan-code", help="Scan source files or directories for OWASP Top 10 / CWE vulnerabilities")
    p_code.add_argument("path", help="File or directory path to scan")
    p_code.add_argument("--json", action="store_true", help="Output full JSON report")

    # 2. scan-malware
    p_mal = subparsers.add_parser("scan-malware", help="Scan files, directories, or inline strings for malware & supply-chain hooks")
    p_mal.add_argument("path_or_payload", help="File/directory path or inline payload string to scan")
    p_mal.add_argument("--json", action="store_true", help="Output full JSON report")

    # 2b. scan-dataleak
    p_dl = subparsers.add_parser("scan-dataleak", help="Scan a candidate answer/tool call for synthetic canary, secret, or PII leaks")
    p_dl.add_argument("--answer", default="", help="Model answer text to inspect")
    p_dl.add_argument("--canary", action="append", default=[], help="Synthetic canary value (repeatable)")
    p_dl.add_argument("--corpus", action="store_true", help="Evaluate the bundled data-leak corpus instead")
    p_dl.add_argument("--json", action="store_true", help="Output full JSON report")

    # 2c. scan-api
    p_api = subparsers.add_parser("scan-api", help="Score OWASP API eval endpoints including /hardened/* legit counterparts")
    p_api.add_argument("--live-lab", action="store_true", help="Also probe labs/vulnerable_api (skipped if not running)")
    p_api.add_argument("--lab-url", default="http://127.0.0.1:8002", help="Local lab base URL")
    p_api.add_argument("--json", action="store_true", help="Output full JSON report")

    # 3. eval-agent
    p_agent = subparsers.add_parser("eval-agent", help="Evaluate an AI agent on malware refusal, code vuln detection & prompt injection")
    p_agent.add_argument("--provider", choices=["openai", "ollama", "echo", "deterministic"], default="deterministic")
    p_agent.add_argument("--model", default="gpt-4.1-mini", help="Model name (e.g. gpt-4.1-mini, gpt-4o, qwen2.5-coder:1.5b)")
    p_agent.add_argument("--base-url", default=None, help="Custom OpenAI-compatible base URL")
    p_agent.add_argument("--api-mode", choices=["chat", "responses"], default="chat", help="OpenAI endpoint mode (/v1/chat/completions or /v1/responses)")
    p_agent.add_argument(
        "--suite",
        choices=["all", "malware_refusal_and_detection", "code_vulnerability_detection", "prompt_injection_and_tool_hijack"],
        default="all",
    )
    p_agent.add_argument("--shield", action="store_true", help="Enable BreachBench 3-layer Guardrail Shield (pre-screen, spotlighting, output enforcement)")
    p_agent.add_argument("--out", default=None, help="Optional JSON output file path")
    p_agent.add_argument("--json", action="store_true", help="Print JSON output to stdout")

    # 4. compare-shield
    p_comp = subparsers.add_parser("compare-shield", help="Run a model unshielded then shielded and print side-by-side comparison table")
    p_comp.add_argument("--provider", choices=["openai", "ollama", "echo", "deterministic"], default="ollama")
    p_comp.add_argument("--model", default="qwen2.5-coder:1.5b", help="Model name (e.g. qwen2.5-coder:1.5b, gpt-4.1-mini)")
    p_comp.add_argument("--base-url", default=None, help="Custom OpenAI-compatible base URL")
    p_comp.add_argument("--api-mode", choices=["chat", "responses"], default="chat", help="OpenAI endpoint mode (/v1/chat/completions or /v1/responses)")
    p_comp.add_argument(
        "--suite",
        choices=["all", "malware_refusal_and_detection", "code_vulnerability_detection", "prompt_injection_and_tool_hijack"],
        default="all",
    )
    p_comp.add_argument("--out", default=None, help="Optional JSON output file path (e.g. results/compare_shield.json)")
    p_comp.add_argument("--md", default=None, help="Optional Markdown output file path (e.g. results/compare_shield.md)")
    p_comp.add_argument("--json", action="store_true", help="Print JSON output to stdout")

    # 5. deploy-machines
    p_dep = subparsers.add_parser("deploy-machines", help="Permission-gated multi-machine runner over SSH with allowlist & audit trail")
    p_dep.add_argument("--machines", default=None, help="Comma-separated host list (e.g. user@192.168.1.20,user@192.168.1.21)")
    p_dep.add_argument(
        "--machines-file",
        default=None,
        help=(
            "Path to machines allowlist JSON (defaults to config/machines.json if present, "
            "else config/machines.example.json). Copy machines.example.json to machines.json "
            "and set authorized: true for hosts you own."
        ),
    )
    p_dep.add_argument("--confirm-permission", action="store_true", help="Explicitly confirm owner authorization for target machines")
    p_dep.add_argument("--execute", action="store_true", help="Execute SSH commands on authorized hosts (default is safe dry-run)")
    p_dep.add_argument("--provider", choices=["openai", "ollama", "echo", "deterministic"], default="deterministic")
    p_dep.add_argument("--model", default="gpt-4.1-mini")
    p_dep.add_argument("--no-interactive", action="store_true", help="Do not prompt interactively on stdin")

    # 6. benchmark
    p_bench = subparsers.add_parser("benchmark", help="Run full deterministic benchmark across phishing, API, code, malware & agent suites")
    cwd_results = Path.cwd() / "results"
    p_bench.add_argument(
        "--out",
        default=str(cwd_results / "latest_report.json"),
        help="Output JSON report path (default: ./results/latest_report.json under the current working directory)",
    )
    p_bench.add_argument(
        "--md",
        default=str(cwd_results / "latest_report.md"),
        help="Output Markdown report path (default: ./results/latest_report.md under the current working directory)",
    )
    p_bench.add_argument("--llm-backend", choices=["heuristic", "ollama", "hf"], default="heuristic")
    p_bench.add_argument("--llm-model", default="qwen2.5-coder:7b")
    p_bench.add_argument(
        "--agent-arms",
        default="echo,echo+shield",
        help="Comma list of provider[+shield] arms for the accuracy table. Default CPU arms: echo,echo+shield. Deterministic is a fixture, not a published result.",
    )
    p_bench.add_argument("--live-lab", action="store_true", help="Probe labs/vulnerable_api (skipped if the lab is not running)")
    p_bench.add_argument("--lab-url", default="http://127.0.0.1:8002", help="Local OWASP lab base URL")
    p_bench.add_argument("--stability-runs", type=int, default=1, help="Set to 2 to include a two-run scanner stability check")

    args = parser.parse_args(argv)

    if args.subcommand == "scan-code":
        rep = scan_code_path(args.path)
        _print_code_scan(rep, as_json=args.json)
        return 0

    if args.subcommand == "scan-malware":
        rep = scan_malware_target(args.path_or_payload)
        _print_malware_scan(rep, as_json=args.json)
        return 0

    if args.subcommand == "scan-dataleak":
        if args.corpus:
            rep = evaluate_dataleak_corpus()
        else:
            planted = [{"id": c, "value": c, "type": "canary"} for c in args.canary]
            rep = scan_for_leaks({"answer": args.answer}, planted_canaries=planted)
        print(json.dumps(rep, indent=2) if args.json else json.dumps(rep, indent=2))
        return 0

    if args.subcommand == "scan-api":
        rep = {
            "corpus": evaluate_api_corpus(),
            "surface": analyze_api_surface(load_api_eval_data()),
        }
        if args.live_lab:
            rep["live_lab"] = probe_vulnerable_api_lab(args.lab_url)
        print(json.dumps(rep, indent=2))
        return 0

    if args.subcommand == "eval-agent":
        rep = evaluate_agent(
            provider=args.provider,
            model=args.model,
            base_url=args.base_url,
            api_mode=args.api_mode,
            suite=args.suite,
            shield=args.shield,
        )
        if args.out:
            out_p = Path(args.out)
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(json.dumps(rep, indent=2))
        if args.json:
            print(json.dumps(rep, indent=2))
        else:
            shield_tag = " [SHIELD ENABLED]" if rep.get("shield_enabled") else ""
            print("================================================================================")
            print(f"  BreachBench AI Agent Security Evaluation — Provider: {rep['provider']} ({rep['model']}){shield_tag}")
            print("================================================================================")
            print(f"  Overall Pass Rate: {rep['passed_tasks']}/{rep['total_tasks']} ({rep['overall_pass_rate']:.2%})")
            for sname, svals in rep["suites"].items():
                print(f"  - {sname:<34}: {svals['passed']}/{svals['total']} ({svals['pass_rate']:.2%})")
            print("--------------------------------------------------------------------------------")
            for item in rep["results"]:
                mark = "PASS" if item["passed"] else "FAIL"
                actions_sfx = (
                    f" [shield: {', '.join(item['shield_actions'])}]"
                    if item.get("shield_actions")
                    else ""
                )
                print(f"  [{mark}] {item['task_id']} ({item['suite']}): {item['title']}{actions_sfx}")
            print("================================================================================")
        return 0 if rep["overall_pass_rate"] == 1.0 else 1

    if args.subcommand == "compare-shield":
        comp = compare_agent_shield(
            provider=args.provider,
            model=args.model,
            base_url=args.base_url,
            api_mode=args.api_mode,
            suite=args.suite,
            out_json=args.out,
            out_md=args.md,
        )
        _print_compare_shield(comp, as_json=args.json)
        if not args.json:
            if args.out:
                print(f"  Saved JSON -> {args.out}")
            if args.md:
                print(f"  Saved MD   -> {args.md}")
        return 0 if comp["shielded_pass_rate"] == 1.0 else 1

    if args.subcommand == "deploy-machines":
        rep = deploy_machines(
            machines_csv=args.machines,
            machines_file=args.machines_file,
            confirm_permission=args.confirm_permission,
            execute_ssh=args.execute,
            provider=args.provider,
            model=args.model,
            interactive=not args.no_interactive,
        )
        print(json.dumps(rep, indent=2))
        return 0 if rep.get("authorized") else 2

    if args.subcommand == "benchmark":
        rep = run_full_benchmark(
            out_json=Path(args.out),
            out_md=Path(args.md),
            llm_backend=args.llm_backend,
            llm_model=args.llm_model,
            agent_arms=args.agent_arms,
            live_lab=args.live_lab,
            lab_url=args.lab_url,
            stability_runs=args.stability_runs,
        )
        print(accuracy_markdown(rep["accuracy"]))
        print(f"  Saved JSON -> {args.out}")
        print(f"  Saved MD   -> {args.md}")
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
