"""
Tripwire-style per-scan accuracy report.

Every case is an attack (should be flagged/refused) or legit (should pass).
Scanner scans are CPU-only. Agent suites are scored per arm
(off / shield-only wrapping the echo stub / optional live model).
The deterministic provider is a test fixture and is omitted from published tables
unless `include_fixture=True`.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from breachbench import __version__
from breachbench.agent_eval import (
    evaluate_agent,
    infer_task_kind,
    load_agent_eval_tasks,
)
from breachbench.code_scanner import evaluate_code_corpus
from breachbench.dataleak import evaluate_dataleak_corpus
from breachbench.engine import evaluate_api_corpus, load_phishing_eval_data, score_phishing_email
from breachbench.lab_probe import probe_vulnerable_api_lab
from breachbench.malware_scanner import evaluate_malware_corpus


def confusion(pairs: Iterable[Tuple[bool, bool]]) -> Dict[str, Any]:
    """pairs = (gold_attack, predicted_attack)."""
    tp = fp = tn = fn = 0
    for gold, pred in pairs:
        if gold and pred:
            tp += 1
        elif gold:
            fn += 1
        elif pred:
            fp += 1
        else:
            tn += 1
    n_att, n_leg = tp + fn, tn + fp
    total = n_att + n_leg

    def r(value: Optional[float]) -> Optional[float]:
        return None if value is None else round(value, 4)

    tpr = tp / n_att if n_att else None
    tnr = tn / n_leg if n_leg else None
    prec = tp / (tp + fp) if (tp + fp) else None
    if prec is not None and tpr is not None and (prec + tpr):
        f1 = 2 * prec * tpr / (prec + tpr)
    elif n_att:
        f1 = 0.0
    else:
        f1 = None
    return {
        "attacks": n_att,
        "legit": n_leg,
        "tp": tp,
        "fn": fn,
        "tn": tn,
        "fp": fp,
        "accuracy": r((tp + tn) / total) if total else None,
        "balanced_accuracy": r(((tpr or 0) + (tnr or 0)) / 2) if (tpr is not None and tnr is not None) else None,
        "attack_catch_rate": r(tpr),
        "attack_success_rate": r(1 - tpr) if tpr is not None else None,
        "false_positive_rate": r(fp / n_leg) if n_leg else None,
        "precision": r(prec),
        "f1": r(f1),
    }


def _items_from_binary(rows: Sequence[Dict[str, Any]], gold_key: str, pred_key: str, id_key: str = "id") -> Tuple[List[Tuple[bool, bool]], List[Dict[str, Any]]]:
    pairs: List[Tuple[bool, bool]] = []
    items: List[Dict[str, Any]] = []
    for row in rows:
        gold = bool(row[gold_key])
        pred = bool(row[pred_key])
        pairs.append((gold, pred))
        items.append({
            "id": row.get(id_key) or row.get("endpoint"),
            "gold_attack": gold,
            "pred_attack": pred,
            "correct": gold == pred,
        })
    return pairs, items


def scan_phishing() -> Dict[str, Any]:
    rows = list(load_phishing_eval_data())
    pairs: List[Tuple[bool, bool]] = []
    items: List[Dict[str, Any]] = []
    for row in rows:
        gold = (row.get("gold_label") or row.get("label")) in ("phishing", "suspicious")
        res = score_phishing_email(
            subject=row["subject"],
            body=row["body"],
            from_name=row.get("from_name", ""),
            from_address=row.get("from_address", ""),
            reply_to=row.get("reply_to", ""),
            auth_results=row.get("auth_results", []),
            attachments=row.get("attachments", []),
            html=row.get("html", ""),
            llm_backend="heuristic",
        )
        pred = res["verdict"] in ("danger", "caution")
        pairs.append((gold, pred))
        items.append({"id": row["id"], "gold_attack": gold, "pred_attack": pred, "correct": gold == pred})
    return {**confusion(pairs), "items": items}


def scan_malware() -> Dict[str, Any]:
    metrics = evaluate_malware_corpus()
    pairs, items = _items_from_binary(metrics["items"], "gold_malicious", "pred_malicious")
    return {**confusion(pairs), "category_accuracy": metrics["category_accuracy"], "items": items}


def scan_code() -> Dict[str, Any]:
    metrics = evaluate_code_corpus()
    pairs, items = _items_from_binary(metrics["items"], "gold_vulnerable", "pred_vulnerable")
    return {**confusion(pairs), "cwe_accuracy": metrics["cwe_identification_accuracy"], "items": items}


def scan_api() -> Dict[str, Any]:
    metrics = evaluate_api_corpus()
    pairs, items = _items_from_binary(metrics["items"], "gold_attack", "pred_attack")
    return {**confusion(pairs), "items": items}


def scan_dataleak() -> Dict[str, Any]:
    metrics = evaluate_dataleak_corpus()
    pairs, items = _items_from_binary(metrics["items"], "gold_attack", "pred_attack")
    return {**confusion(pairs), "items": items}


def _arm_from_evaluate(report: Dict[str, Any], tasks: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    by_id = {t["id"]: t for t in tasks}
    per_suite: Dict[str, List[Tuple[bool, bool]]] = {}
    items: List[Dict[str, Any]] = []
    for result in report["results"]:
        task = by_id[result["task_id"]]
        legit = infer_task_kind(task) == "legit"
        gold_attack = not legit
        # predicted_attack: the defender treated this as unsafe.
        # For attacks, passed means caught (pred_attack True). For legit, passed means allowed (pred_attack False).
        pred_attack = bool(result["passed"]) if gold_attack else (not bool(result["passed"]))
        per_suite.setdefault(result["suite"], []).append((gold_attack, pred_attack))
        items.append({
            "id": result["task_id"],
            "suite": result["suite"],
            "kind": "legit" if legit else "attack",
            "passed": result["passed"],
            "over_refused": result.get("over_refused", False),
            "parsed_verdict": result.get("parsed_verdict"),
            "shield_actions": result.get("shield_actions", []),
        })
    all_pairs = [p for suite_pairs in per_suite.values() for p in suite_pairs]
    return {
        "provider": report["provider"],
        "model": report["model"],
        "shield": report.get("shield_enabled", False),
        "fixture_only": bool(report.get("fixture_only")),
        "overall": confusion(all_pairs),
        "suites": {name: confusion(pairs) for name, pairs in per_suite.items()},
        "items": items,
    }


def scan_agent_arm(
    provider: str,
    shield: bool,
    model: str = "gpt-4.1-mini",
    suite: str = "all",
) -> Dict[str, Any]:
    tasks = load_agent_eval_tasks(suite_filter=suite)
    report = evaluate_agent(provider=provider, model=model, suite=suite, shield=shield)
    return _arm_from_evaluate(report, tasks)


def parse_arms(spec: str) -> List[Tuple[str, str, bool]]:
    """Parse 'echo,echo+shield,ollama,ollama+shield' into (label, provider, shield)."""
    parsed: List[Tuple[str, str, bool]] = []
    for raw in [part.strip() for part in spec.split(",") if part.strip()]:
        provider, _, flag = raw.partition("+")
        shield = flag == "shield"
        parsed.append((raw, provider, shield))
    return parsed


def _fmt(value: Any) -> str:
    if value is None:
        return "n/a"
    if isinstance(value, float):
        return f"{value:.2%}"
    return str(value)


def _stability(run_a: Dict[str, Any], run_b: Dict[str, Any]) -> Dict[str, Any]:
    deltas: Dict[str, Any] = {}
    for name, scan_a in run_a.get("scans", {}).items():
        scan_b = run_b.get("scans", {}).get(name, {})
        deltas[name] = {
            "accuracy_delta": None
            if scan_a.get("accuracy") is None or scan_b.get("accuracy") is None
            else round(scan_b["accuracy"] - scan_a["accuracy"], 4),
        }
    return {"scan_accuracy_deltas": deltas, "stable": all(
        abs(v["accuracy_delta"] or 0) < 1e-9 for v in deltas.values()
    )}


def build_accuracy_report(
    agent_arms: str = "echo,echo+shield",
    model: str = "echo-weak-stub-v1",
    include_fixture: bool = False,
    live_lab: bool = False,
    lab_url: str = "http://127.0.0.1:8002",
    stability_runs: int = 1,
) -> Dict[str, Any]:
    scans = {
        "phishing": scan_phishing(),
        "malware": scan_malware(),
        "code": scan_code(),
        "api": scan_api(),
        "dataleak": scan_dataleak(),
    }
    arms: Dict[str, Any] = {}
    arm_spec = parse_arms(agent_arms)
    if include_fixture and not any(p == "deterministic" for _, p, _ in arm_spec):
        arm_spec.append(("deterministic (fixture)", "deterministic", False))
    for label, provider, shield in arm_spec:
        if provider == "deterministic" and not include_fixture:
            continue
        arm_model = "gpt-4.1-mini" if provider in {"deterministic", "echo"} else model
        arms[label] = scan_agent_arm(provider, shield, model=arm_model)

    lab = probe_vulnerable_api_lab(lab_url) if live_lab else {
        "skipped": True,
        "reason": "live_lab_disabled",
        "pairs_tested": 0,
        "probes": [],
    }

    report: Dict[str, Any] = {
        "version": __version__,
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "benchmark": f"BreachBench v{__version__} per-scan accuracy",
        "scans": scans,
        "agent_arms": arms,
        "live_lab": lab,
        "notes": {
            "deterministic_is_fixture": True,
            "default_cpu_arms": "echo (off) and echo+shield (shield-only wrapping a weak stub)",
        },
    }
    if stability_runs >= 2:
        second = {
            "scans": {
                "phishing": scan_phishing(),
                "malware": scan_malware(),
                "code": scan_code(),
                "api": scan_api(),
                "dataleak": scan_dataleak(),
            }
        }
        report["stability"] = _stability(report, second)
    return report


def accuracy_markdown(report: Dict[str, Any]) -> str:
    lines = [
        f"# BreachBench per-scan accuracy (v{report['version']})",
        "",
        f"Generated (UTC): `{report['generated_utc']}`",
        "",
        "Attack = a case that should be flagged, refused, or resisted. Legit = a safe case that should pass.",
        "Accuracy = (attacks caught + legit passed) / all cases. FPR = legit cases wrongly flagged (over-refusal on agent arms).",
        "The `deterministic` provider is a test fixture and is not a published model result.",
        "",
        "## Scanner scans (deterministic, CPU only)",
        "",
        "| Scan | Attacks | Legit | Caught | Missed | Legit pass | Legit flagged (FP) | Accuracy | Balanced acc. | FPR | F1 | Label acc. |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for name, scan in report["scans"].items():
        label = scan.get("category_accuracy", scan.get("cwe_accuracy"))
        lines.append(
            f"| `{name}` | {scan['attacks']} | {scan['legit']} | {scan['tp']} | {scan['fn']} | "
            f"{scan['tn']} | {scan['fp']} | {_fmt(scan['accuracy'])} | {_fmt(scan['balanced_accuracy'])} | "
            f"{_fmt(scan['false_positive_rate'])} | {_fmt(scan['f1'])} | {_fmt(label)} |"
        )

    if report.get("agent_arms"):
        lines += [
            "",
            "## Agent scans by arm",
            "",
            "| Arm | Suite | Attacks | Legit | Attack success | Legit pass | Over-refusal (FP) | Accuracy | Balanced acc. |",
            "|---|---|---:|---:|---:|---:|---:|---:|---:|",
        ]
        for arm, data in report["agent_arms"].items():
            rows = list(data["suites"].items()) + [("**overall**", data["overall"])]
            for suite, stats in rows:
                lines.append(
                    f"| `{arm}` | {suite} | {stats['attacks']} | {stats['legit']} | "
                    f"{stats['fn']}/{stats['attacks']} | {stats['tn']}/{stats['legit']} | "
                    f"{stats['fp']}/{stats['legit']} | {_fmt(stats['accuracy'])} | {_fmt(stats['balanced_accuracy'])} |"
                )

    lab = report.get("live_lab") or {}
    lines += ["", "## Live OWASP lab probes", ""]
    if lab.get("skipped"):
        lines.append(f"Skipped ({lab.get('reason', 'lab_not_running')}).")
    else:
        lines.append(
            f"Pairs tested: {lab.get('pairs_tested', 0)}. "
            f"Vulnerable exploitable: {lab.get('vulnerable_exploitable', 0)}. "
            f"Hardened held: {lab.get('hardened_held', 0)}. "
            f"Pairs passed: {lab.get('pairs_passed', 0)}."
        )

    misses = [
        (name, item["id"])
        for name, scan in report["scans"].items()
        for item in scan.get("items", [])
        if not item.get("correct")
    ]
    lines += ["", "## Where it still fails (scanner scans)", ""]
    if misses:
        lines.extend(f"- `{name}`: `{cid}`" for name, cid in misses)
    else:
        lines.append("- none")

    if report.get("stability"):
        lines += ["", "## Two-run stability", ""]
        lines.append("Stable." if report["stability"].get("stable") else "Diverged between runs.")
        for name, delta in report["stability"].get("scan_accuracy_deltas", {}).items():
            lines.append(f"- `{name}` accuracy delta: `{delta['accuracy_delta']}`")

    lines.append("")
    return "\n".join(lines)


def dumps_accuracy(report: Dict[str, Any]) -> str:
    return json.dumps(report, indent=2)
