"""Reproducible Benchmark Harness measuring Precision, Recall, F1, Blast-Radius Accuracy & Latency."""

from __future__ import annotations

import statistics
import time
from typing import Any

from patchproof.analyzer import analyze_pr
from patchproof.scenarios import SCENARIOS


def _generate_synthetic_monorepo(num_files: int = 40) -> tuple[dict[str, str], dict[str, str]]:
    """Generate a real 40-file Python dependency graph to stress-test AST & BFS latency."""
    base_files: dict[str, str] = {}
    base_files["core/ledger.py"] = (
        "def post_entry(account_id: str, amount: int, currency: str = 'USD') -> dict:\n"
        "    return {'account': account_id, 'amount': amount, 'currency': currency}\n"
    )
    for i in range(1, num_files):
        prev_mod = "core.ledger" if i == 1 else f"modules.svc_{i - 1}"
        prev_fn = "post_entry" if i == 1 else f"handle_{i - 1}"
        base_files[f"modules/svc_{i}.py"] = (
            f"from {prev_mod} import {prev_fn}\n\n"
            f"def handle_{i}(account_id: str, amount: int) -> dict:\n"
            f"    return {prev_fn}(account_id, amount)\n"
        )
    head_files = dict(base_files)
    head_files["core/ledger.py"] = (
        "def post_entry(account_id: str, amount: int, ledger_id: str) -> dict:\n"
        "    return {'account': account_id, 'amount': amount, 'ledger_id': ledger_id}\n"
    )
    return base_files, head_files


def run_benchmark(iterations: int = 5) -> dict[str, Any]:
    """Run all 5 benchmark PR scenarios + 40-file monorepo stress test and return real measured metrics."""
    scenario_results: list[dict[str, Any]] = []
    latencies: list[float] = []

    tp = fp = fn = tn = 0
    verdict_exact = 0
    blast_accurate = 0

    for sc in SCENARIOS:
        run_times: list[float] = []
        report = None
        for _ in range(iterations):
            t0 = time.perf_counter()
            report = analyze_pr(sc.base_files, sc.head_files, pr_title=sc.title)
            run_times.append((time.perf_counter() - t0) * 1000.0)
        assert report is not None
        median_ms = round(statistics.median(run_times), 2)
        latencies.extend(run_times)

        is_exact = report.verdict == sc.expected_verdict
        if is_exact:
            verdict_exact += 1
        if report.blast_radius_count >= sc.expected_min_blast:
            blast_accurate += 1

        # Binary risky-PR classification (APPROVE = negative, REVIEW_REQUIRED/BLOCK = positive)
        expected_risky = sc.expected_verdict != "APPROVE"
        predicted_risky = report.verdict != "APPROVE"
        if expected_risky and predicted_risky:
            tp += 1
        elif not expected_risky and predicted_risky:
            fp += 1
        elif expected_risky and not predicted_risky:
            fn += 1
        else:
            tn += 1

        scenario_results.append(
            {
                "id": sc.id,
                "title": sc.title,
                "category": sc.category,
                "expected_verdict": sc.expected_verdict,
                "actual_verdict": report.verdict,
                "exact_match": is_exact,
                "risk_score": report.risk_score,
                "drifts_found": len(report.contract_drifts),
                "security_found": len(report.security_findings),
                "blast_radius": report.blast_radius_count,
                "max_depth": report.max_blast_depth,
                "median_latency_ms": median_ms,
                "proof_prefix": report.merge_proof.sha256_digest[:12],
            }
        )

    precision = round(tp / (tp + fp), 4) if (tp + fp) else 1.0
    recall = round(tp / (tp + fn), 4) if (tp + fn) else 1.0
    f1 = round((2 * precision * recall) / (precision + recall), 4) if (precision + recall) else 0.0

    # 40-file monorepo stress test
    mono_base, mono_head = _generate_synthetic_monorepo(40)
    mono_times: list[float] = []
    mono_report = None
    for _ in range(3):
        t0 = time.perf_counter()
        mono_report = analyze_pr(mono_base, mono_head, pr_title="40-file Monorepo Stress Test")
        mono_times.append((time.perf_counter() - t0) * 1000.0)
    assert mono_report is not None

    sorted_lat = sorted(latencies)
    p50_ms = round(statistics.median(sorted_lat), 2)
    p95_idx = min(len(sorted_lat) - 1, int(len(sorted_lat) * 0.95))
    p95_ms = round(sorted_lat[p95_idx], 2)

    return {
        "scenarios_total": len(SCENARIOS),
        "verdict_exact_matches": verdict_exact,
        "verdict_accuracy": round(verdict_exact / len(SCENARIOS), 4),
        "blast_radius_accuracy": round(blast_accurate / len(SCENARIOS), 4),
        "precision": precision,
        "recall": recall,
        "f1_score": f1,
        "p50_latency_ms": p50_ms,
        "p95_latency_ms": p95_ms,
        "monorepo_stress_test": {
            "files_analyzed": mono_report.files_analyzed,
            "blast_radius_count": mono_report.blast_radius_count,
            "max_blast_depth": mono_report.max_blast_depth,
            "contract_drifts": len(mono_report.contract_drifts),
            "verdict": mono_report.verdict,
            "median_latency_ms": round(statistics.median(mono_times), 2),
        },
        "scenarios": scenario_results,
    }
