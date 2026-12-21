"""PatchProof Core Orchestrator: AST Blast Radius + Contract Drift + Security + Merge Proof."""

from __future__ import annotations

import hashlib
import json
import time

from patchproof.ast_graph import (
    build_reverse_call_graph,
    compute_blast_radius,
    extract_symbols_from_files,
)
from patchproof.diff_engine import detect_contract_drifts, find_changed_symbols
from patchproof.models import (
    AnalysisReport,
    ContractDrift,
    MergeProof,
    PolicyConfig,
    RiskBreakdown,
    SecurityFinding,
    SymbolInfo,
    TestImpact,
    Verdict,
)
from patchproof.security_rules import scan_changed_files_security


SEVERITY_WEIGHTS: dict[str, int] = {
    "CRITICAL": 35,
    "HIGH": 22,
    "MEDIUM": 10,
    "LOW": 4,
    "INFO": 0,
}


def _compute_test_impact(
    head_symbols: dict[str, SymbolInfo],
    changed_head_ids: list[str],
    nodes_ids: set[str],
) -> TestImpact:
    non_test_changed = [
        sid for sid in changed_head_ids if sid in head_symbols and not head_symbols[sid].is_test
    ]
    test_symbols_in_blast = [
        head_symbols[sid]
        for sid in nodes_ids
        if sid in head_symbols and head_symbols[sid].is_test
    ]
    test_called_names = {
        call for tsym in test_symbols_in_blast for call in tsym.calls
    }
    covered: list[str] = []
    uncovered: list[str] = []
    for sid in non_test_changed:
        sym = head_symbols[sid]
        if sym.name in test_called_names:
            covered.append(sid)
        else:
            uncovered.append(sid)

    test_files = sorted({tsym.file for tsym in test_symbols_in_blast})
    ratio = (len(covered) / len(non_test_changed)) if non_test_changed else 1.0
    pytest_cmd = f"pytest {' '.join(test_files)}" if test_files else "pytest"
    return TestImpact(
        changed_symbols=non_test_changed,
        covered_symbols=covered,
        uncovered_symbols=uncovered,
        recommended_test_files=test_files,
        recommended_pytest_cmd=pytest_cmd,
        coverage_ratio=round(ratio, 3),
    )


def _compute_risk(
    drifts: list[ContractDrift],
    findings: list[SecurityFinding],
    blast_radius_count: int,
    max_blast_depth: int,
    test_impact: TestImpact,
    policy: PolicyConfig,
) -> tuple[RiskBreakdown, Verdict]:
    drift_score = min(
        50,
        sum(SEVERITY_WEIGHTS[d.severity] + min(10, len(d.impacted_callers) * 3) for d in drifts),
    )
    sec_score = min(60, sum(SEVERITY_WEIGHTS[f.severity] for f in findings))
    blast_score = min(25, blast_radius_count * 4 + max_blast_depth * 3)
    test_gap_score = min(20, len(test_impact.uncovered_symbols) * 7)
    total = min(100, drift_score + sec_score + blast_score + test_gap_score)

    has_crit_sec = any(f.severity == "CRITICAL" for f in findings)
    has_breaking_with_callers = any(
        d.severity == "CRITICAL" and len(d.impacted_callers) > 0 for d in drifts
    )

    if total >= policy.block_threshold or (
        policy.block_on_critical_security and has_crit_sec
    ) or (
        policy.block_on_breaking_contract_with_callers and has_breaking_with_callers
    ):
        verdict: Verdict = "BLOCK"
    elif total >= policy.review_threshold:
        verdict = "REVIEW_REQUIRED"
    else:
        verdict = "APPROVE"

    breakdown = RiskBreakdown(
        contract_drift_score=drift_score,
        security_score=sec_score,
        blast_radius_score=blast_score,
        test_gap_score=test_gap_score,
        total_score=total,
    )
    return breakdown, verdict


def _render_pr_comment(
    pr_title: str,
    verdict: Verdict,
    risk: RiskBreakdown,
    blast_count: int,
    max_depth: int,
    drifts: list[ContractDrift],
    findings: list[SecurityFinding],
    test_impact: TestImpact,
    sha256_digest: str,
    latency_ms: float,
) -> str:
    badge = {
        "APPROVE": "APPROVE - Safe to Merge",
        "REVIEW_REQUIRED": "REVIEW REQUIRED - Targeted Audit Needed",
        "BLOCK": "BLOCK - Policy Gate Failed",
    }[verdict]
    bt = chr(96)
    lines = [
        f"## PatchProof Merge Verification: {badge}",
        f"**Pull Request:** {pr_title}",
        f"**Risk Score:** {risk.total_score}/100 | **Blast Radius:** {blast_count} downstream symbols (max depth {max_depth}) | **Latency:** {latency_ms:.2f} ms",
        f"**Merge Proof SHA-256:** {bt}{sha256_digest[:16]}...{bt}",
        "",
        "### Risk Breakdown",
        f"- Contract Drift: {risk.contract_drift_score}",
        f"- Security & Reliability: {risk.security_score}",
        f"- Blast Radius: {risk.blast_radius_score}",
        f"- Uncovered Changed Symbols: {risk.test_gap_score}",
    ]
    if drifts:
        lines.append("")
        lines.append("### Breaking Contract Drifts")
        for d in drifts:
            lines.append(
                f"- [{d.severity}] {bt}{d.symbol}{bt} ({d.drift_type}): {bt}{d.before}{bt} -> {bt}{d.after}{bt} (impacted callers: {len(d.impacted_callers)})"
            )
    if findings:
        lines.append("")
        lines.append("### Security & Reliability Findings")
        for f in findings:
            lines.append(
                f"- [{f.severity}] {bt}{f.rule_id}{bt} ({f.cwe}) in {bt}{f.file}:{f.lineno}{bt} - {f.title}"
            )
    lines.append("")
    lines.append("### Recommended Minimal Test Command")
    lines.append(f"{bt}{test_impact.recommended_pytest_cmd}{bt} (symbol coverage: {int(test_impact.coverage_ratio * 100)}%)")
    return "\n".join(lines)


def analyze_pr(
    base_files: dict[str, str],
    head_files: dict[str, str],
    pr_title: str = "Pull Request",
    policy: PolicyConfig | None = None,
) -> AnalysisReport:
    """Run full deterministic PatchProof analysis on base vs head Python files."""
    t0 = time.perf_counter()
    active_policy = policy or PolicyConfig()

    base_symbols = extract_symbols_from_files(base_files)
    head_symbols = extract_symbols_from_files(head_files)

    changed_files, changed_head_ids, removed_base_ids = find_changed_symbols(
        base_files, head_files, base_symbols, head_symbols
    )

    nodes, edges, blast_count, max_depth, direct_callers_head = compute_blast_radius(
        head_symbols, changed_head_ids
    )
    base_reverse_adj, _ = build_reverse_call_graph(base_symbols)
    direct_callers_base = {
        sid: [c for c in sorted(base_reverse_adj.get(sid, set())) if c in base_symbols and not base_symbols[c].is_test]
        for sid in removed_base_ids
    }

    drifts = detect_contract_drifts(
        base_symbols=base_symbols,
        head_symbols=head_symbols,
        removed_base_ids=removed_base_ids,
        direct_callers_head=direct_callers_head,
        direct_callers_base=direct_callers_base,
    )

    findings = scan_changed_files_security(base_files, head_files, changed_files)
    test_impact = _compute_test_impact(
        head_symbols=head_symbols,
        changed_head_ids=changed_head_ids,
        nodes_ids={n.id for n in nodes},
    )

    risk_breakdown, verdict = _compute_risk(
        drifts=drifts,
        findings=findings,
        blast_radius_count=blast_count,
        max_blast_depth=max_depth,
        test_impact=test_impact,
        policy=active_policy,
    )

    canonical_payload = {
        "pr_title": pr_title,
        "verdict": verdict,
        "risk_score": risk_breakdown.total_score,
        "changed_files": changed_files,
        "changed_symbols": changed_head_ids,
        "drifts": [d.model_dump() for d in drifts],
        "findings": [f.model_dump() for f in findings],
        "policy": active_policy.model_dump(),
    }
    digest = hashlib.sha256(
        json.dumps(canonical_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    proof = MergeProof(
        sha256_digest=digest,
        verdict=verdict,
        risk_score=risk_breakdown.total_score,
        files_analyzed=len(head_files),
        changed_files=changed_files,
        policy_block_threshold=active_policy.block_threshold,
        policy_review_threshold=active_policy.review_threshold,
    )

    comment = _render_pr_comment(
        pr_title=pr_title,
        verdict=verdict,
        risk=risk_breakdown,
        blast_count=blast_count,
        max_depth=max_depth,
        drifts=drifts,
        findings=findings,
        test_impact=test_impact,
        sha256_digest=digest,
        latency_ms=latency_ms,
    )

    return AnalysisReport(
        pr_title=pr_title,
        verdict=verdict,
        risk_score=risk_breakdown.total_score,
        risk_breakdown=risk_breakdown,
        latency_ms=latency_ms,
        files_analyzed=len(head_files),
        changed_files=changed_files,
        changed_symbols=changed_head_ids,
        blast_radius_count=blast_count,
        max_blast_depth=max_depth,
        nodes=nodes,
        edges=edges,
        contract_drifts=drifts,
        security_findings=findings,
        test_impact=test_impact,
        merge_proof=proof,
        pr_comment_markdown=comment,
    )
