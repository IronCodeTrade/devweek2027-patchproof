"""Pydantic data models for PatchProof analysis, graphs, findings, and merge proofs."""

from __future__ import annotations

from typing import Literal
from pydantic import BaseModel, Field


Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
Verdict = Literal["APPROVE", "REVIEW_REQUIRED", "BLOCK"]


class SymbolInfo(BaseModel):
    id: str
    name: str
    qualified_name: str
    file: str
    kind: Literal["function", "async_function", "class", "method"]
    lineno: int
    end_lineno: int
    params: list[str] = Field(default_factory=list)
    required_params: list[str] = Field(default_factory=list)
    defaults_count: int = 0
    return_annotation: str | None = None
    is_public: bool = True
    is_test: bool = False
    calls: list[str] = Field(default_factory=list)


class GraphNode(BaseModel):
    id: str
    label: str
    file: str
    kind: str
    role: Literal["changed", "direct_caller", "transitive_caller", "test", "unchanged"]
    hop: int = 0
    risk: Severity = "INFO"


class GraphEdge(BaseModel):
    source: str
    target: str
    kind: Literal["calls", "tests"] = "calls"


class ContractDrift(BaseModel):
    symbol: str
    file: str
    lineno: int
    drift_type: str
    severity: Severity
    before: str
    after: str
    impacted_callers: list[str] = Field(default_factory=list)
    remediation: str


class SecurityFinding(BaseModel):
    rule_id: str
    title: str
    severity: Severity
    cwe: str
    file: str
    lineno: int
    snippet: str
    remediation: str


class TestImpact(BaseModel):
    changed_symbols: list[str] = Field(default_factory=list)
    covered_symbols: list[str] = Field(default_factory=list)
    uncovered_symbols: list[str] = Field(default_factory=list)
    recommended_test_files: list[str] = Field(default_factory=list)
    recommended_pytest_cmd: str = "pytest"
    coverage_ratio: float = 1.0


class RiskBreakdown(BaseModel):
    contract_drift_score: int = 0
    security_score: int = 0
    blast_radius_score: int = 0
    test_gap_score: int = 0
    total_score: int = 0


class MergeProof(BaseModel):
    proof_version: str = "1.0"
    engine_version: str = "1.0.0"
    sha256_digest: str
    verdict: Verdict
    risk_score: int
    files_analyzed: int
    changed_files: list[str]
    policy_block_threshold: int
    policy_review_threshold: int


class AnalysisReport(BaseModel):
    pr_title: str
    verdict: Verdict
    risk_score: int
    risk_breakdown: RiskBreakdown
    latency_ms: float
    files_analyzed: int
    changed_files: list[str]
    changed_symbols: list[str]
    blast_radius_count: int
    max_blast_depth: int
    nodes: list[GraphNode]
    edges: list[GraphEdge]
    contract_drifts: list[ContractDrift]
    security_findings: list[SecurityFinding]
    test_impact: TestImpact
    merge_proof: MergeProof
    pr_comment_markdown: str


class PolicyConfig(BaseModel):
    block_threshold: int = Field(default=60, ge=10, le=100)
    review_threshold: int = Field(default=25, ge=5, le=95)
    block_on_critical_security: bool = True
    block_on_breaking_contract_with_callers: bool = True


class CustomAnalyzeRequest(BaseModel):
    pr_title: str = "Custom Pull Request"
    base_files: dict[str, str]
    head_files: dict[str, str]
    policy: PolicyConfig = Field(default_factory=PolicyConfig)
