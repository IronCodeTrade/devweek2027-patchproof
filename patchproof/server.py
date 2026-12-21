"""FastAPI REST API & Web Dashboard for PatchProof."""

from __future__ import annotations

from pathlib import Path
from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse

from patchproof import __version__
from patchproof.analyzer import analyze_pr
from patchproof.benchmark import run_benchmark
from patchproof.models import AnalysisReport, CustomAnalyzeRequest, PolicyConfig
from patchproof.scenarios import SCENARIOS, SCENARIOS_BY_ID

STATIC_DIR = Path(__file__).parent / "static"

app = FastAPI(
    title="PatchProof — Pre-Merge Blast-Radius & Policy Verification Engine",
    version=__version__,
)


@app.get("/", response_class=HTMLResponse)
def index() -> HTMLResponse:
    html_path = STATIC_DIR / "index.html"
    return HTMLResponse(content=html_path.read_text(encoding="utf-8"))


@app.get("/api/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "patchproof", "version": __version__}


@app.get("/api/scenarios")
def list_scenarios() -> list[dict[str, object]]:
    return [
        {
            "id": s.id,
            "title": s.title,
            "category": s.category,
            "description": s.description,
            "expected_verdict": s.expected_verdict,
            "file_count": len(s.head_files),
        }
        for s in SCENARIOS
    ]


@app.get("/api/scenarios/{scenario_id}/files")
def get_scenario_files(scenario_id: str) -> dict[str, object]:
    sc = SCENARIOS_BY_ID.get(scenario_id)
    if not sc:
        raise HTTPException(status_code=404, detail="Scenario not found")
    return {
        "id": sc.id,
        "title": sc.title,
        "base_files": sc.base_files,
        "head_files": sc.head_files,
    }


@app.post("/api/analyze/scenario/{scenario_id}", response_model=AnalysisReport)
def analyze_scenario(scenario_id: str, policy: PolicyConfig | None = None) -> AnalysisReport:
    sc = SCENARIOS_BY_ID.get(scenario_id)
    if not sc:
        raise HTTPException(status_code=404, detail="Scenario not found")
    return analyze_pr(sc.base_files, sc.head_files, pr_title=sc.title, policy=policy)


@app.post("/api/analyze/custom", response_model=AnalysisReport)
def analyze_custom(payload: CustomAnalyzeRequest) -> AnalysisReport:
    return analyze_pr(
        base_files=payload.base_files,
        head_files=payload.head_files,
        pr_title=payload.pr_title,
        policy=payload.policy,
    )


@app.get("/api/benchmark")
def get_benchmark(iterations: int = 5) -> dict[str, object]:
    bounded = max(1, min(20, iterations))
    return run_benchmark(iterations=bounded)
