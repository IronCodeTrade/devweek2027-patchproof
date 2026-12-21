"""Comprehensive pytest suite for PatchProof engine, security rules, CLI, API, and benchmark."""

from __future__ import annotations

import json
from pathlib import Path
from fastapi.testclient import TestClient

from patchproof.analyzer import analyze_pr
from patchproof.ast_graph import compute_blast_radius, extract_symbols_from_files
from patchproof.benchmark import run_benchmark
from patchproof.cli import main as cli_main
from patchproof.models import PolicyConfig
from patchproof.scenarios import SCENARIOS, SCENARIOS_BY_ID
from patchproof.security_rules import scan_file_security
from patchproof.server import app

client = TestClient(app)


def test_ast_symbol_extraction_functions_classes_methods():
    files = {
        "pkg/mod.py": (
            "async def fetch_data(url: str, timeout: int = 5) -> dict:\n"
            "    return {}\n\n"
            "class Client:\n"
            "    def run(self, x: int) -> int:\n"
            "        return fetch_data('https://x')\n"
        )
    }
    syms = extract_symbols_from_files(files)
    assert "pkg/mod.py::fetch_data" in syms
    assert syms["pkg/mod.py::fetch_data"].kind == "async_function"
    assert syms["pkg/mod.py::fetch_data"].required_params == ["url"]
    assert syms["pkg/mod.py::fetch_data"].return_annotation == "dict"
    assert "pkg/mod.py::Client.run" in syms
    assert "fetch_data" in syms["pkg/mod.py::Client.run"].calls


def test_transitive_blast_radius_bfs_depth():
    files = {
        "a.py": "def leaf(x: int) -> int:\n    return x + 1\n",
        "b.py": "from a import leaf\ndef mid(x: int) -> int:\n    return leaf(x)\n",
        "c.py": "from b import mid\ndef top(x: int) -> int:\n    return mid(x)\n",
        "tests/test_a.py": "from a import leaf\ndef test_leaf():\n    assert leaf(1) == 2\n",
    }
    syms = extract_symbols_from_files(files)
    nodes, edges, blast_count, max_depth, direct = compute_blast_radius(syms, ["a.py::leaf"])
    assert blast_count == 2
    assert max_depth == 2
    assert direct["a.py::leaf"] == ["b.py::mid"]
    roles = {n.id: n.role for n in nodes}
    assert roles["a.py::leaf"] == "changed"
    assert roles["b.py::mid"] == "direct_caller"
    assert roles["c.py::top"] == "transitive_caller"
    assert roles["tests/test_a.py::test_leaf"] == "test"
    assert len(edges) >= 3


def test_safe_refactor_scenario_approves():
    sc = SCENARIOS_BY_ID["safe-refactor"]
    report = analyze_pr(sc.base_files, sc.head_files, pr_title=sc.title)
    assert report.verdict == "APPROVE"
    assert len(report.contract_drifts) == 0
    assert len(report.security_findings) == 0
    assert report.test_impact.coverage_ratio == 1.0


def test_breaking_contract_drift_blocks_and_lists_callers():
    sc = SCENARIOS_BY_ID["breaking-contract-drift"]
    report = analyze_pr(sc.base_files, sc.head_files, pr_title=sc.title)
    assert report.verdict == "BLOCK"
    drift_types = {d.drift_type for d in report.contract_drifts}
    assert "REMOVED_PARAMETER" in drift_types
    assert "NEW_REQUIRED_PARAMETER" in drift_types
    assert "RETURN_TYPE_CHANGED" in drift_types
    assert report.blast_radius_count >= 3


def test_secret_and_sqli_scenario_blocks():
    sc = SCENARIOS_BY_ID["secret-and-sqli"]
    report = analyze_pr(sc.base_files, sc.head_files, pr_title=sc.title)
    assert report.verdict == "BLOCK"
    rule_ids = {f.rule_id for f in report.security_findings}
    assert {"PP-SEC-01", "PP-SEC-05", "PP-SEC-08"}.issubset(rule_ids)


def test_deep_transitive_blast_requires_review():
    sc = SCENARIOS_BY_ID["deep-transitive-blast"]
    report = analyze_pr(sc.base_files, sc.head_files, pr_title=sc.title)
    assert report.verdict == "REVIEW_REQUIRED"
    assert report.blast_radius_count >= 4
    assert report.max_blast_depth >= 3
    assert len(report.test_impact.uncovered_symbols) >= 1


def test_ai_hallucinated_rce_blocks():
    sc = SCENARIOS_BY_ID["ai-hallucinated-rce"]
    report = analyze_pr(sc.base_files, sc.head_files, pr_title=sc.title)
    assert report.verdict == "BLOCK"
    rule_ids = {f.rule_id for f in report.security_findings}
    assert {"PP-SEC-02", "PP-SEC-03", "PP-SEC-06", "PP-REL-10"}.issubset(rule_ids)


def test_all_12_security_and_reliability_rules():
    bad_code = (
        "import os, subprocess, pickle, yaml, hashlib, requests\n"
        "TOKEN = 'sk_live_1234567890abcdef1234'\n"
        "def bad(items=[], q='x'):\n"
        "    eval('1+1')\n"
        "    subprocess.run('ls', shell=True)\n"
        "    os.system('whoami')\n"
        "    cursor.execute(f'SELECT * FROM users WHERE id = {q}')\n"
        "    pickle.loads(b'abc')\n"
        "    yaml.load('a: 1')\n"
        "    requests.get('https://example.com', verify=False)\n"
        "    hashlib.md5(b'abc')\n"
        "    print('debug')\n"
        "    try:\n"
        "        return items\n"
        "    except:\n"
        "        return []\n"
    )
    findings = scan_file_security("app/bad.py", bad_code)
    found_ids = {f.rule_id for f in findings}
    expected = {
        "PP-SEC-01", "PP-SEC-02", "PP-SEC-03", "PP-SEC-04",
        "PP-SEC-05", "PP-SEC-06", "PP-SEC-07", "PP-SEC-08",
        "PP-SEC-09", "PP-REL-10", "PP-REL-11", "PP-REL-12",
    }
    assert expected == found_ids


def test_removed_public_symbol_and_async_flip_detected():
    base = {
        "svc.py": "def helper(x: int) -> int:\n    return x\n\ndef legacy():\n    return 1\n",
        "caller.py": "from svc import helper, legacy\ndef run():\n    return helper(1) + legacy()\n",
    }
    head = {
        "svc.py": "async def helper(x: int) -> int:\n    return x\n",
        "caller.py": base["caller.py"],
    }
    report = analyze_pr(base, head, pr_title="Async flip & removal")
    types = {d.drift_type for d in report.contract_drifts}
    assert "REMOVED_PUBLIC_SYMBOL" in types
    assert "ASYNC_SYNC_FLIP" in types
    assert report.verdict == "BLOCK"


def test_merge_proof_sha256_is_deterministic():
    sc = SCENARIOS_BY_ID["breaking-contract-drift"]
    r1 = analyze_pr(sc.base_files, sc.head_files, pr_title=sc.title)
    r2 = analyze_pr(sc.base_files, sc.head_files, pr_title=sc.title)
    assert r1.merge_proof.sha256_digest == r2.merge_proof.sha256_digest
    assert len(r1.merge_proof.sha256_digest) == 64


def test_custom_policy_thresholds_change_verdict():
    sc = SCENARIOS_BY_ID["deep-transitive-blast"]
    strict = PolicyConfig(block_threshold=20, review_threshold=10)
    report = analyze_pr(sc.base_files, sc.head_files, pr_title=sc.title, policy=strict)
    assert report.verdict == "BLOCK"


def test_benchmark_suite_achieves_perfect_accuracy():
    bm = run_benchmark(iterations=2)
    assert bm["scenarios_total"] == len(SCENARIOS)
    assert bm["verdict_accuracy"] == 1.0
    assert bm["precision"] == 1.0
    assert bm["recall"] == 1.0
    assert bm["f1_score"] == 1.0
    assert bm["monorepo_stress_test"]["files_analyzed"] == 40
    assert bm["monorepo_stress_test"]["max_blast_depth"] == 39


def test_cli_scenario_and_benchmark_and_compare(tmp_path: Path, capsys):
    rc_ok = cli_main(["scenario", "safe-refactor"])
    assert rc_ok == 0
    out_ok = capsys.readouterr().out
    assert "APPROVE" in out_ok

    rc_blk = cli_main(["scenario", "breaking-contract-drift", "--json"])
    assert rc_blk == 2
    parsed = json.loads(capsys.readouterr().out)
    assert parsed["verdict"] == "BLOCK"

    rc_bm = cli_main(["benchmark", "--iterations", "1"])
    assert rc_bm == 0
    bm_out = json.loads(capsys.readouterr().out)
    assert bm_out["f1_score"] == 1.0

    bdir = tmp_path / "base"
    hdir = tmp_path / "head"
    bdir.mkdir()
    hdir.mkdir()
    (bdir / "m.py").write_text("def f(a: int) -> int:\n    return a\n", encoding="utf-8")
    (hdir / "m.py").write_text("def f(a: int) -> int:\n    return a * 2\n", encoding="utf-8")
    rc_cmp = cli_main(["compare", str(bdir), str(hdir)])
    assert rc_cmp == 0


def test_fastapi_endpoints():
    assert client.get("/api/health").status_code == 200
    assert client.get("/").status_code == 200
    sc_list = client.get("/api/scenarios").json()
    assert len(sc_list) == 5

    r = client.post("/api/analyze/scenario/secret-and-sqli")
    assert r.status_code == 200
    assert r.json()["verdict"] == "BLOCK"

    r_404 = client.post("/api/analyze/scenario/does-not-exist")
    assert r_404.status_code == 404

    r_custom = client.post(
        "/api/analyze/custom",
        json={
            "pr_title": "API Custom Test",
            "base_files": {"a.py": "def f(x: int) -> int:\n    return x\n"},
            "head_files": {"a.py": "def f(x: int) -> int:\n    return x + 1\n"},
        },
    )
    assert r_custom.status_code == 200
    assert r_custom.json()["verdict"] == "APPROVE"

    r_bm = client.get("/api/benchmark?iterations=1")
    assert r_bm.status_code == 200
    assert r_bm.json()["verdict_accuracy"] == 1.0
