"""PatchProof Command-Line Interface for local verification and CI/CD merge gates."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from patchproof.analyzer import analyze_pr
from patchproof.benchmark import run_benchmark
from patchproof.scenarios import SCENARIOS_BY_ID


def _load_python_dir(directory: Path) -> dict[str, str]:
    files: dict[str, str] = {}
    for path in sorted(directory.rglob("*.py")):
        rel = path.relative_to(directory).as_posix()
        files[rel] = path.read_text(encoding="utf-8", errors="ignore")
    return files


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="patchproof",
        description="PatchProof — Deterministic Pre-Merge Blast-Radius & Policy Verification Engine",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_sc = sub.add_parser("scenario", help="Analyze a built-in benchmark PR scenario")
    p_sc.add_argument("scenario_id", choices=sorted(SCENARIOS_BY_ID.keys()))
    p_sc.add_argument("--json", action="store_true", help="Output full JSON report")

    p_dir = sub.add_parser("compare", help="Compare two Python directories (base vs head)")
    p_dir.add_argument("base_dir", type=Path)
    p_dir.add_argument("head_dir", type=Path)
    p_dir.add_argument("--title", default="Directory Comparison PR")
    p_dir.add_argument("--json", action="store_true")

    p_bm = sub.add_parser("benchmark", help="Run the reproducible benchmark suite")
    p_bm.add_argument("--iterations", type=int, default=5)

    p_srv = sub.add_parser("serve", help="Start the PatchProof web dashboard & API")
    p_srv.add_argument("--host", default="0.0.0.0")
    p_srv.add_argument("--port", type=int, default=8000)

    args = parser.parse_args(argv)

    if args.command == "scenario":
        sc = SCENARIOS_BY_ID[args.scenario_id]
        report = analyze_pr(sc.base_files, sc.head_files, pr_title=sc.title)
        if args.json:
            print(report.model_dump_json(indent=2))
        else:
            print(report.pr_comment_markdown)
        return 2 if report.verdict == "BLOCK" else 0

    if args.command == "compare":
        base_files = _load_python_dir(args.base_dir)
        head_files = _load_python_dir(args.head_dir)
        report = analyze_pr(base_files, head_files, pr_title=args.title)
        if args.json:
            print(report.model_dump_json(indent=2))
        else:
            print(report.pr_comment_markdown)
        return 2 if report.verdict == "BLOCK" else 0

    if args.command == "benchmark":
        results = run_benchmark(iterations=args.iterations)
        print(json.dumps(results, indent=2))
        return 0

    if args.command == "serve":
        import uvicorn

        uvicorn.run("patchproof.server:app", host=args.host, port=args.port, reload=False)
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
