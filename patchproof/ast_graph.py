"""Python AST Symbol Extractor and Cross-File Call-Graph Blast-Radius Engine."""

from __future__ import annotations

import ast
from collections import deque
from patchproof.models import GraphEdge, GraphNode, SymbolInfo


def _is_test_file(filepath: str) -> bool:
    parts = filepath.replace("\\", "/").split("/")
    filename = parts[-1]
    return filename.startswith("test_") or filename.endswith("_test.py") or "tests" in parts


def _unparse_safe(node: ast.AST | None) -> str | None:
    if node is None:
        return None
    try:
        return ast.unparse(node)
    except Exception:
        return None


def _extract_calls(func_node: ast.AST) -> list[str]:
    calls: list[str] = []
    for child in ast.walk(func_node):
        if isinstance(child, ast.Call):
            if isinstance(child.func, ast.Name):
                calls.append(child.func.id)
            elif isinstance(child.func, ast.Attribute):
                calls.append(child.func.attr)
    return sorted(set(calls))


def _extract_params(args: ast.arguments) -> tuple[list[str], list[str], int]:
    posonly = [a.arg for a in args.posonlyargs]
    normal = [a.arg for a in args.args]
    all_pos = posonly + normal
    filtered_pos = [p for p in all_pos if p not in ("self", "cls")]
    defaults_count = len(args.defaults)
    req_pos_count = max(0, len(all_pos) - defaults_count)
    req_pos = [p for p in all_pos[:req_pos_count] if p not in ("self", "cls")]

    kwonly = [a.arg for a in args.kwonlyargs]
    req_kw = [
        a.arg for a, d in zip(args.kwonlyargs, args.kw_defaults) if d is None
    ]
    all_params = filtered_pos + kwonly
    if args.vararg:
        all_params.append(f"*{args.vararg.arg}")
    if args.kwarg:
        all_params.append(f"**{args.kwarg.arg}")
    return all_params, req_pos + req_kw, defaults_count


def extract_symbols_from_files(files: dict[str, str]) -> dict[str, SymbolInfo]:
    """Parse all Python files with ast.parse and extract symbols + call sites."""
    symbols: dict[str, SymbolInfo] = {}
    for filepath, source in sorted(files.items()):
        if not filepath.endswith(".py"):
            continue
        try:
            tree = ast.parse(source, filename=filepath)
        except SyntaxError:
            continue
        is_test = _is_test_file(filepath)
        module_name = filepath.replace("\\", "/").removesuffix(".py").replace("/", ".")

        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                params, req_params, def_cnt = _extract_params(node.args)
                kind = "async_function" if isinstance(node, ast.AsyncFunctionDef) else "function"
                sid = f"{filepath}::{node.name}"
                symbols[sid] = SymbolInfo(
                    id=sid,
                    name=node.name,
                    qualified_name=f"{module_name}.{node.name}",
                    file=filepath,
                    kind=kind,
                    lineno=node.lineno,
                    end_lineno=getattr(node, "end_lineno", node.lineno),
                    params=params,
                    required_params=req_params,
                    defaults_count=def_cnt,
                    return_annotation=_unparse_safe(node.returns),
                    is_public=not node.name.startswith("_"),
                    is_test=is_test or node.name.startswith("test_"),
                    calls=_extract_calls(node),
                )
            elif isinstance(node, ast.ClassDef):
                cid = f"{filepath}::{node.name}"
                symbols[cid] = SymbolInfo(
                    id=cid,
                    name=node.name,
                    qualified_name=f"{module_name}.{node.name}",
                    file=filepath,
                    kind="class",
                    lineno=node.lineno,
                    end_lineno=getattr(node, "end_lineno", node.lineno),
                    is_public=not node.name.startswith("_"),
                    is_test=is_test,
                    calls=[],
                )
                for item in node.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        params, req_params, def_cnt = _extract_params(item.args)
                        mid = f"{filepath}::{node.name}.{item.name}"
                        symbols[mid] = SymbolInfo(
                            id=mid,
                            name=item.name,
                            qualified_name=f"{module_name}.{node.name}.{item.name}",
                            file=filepath,
                            kind="method",
                            lineno=item.lineno,
                            end_lineno=getattr(item, "end_lineno", item.lineno),
                            params=params,
                            required_params=req_params,
                            defaults_count=def_cnt,
                            return_annotation=_unparse_safe(item.returns),
                            is_public=not item.name.startswith("_"),
                            is_test=is_test or item.name.startswith("test_"),
                            calls=_extract_calls(item),
                        )
    return symbols


def build_reverse_call_graph(symbols: dict[str, SymbolInfo]) -> tuple[dict[str, set[str]], list[GraphEdge]]:
    """Build reverse adjacency list: callee_id -> set of caller_ids."""
    by_short_name: dict[str, list[str]] = {}
    for sid, sym in symbols.items():
        by_short_name.setdefault(sym.name, []).append(sid)

    reverse_adj: dict[str, set[str]] = {sid: set() for sid in symbols}
    edges: list[GraphEdge] = []
    seen_edges: set[tuple[str, str]] = set()

    for caller_id, caller_sym in symbols.items():
        for callee_name in caller_sym.calls:
            targets = by_short_name.get(callee_name, [])
            for target_id in targets:
                if target_id == caller_id:
                    continue
                reverse_adj[target_id].add(caller_id)
                key = (caller_id, target_id)
                if key not in seen_edges:
                    seen_edges.add(key)
                    edge_kind = "tests" if caller_sym.is_test else "calls"
                    edges.append(GraphEdge(source=caller_id, target=target_id, kind=edge_kind))
    return reverse_adj, edges


def compute_blast_radius(
    symbols: dict[str, SymbolInfo],
    changed_symbol_ids: list[str],
) -> tuple[list[GraphNode], list[GraphEdge], int, int, dict[str, list[str]]]:
    """Run BFS over the reverse call graph to compute direct & transitive callers."""
    reverse_adj, all_edges = build_reverse_call_graph(symbols)
    changed_set = set(changed_symbol_ids)

    visited_hop: dict[str, int] = {}
    queue: deque[tuple[str, int]] = deque()
    for cid in changed_symbol_ids:
        if cid in symbols:
            visited_hop[cid] = 0
            queue.append((cid, 0))

    while queue:
        current, hop = queue.popleft()
        for caller in sorted(reverse_adj.get(current, set())):
            if caller not in visited_hop:
                visited_hop[caller] = hop + 1
                queue.append((caller, hop + 1))

    direct_callers_map: dict[str, list[str]] = {}
    for cid in changed_symbol_ids:
        callers = [
            c for c in sorted(reverse_adj.get(cid, set()))
            if c in symbols and not symbols[c].is_test
        ]
        direct_callers_map[cid] = callers

    nodes: list[GraphNode] = []
    non_test_impacted = 0
    max_depth = 0

    for sid, hop in sorted(visited_hop.items(), key=lambda kv: (kv[1], kv[0])):
        sym = symbols[sid]
        if sid in changed_set:
            role = "changed"
            risk = "HIGH"
        elif sym.is_test:
            role = "test"
            risk = "INFO"
        elif hop == 1:
            role = "direct_caller"
            risk = "MEDIUM"
            non_test_impacted += 1
            max_depth = max(max_depth, hop)
        else:
            role = "transitive_caller"
            risk = "LOW"
            non_test_impacted += 1
            max_depth = max(max_depth, hop)

        nodes.append(
            GraphNode(
                id=sid,
                label=sym.name,
                file=sym.file,
                kind=sym.kind,
                role=role,
                hop=hop,
                risk=risk,
            )
        )

    relevant_ids = set(visited_hop.keys())
    relevant_edges = [
        e for e in all_edges if e.source in relevant_ids and e.target in relevant_ids
    ]
    return nodes, relevant_edges, non_test_impacted, max_depth, direct_callers_map
