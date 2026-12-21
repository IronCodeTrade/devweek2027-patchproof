"""AST-level Diff and Breaking API Contract Drift Detector."""

from __future__ import annotations

import ast
from patchproof.models import ContractDrift, SymbolInfo


def _get_symbol_source_slice(source: str, sym: SymbolInfo) -> str:
    lines = source.splitlines()
    start = max(0, sym.lineno - 1)
    end = min(len(lines), sym.end_lineno)
    return "\n".join(lines[start:end])


def _canonical_ast_dump(source: str, sym: SymbolInfo) -> str:
    snippet = _get_symbol_source_slice(source, sym)
    try:
        return ast.dump(ast.parse(snippet))
    except SyntaxError:
        return snippet.strip()


def find_changed_symbols(
    base_files: dict[str, str],
    head_files: dict[str, str],
    base_symbols: dict[str, SymbolInfo],
    head_symbols: dict[str, SymbolInfo],
) -> tuple[list[str], list[str], list[str]]:
    """Return (changed_files, changed_or_added_head_symbol_ids, removed_base_symbol_ids)."""
    all_files = sorted(set(base_files.keys()) | set(head_files.keys()))
    changed_files = [
        f for f in all_files if base_files.get(f, "") != head_files.get(f, "")
    ]

    changed_head_ids: list[str] = []
    removed_base_ids: list[str] = []

    for sid, hsym in sorted(head_symbols.items()):
        if hsym.file not in changed_files:
            continue
        if sid not in base_symbols:
            changed_head_ids.append(sid)
        else:
            bsym = base_symbols[sid]
            b_dump = _canonical_ast_dump(base_files.get(bsym.file, ""), bsym)
            h_dump = _canonical_ast_dump(head_files.get(hsym.file, ""), hsym)
            if b_dump != h_dump:
                changed_head_ids.append(sid)

    for sid, bsym in sorted(base_symbols.items()):
        if bsym.file in changed_files and sid not in head_symbols:
            removed_base_ids.append(sid)

    return changed_files, changed_head_ids, removed_base_ids


def detect_contract_drifts(
    base_symbols: dict[str, SymbolInfo],
    head_symbols: dict[str, SymbolInfo],
    removed_base_ids: list[str],
    direct_callers_head: dict[str, list[str]],
    direct_callers_base: dict[str, list[str]],
) -> list[ContractDrift]:
    """Detect breaking and risky API signature / contract changes between base and head."""
    drifts: list[ContractDrift] = []

    for sid in removed_base_ids:
        bsym = base_symbols[sid]
        if bsym.is_test or not bsym.is_public:
            continue
        callers = direct_callers_base.get(sid, [])
        drifts.append(
            ContractDrift(
                symbol=sid,
                file=bsym.file,
                lineno=bsym.lineno,
                drift_type="REMOVED_PUBLIC_SYMBOL",
                severity="CRITICAL" if callers else "HIGH",
                before=f"{bsym.kind} {bsym.name}({', '.join(bsym.params)})",
                after="<removed>",
                impacted_callers=callers,
                remediation=f"Restore '{bsym.name}' as a deprecated wrapper or update all {len(callers)} downstream callers.",
            )
        )

    for sid, hsym in sorted(head_symbols.items()):
        if sid not in base_symbols or hsym.is_test:
            continue
        bsym = base_symbols[sid]
        if bsym.kind == "class" and hsym.kind == "class":
            continue
        callers = direct_callers_head.get(sid, [])

        if (bsym.kind == "async_function") != (hsym.kind == "async_function"):
            drifts.append(
                ContractDrift(
                    symbol=sid,
                    file=hsym.file,
                    lineno=hsym.lineno,
                    drift_type="ASYNC_SYNC_FLIP",
                    severity="CRITICAL" if callers else "HIGH",
                    before=f"{bsym.kind} {bsym.name}",
                    after=f"{hsym.kind} {hsym.name}",
                    impacted_callers=callers,
                    remediation="Keep execution model consistent or migrate all callers to await/sync equivalents.",
                )
            )

        removed_params = [p for p in bsym.params if p not in hsym.params]
        if removed_params:
            drifts.append(
                ContractDrift(
                    symbol=sid,
                    file=hsym.file,
                    lineno=hsym.lineno,
                    drift_type="REMOVED_PARAMETER",
                    severity="CRITICAL" if callers else "HIGH",
                    before=f"{bsym.name}({', '.join(bsym.params)})",
                    after=f"{hsym.name}({', '.join(hsym.params)})",
                    impacted_callers=callers,
                    remediation=f"Re-add parameter(s) {', '.join(removed_params)} with a safe default or update all callers.",
                )
            )

        new_required = [p for p in hsym.required_params if p not in bsym.required_params]
        if new_required:
            drifts.append(
                ContractDrift(
                    symbol=sid,
                    file=hsym.file,
                    lineno=hsym.lineno,
                    drift_type="NEW_REQUIRED_PARAMETER",
                    severity="CRITICAL" if callers else "HIGH",
                    before=f"{bsym.name}({', '.join(bsym.params)})",
                    after=f"{hsym.name}({', '.join(hsym.params)})",
                    impacted_callers=callers,
                    remediation=f"Provide default values for new parameter(s) {', '.join(new_required)} to preserve backwards compatibility.",
                )
            )

        if (
            bsym.return_annotation
            and hsym.return_annotation
            and bsym.return_annotation != hsym.return_annotation
        ):
            drifts.append(
                ContractDrift(
                    symbol=sid,
                    file=hsym.file,
                    lineno=hsym.lineno,
                    drift_type="RETURN_TYPE_CHANGED",
                    severity="HIGH" if callers else "MEDIUM",
                    before=f"-> {bsym.return_annotation}",
                    after=f"-> {hsym.return_annotation}",
                    impacted_callers=callers,
                    remediation=f"Verify all {len(callers)} callers handle the new return type '{hsym.return_annotation}'.",
                )
            )

    return drifts
