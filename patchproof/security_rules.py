"""12 Deterministic AST + Pattern Security & Reliability Rules for Python PRs."""

from __future__ import annotations

import ast
import re
from patchproof.models import SecurityFinding


SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("Stripe/API Live Key", re.compile(r"(sk_live_[A-Za-z0-9]{12,}|pk_live_[A-Za-z0-9]{12,})")),
    ("AWS Access Key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("Generic Hardcoded Secret", re.compile(r"(?i)(api_key|secret_key|password|token)\s*=\s*['\"][A-Za-z0-9_\-]{12,}['\"]")),
]

SQL_KEYWORDS = re.compile(r"(?i)\b(SELECT|INSERT|UPDATE|DELETE|DROP)\b.*\b(FROM|INTO|SET|WHERE)\b")


def _line_snippet(lines: list[str], lineno: int) -> str:
    if 1 <= lineno <= len(lines):
        return lines[lineno - 1].strip()[:140]
    return ""


def scan_file_security(filepath: str, source: str) -> list[SecurityFinding]:
    """Scan a single Python source file using 12 deterministic AST + regex rules."""
    if not filepath.endswith(".py"):
        return []
    lines = source.splitlines()
    findings: list[SecurityFinding] = []
    seen: set[tuple[str, int]] = set()

    def add(rule_id: str, title: str, severity: str, cwe: str, lineno: int, remediation: str) -> None:
        key = (rule_id, lineno)
        if key in seen:
            return
        seen.add(key)
        findings.append(
            SecurityFinding(
                rule_id=rule_id,
                title=title,
                severity=severity,  # type: ignore[arg-type]
                cwe=cwe,
                file=filepath,
                lineno=lineno,
                snippet=_line_snippet(lines, lineno),
                remediation=remediation,
            )
        )

    for idx, line in enumerate(lines, start=1):
        if line.strip().startswith("#"):
            continue
        for label, pat in SECRET_PATTERNS:
            if pat.search(line):
                add(
                    "PP-SEC-01",
                    f"Hardcoded Credential Detected ({label})",
                    "CRITICAL",
                    "CWE-798",
                    idx,
                    "Move secrets to environment variables or a secret manager and rotate the exposed key.",
                )
                break

    try:
        tree = ast.parse(source, filename=filepath)
    except SyntaxError:
        return findings

    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in ("eval", "exec"):
            add(
                "PP-SEC-02",
                f"Dynamic Code Execution via {node.func.id}()",
                "CRITICAL",
                "CWE-95",
                node.lineno,
                "Replace eval()/exec() with ast.literal_eval() or an explicit safe dispatch map.",
            )

        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in ("run", "Popen", "call", "check_output", "check_call"):
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    add(
                        "PP-SEC-03",
                        "OS Command Injection Risk (subprocess shell=True)",
                        "CRITICAL",
                        "CWE-78",
                        node.lineno,
                        "Pass command arguments as a list and set shell=False.",
                    )

        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "system":
            if isinstance(node.func.value, ast.Name) and node.func.value.id == "os":
                add(
                    "PP-SEC-04",
                    "Unsafe Shell Execution via os.system()",
                    "HIGH",
                    "CWE-78",
                    node.lineno,
                    "Use subprocess.run([...], shell=False, check=True) instead of os.system().",
                )

        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in ("execute", "executemany"):
            if node.args:
                arg0 = node.args[0]
                is_interp = isinstance(arg0, ast.JoinedStr) or (
                    isinstance(arg0, ast.BinOp) and isinstance(arg0.op, (ast.Mod, ast.Add))
                ) or (
                    isinstance(arg0, ast.Call) and isinstance(arg0.func, ast.Attribute) and arg0.func.attr == "format"
                )
                if is_interp:
                    add(
                        "PP-SEC-05",
                        "SQL Injection via String Interpolation in execute()",
                        "CRITICAL",
                        "CWE-89",
                        node.lineno,
                        "Use parameterized queries (e.g. cursor.execute('SELECT ... WHERE id = %s', (user_id,))).",
                    )
        elif isinstance(node, ast.JoinedStr):
            joined = "".join(v.value for v in node.values if isinstance(v, ast.Constant) and isinstance(v.value, str))
            if SQL_KEYWORDS.search(joined):
                add(
                    "PP-SEC-05",
                    "SQL Injection via Interpolated SQL f-string",
                    "CRITICAL",
                    "CWE-89",
                    node.lineno,
                    "Use parameterized SQL placeholders instead of f-strings.",
                )

        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in ("loads", "load"):
            if isinstance(node.func.value, ast.Name) and node.func.value.id == "pickle":
                add(
                    "PP-SEC-06",
                    "Untrusted Deserialization via pickle",
                    "CRITICAL",
                    "CWE-502",
                    node.lineno,
                    "Use JSON or a schema-validated serializer (Pydantic/msgpack) instead of pickle.",
                )

        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "load":
            if isinstance(node.func.value, ast.Name) and node.func.value.id == "yaml":
                has_safe = any(
                    kw.arg == "Loader" and "Safe" in ast.unparse(kw.value)
                    for kw in node.keywords
                )
                if not has_safe:
                    add(
                        "PP-SEC-07",
                        "Unsafe YAML Deserialization (yaml.load without SafeLoader)",
                        "HIGH",
                        "CWE-502",
                        node.lineno,
                        "Use yaml.safe_load() instead of yaml.load().",
                    )

        if isinstance(node, ast.Call):
            for kw in node.keywords:
                if kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False:
                    add(
                        "PP-SEC-08",
                        "TLS Certificate Verification Disabled (verify=False)",
                        "HIGH",
                        "CWE-295",
                        node.lineno,
                        "Remove verify=False or specify a trusted CA bundle.",
                    )

        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in ("md5", "sha1"):
            if isinstance(node.func.value, ast.Name) and node.func.value.id == "hashlib":
                add(
                    "PP-SEC-09",
                    f"Weak Cryptographic Hash (hashlib.{node.func.attr})",
                    "MEDIUM",
                    "CWE-327",
                    node.lineno,
                    "Use hashlib.sha256() or blake2b() for integrity and Argon2/bcrypt for passwords.",
                )

        if isinstance(node, ast.ExceptHandler) and node.type is None:
            add(
                "PP-REL-10",
                "Bare 'except:' Swallows SystemExit & KeyboardInterrupt",
                "MEDIUM",
                "CWE-755",
                node.lineno,
                "Catch specific exception types (e.g. except ValueError as exc:) and log context.",
            )

        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for default in node.args.defaults:
                if isinstance(default, (ast.List, ast.Dict, ast.Set)):
                    add(
                        "PP-REL-11",
                        f"Mutable Default Argument in '{node.name}()'",
                        "MEDIUM",
                        "CWE-665",
                        node.lineno,
                        "Use None as default and initialize the collection inside the function body.",
                    )

        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "print"
            and not filepath.startswith("tests/")
            and "test_" not in filepath
        ):
            add(
                "PP-REL-12",
                "Debug print() Statement in Production Module",
                "LOW",
                "CWE-532",
                node.lineno,
                "Use structured logging (logging.getLogger(__name__)) instead of print().",
            )

    return findings


def scan_changed_files_security(
    base_files: dict[str, str],
    head_files: dict[str, str],
    changed_files: list[str],
) -> list[SecurityFinding]:
    """Report newly introduced security/reliability findings in changed files."""
    new_findings: list[SecurityFinding] = []
    for filepath in changed_files:
        if filepath not in head_files or not filepath.endswith(".py"):
            continue
        base_f = scan_file_security(filepath, base_files.get(filepath, ""))
        head_f = scan_file_security(filepath, head_files[filepath])
        base_keys = {(f.rule_id, f.snippet) for f in base_f}
        for finding in head_f:
            if (finding.rule_id, finding.snippet) not in base_keys:
                new_findings.append(finding)
    return new_findings
