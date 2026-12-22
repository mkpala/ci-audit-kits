#!/usr/bin/env python3
"""Zero-dependency pre-deploy security and SQL query audit gate."""

from __future__ import annotations

import argparse
import ast
import json
import re
import sqlite3
import sys
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass
from pathlib import Path

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}

REQUIRED_HEADERS = [
    ("strict-transport-security", "high", "Strict-Transport-Security"),
    ("content-security-policy", "high", "Content-Security-Policy"),
    ("x-content-type-options", "medium", "X-Content-Type-Options"),
    ("x-frame-options", "medium", "X-Frame-Options"),
    ("referrer-policy", "low", "Referrer-Policy"),
]

SQL_KEYWORD_RE = re.compile(
    r"\b(SELECT|INSERT|UPDATE|DELETE|WITH)\b", re.IGNORECASE
)
SELECT_STAR_RE = re.compile(r"\bSELECT\s+\*", re.IGNORECASE)
WRITE_NO_WHERE_RE = re.compile(r"^\s*(UPDATE|DELETE)\b", re.IGNORECASE)
WHERE_RE = re.compile(r"\bWHERE\b", re.IGNORECASE)
SCAN_TABLE_RE = re.compile(r"\bSCAN\s+(?:TABLE\s+)?([A-Za-z_][A-Za-z0-9_]*)", re.IGNORECASE)
SERVER_VERSION_RE = re.compile(r"/\d")

DEMO_SCHEMA_SQL = """
CREATE TABLE users (
    id INTEGER PRIMARY KEY,
    email TEXT NOT NULL,
    role TEXT NOT NULL,
    status TEXT NOT NULL
);

CREATE TABLE orders (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL,
    status TEXT NOT NULL,
    total_cents INTEGER NOT NULL
);
"""

DEMO_QUERIES_SQL = """
SELECT * FROM orders WHERE user_id = 42 AND status = 'paid';
SELECT id, email FROM users WHERE email = 'admin@example.com';
DELETE FROM orders;
"""

DEMO_PYTHON_SOURCE = """
def get_user(cursor, email):
    return cursor.execute(f"SELECT id, role FROM users WHERE email = '{email}'")

def get_user_safe(cursor, email):
    return cursor.execute("SELECT id, role FROM users WHERE email = ?", (email,))
"""


@dataclass(frozen=True)
class Finding:
    severity: str
    rule: str
    location: str
    message: str


def _is_dynamic_sql_expr(node: ast.AST, tainted_vars: dict[str, str]) -> str | None:
    """Return a short reason if node builds a SQL string dynamically."""
    if isinstance(node, ast.Name) and node.id in tainted_vars:
        return tainted_vars[node.id]
    if isinstance(node, ast.JoinedStr):
        joined = "".join(
            part.value for part in node.values if isinstance(part, ast.Constant) and isinstance(part.value, str)
        )
        if SQL_KEYWORD_RE.search(joined):
            return "f-string SQL query"
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Mod, ast.Add)):
        if isinstance(node.left, ast.Constant) and isinstance(node.left.value, str):
            if SQL_KEYWORD_RE.search(node.left.value):
                op_name = "%-formatting" if isinstance(node.op, ast.Mod) else "string concatenation"
                return f"{op_name} SQL query"
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        base = node.func.value
        if isinstance(base, ast.Constant) and isinstance(base.value, str) and SQL_KEYWORD_RE.search(base.value):
            return ".format() SQL query"
    return None


def scan_python_sql_ast(source: str, filename: str = "<string>") -> list[Finding]:
    """Detect string-formatted SQL queries passed to .execute() / .executemany()."""
    tree = ast.parse(source, filename=filename)
    findings: list[Finding] = []

    def walk_scope(nodes: list[ast.stmt]) -> None:
        tainted_vars: dict[str, str] = {}
        for stmt in nodes:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                walk_scope(stmt.body)
                continue
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                var_name = stmt.targets[0].id
                reason = _is_dynamic_sql_expr(stmt.value, tainted_vars)
                if reason:
                    tainted_vars[var_name] = reason
                else:
                    tainted_vars.pop(var_name, None)
            for child in ast.walk(stmt):
                if (
                    isinstance(child, ast.Call)
                    and isinstance(child.func, ast.Attribute)
                    and child.func.attr in {"execute", "executemany"}
                    and child.args
                ):
                    reason = _is_dynamic_sql_expr(child.args[0], tainted_vars)
                    if reason:
                        findings.append(
                            Finding(
                                severity="high",
                                rule="sql-injection-risk",
                                location=f"{filename}:{child.lineno}",
                                message=f"Dynamic {reason} passed to .{child.func.attr}(). Use bind parameters instead.",
                            )
                        )

    walk_scope(tree.body)
    return findings


def _split_sql_statements(sql_text: str) -> list[str]:
    """Split SQL text into standalone statements, stripping comment-only lines."""
    cleaned_lines = []
    for line in sql_text.splitlines():
        stripped = line.strip()
        if stripped.startswith("--"):
            continue
        cleaned_lines.append(line)
    joined = "\n".join(cleaned_lines)
    return [stmt.strip() for stmt in joined.split(";") if stmt.strip()]


def audit_sql_statements(
    schema_sql: str,
    queries_sql: str,
    location_prefix: str = "queries.sql",
) -> list[Finding]:
    """Run static SQL pattern checks and SQLite EXPLAIN QUERY PLAN analysis."""
    findings: list[Finding] = []
    conn = sqlite3.connect(":memory:")
    try:
        if schema_sql.strip():
            conn.executescript(schema_sql)

        for idx, stmt in enumerate(_split_sql_statements(queries_sql), start=1):
            loc = f"{location_prefix}#stmt{idx}"
            if SELECT_STAR_RE.search(stmt):
                findings.append(
                    Finding(
                        severity="medium",
                        rule="sql-select-star",
                        location=loc,
                        message="Avoid SELECT *; list required columns explicitly to reduce I/O and accidental data exposure.",
                    )
                )

            if WRITE_NO_WHERE_RE.search(stmt) and not WHERE_RE.search(stmt):
                findings.append(
                    Finding(
                        severity="high",
                        rule="sql-write-without-where",
                        location=loc,
                        message="UPDATE/DELETE statement is missing a WHERE clause.",
                    )
                )

            if stmt.upper().startswith(("SELECT", "UPDATE", "DELETE", "WITH")):
                try:
                    plan_rows = conn.execute(f"EXPLAIN QUERY PLAN {stmt}").fetchall()
                except sqlite3.Error as exc:
                    findings.append(
                        Finding(
                            severity="medium",
                            rule="sql-explain-error",
                            location=loc,
                            message=f"Could not generate query plan: {exc}",
                        )
                    )
                    continue

                for row in plan_rows:
                    detail = str(row[3])
                    upper_detail = detail.upper()
                    match = SCAN_TABLE_RE.search(detail)
                    if match and "USING INDEX" not in upper_detail and "USING COVERING INDEX" not in upper_detail and "INTEGER PRIMARY KEY" not in upper_detail:
                        table_name = match.group(1)
                        severity = "high" if WHERE_RE.search(stmt) else "medium"
                        findings.append(
                            Finding(
                                severity=severity,
                                rule="sql-full-table-scan",
                                location=loc,
                                message=f"Full-table scan on '{table_name}' ({detail}). Consider adding an index.",
                            )
                        )
    finally:
        conn.close()
    return findings


def audit_http_headers(headers: dict[str, str], target: str) -> list[Finding]:
    """Validate response headers for baseline security protections."""
    normalized = {k.lower(): v.strip() for k, v in headers.items()}
    findings: list[Finding] = []

    for key, severity, display_name in REQUIRED_HEADERS:
        value = normalized.get(key)
        if not value:
            findings.append(
                Finding(
                    severity=severity,
                    rule="missing-security-header",
                    location=target,
                    message=f"Missing required header: {display_name}.",
                )
            )
            continue

        if key == "x-content-type-options" and value.lower() != "nosniff":
            findings.append(
                Finding(
                    severity="medium",
                    rule="weak-security-header",
                    location=target,
                    message=f"X-Content-Type-Options should be 'nosniff', got '{value}'.",
                )
            )
        elif key == "x-frame-options" and value.upper() not in {"DENY", "SAMEORIGIN"}:
            findings.append(
                Finding(
                    severity="medium",
                    rule="weak-security-header",
                    location=target,
                    message=f"X-Frame-Options should be 'DENY' or 'SAMEORIGIN', got '{value}'.",
                )
            )

    server_val = normalized.get("server", "")
    if server_val and SERVER_VERSION_RE.search(server_val):
        findings.append(
            Finding(
                severity="medium",
                rule="leaky-server-header",
                location=target,
                message=f"Server header exposes version details: '{server_val}'.",
            )
        )

    powered_by = normalized.get("x-powered-by", "")
    if powered_by:
        findings.append(
            Finding(
                severity="medium",
                rule="leaky-server-header",
                location=target,
                message=f"X-Powered-By exposes stack details: '{powered_by}'.",
            )
        )

    return findings


def fetch_headers(url: str, timeout: float = 10.0) -> dict[str, str]:
    """Fetch HTTP response headers with HEAD and fallback to GET on 405."""
    for method in ("HEAD", "GET"):
        req = urllib.request.Request(url, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return dict(resp.headers.items())
        except urllib.error.HTTPError as exc:
            headers = dict(exc.headers.items())
            exc.close()
            if exc.code == 405 and method == "HEAD":
                continue
            return headers
    raise RuntimeError(f"Failed to retrieve headers from {url}")


def format_report(findings: list[Finding], fmt: str) -> str:
    """Render findings as human-readable text or JSON."""
    if fmt == "json":
        summary = {"high": 0, "medium": 0, "low": 0}
        for item in findings:
            summary[item.severity] = summary.get(item.severity, 0) + 1
        return json.dumps(
            {"summary": summary, "findings": [asdict(f) for f in findings]},
            indent=2,
        )

    if not findings:
        return "PASS: No findings detected."

    lines = []
    for item in findings:
        lines.append(f"[{item.severity.upper():6}] {item.rule} @ {item.location} -> {item.message}")
    counts = {lvl: sum(1 for f in findings if f.severity == lvl) for lvl in ("high", "medium", "low")}
    lines.append(
        f"\nSummary: {counts['high']} high, {counts['medium']} medium, {counts['low']} low"
    )
    return "\n".join(lines)


def _exit_code(findings: list[Finding], fail_on: str) -> int:
    threshold = SEVERITY_RANK[fail_on]
    return 1 if any(SEVERITY_RANK[f.severity] >= threshold for f in findings) else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Pre-deploy security and SQL query audit gate for CI/CD."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sql_cmd = sub.add_parser("sql-audit", help="Audit SQL queries and Python DB calls.")
    sql_cmd.add_argument("--demo", action="store_true", help="Run built-in vulnerable sample.")
    sql_cmd.add_argument("--schema-file", type=Path, help="SQL file with CREATE TABLE/INDEX DDL.")
    sql_cmd.add_argument("--sql-file", type=Path, help="SQL file with queries to audit.")
    sql_cmd.add_argument("--py-file", type=Path, help="Python source file to inspect with AST.")
    sql_cmd.add_argument("--format", choices=("text", "json"), default="text")
    sql_cmd.add_argument("--fail-on", choices=("low", "medium", "high"), default="high")

    hdr_cmd = sub.add_parser("header-audit", help="Audit HTTP response security headers.")
    hdr_cmd.add_argument("--url", required=True, help="Target HTTP/HTTPS URL.")
    hdr_cmd.add_argument("--timeout", type=float, default=10.0)
    hdr_cmd.add_argument("--format", choices=("text", "json"), default="text")
    hdr_cmd.add_argument("--fail-on", choices=("low", "medium", "high"), default="high")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "sql-audit":
            findings: list[Finding] = []
            if args.demo:
                findings.extend(audit_sql_statements(DEMO_SCHEMA_SQL, DEMO_QUERIES_SQL, "demo.sql"))
                findings.extend(scan_python_sql_ast(DEMO_PYTHON_SOURCE, "demo.py"))
            else:
                if not args.sql_file and not args.py_file:
                    parser.error("Provide --demo, --sql-file, or --py-file.")
                if args.sql_file:
                    schema_text = args.schema_file.read_text(encoding="utf-8") if args.schema_file else ""
                    query_text = args.sql_file.read_text(encoding="utf-8")
                    findings.extend(audit_sql_statements(schema_text, query_text, str(args.sql_file)))
                if args.py_file:
                    py_text = args.py_file.read_text(encoding="utf-8")
                    findings.extend(scan_python_sql_ast(py_text, str(args.py_file)))
        elif args.command == "header-audit":
            if not args.url.startswith(("http://", "https://")):
                print("ERROR: --url must start with http:// or https://", file=sys.stderr)
                return 2
            headers = fetch_headers(args.url, timeout=args.timeout)
            findings = audit_http_headers(headers, args.url)
        else:
            return 2
    except (OSError, sqlite3.Error, SyntaxError, RuntimeError, urllib.error.URLError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    print(format_report(findings, args.format))
    return _exit_code(findings, args.fail_on)


if __name__ == "__main__":
    raise SystemExit(main())
