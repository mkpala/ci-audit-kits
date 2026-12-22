#!/usr/bin/env python3
"""Zero-dependency SQL migration lock-hazard linter for CI/CD."""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}

CREATE_INDEX_RE = re.compile(
    r"^\s*CREATE\s+(?:UNIQUE\s+)?INDEX\b(?!\s+CONCURRENTLY\b)",
    re.IGNORECASE,
)
ALTER_ADD_NOT_NULL_RE = re.compile(
    r"\bALTER\s+TABLE\b.*\bADD\s+(?:COLUMN\s+)?\S+.*\bNOT\s+NULL\b",
    re.IGNORECASE | re.DOTALL,
)
DEFAULT_CLAUSE_RE = re.compile(
    r"\bDEFAULT\s+([^,;]+)",
    re.IGNORECASE,
)
VOLATILE_DEFAULT_RE = re.compile(
    r"\b(NOW\s*\(\s*\)|CURRENT_TIMESTAMP|RANDOM\s*\(\s*\)|GEN_RANDOM_UUID\s*\(\s*\)|UUID_GENERATE_V4\s*\(\s*\))",
    re.IGNORECASE,
)
ALTER_TYPE_RE = re.compile(
    r"\bALTER\s+TABLE\b.*\bALTER\s+(?:COLUMN\s+)?\S+\s+(?:SET\s+DATA\s+)?TYPE\b",
    re.IGNORECASE | re.DOTALL,
)
ADD_FK_RE = re.compile(
    r"\bALTER\s+TABLE\b.*\bADD\s+CONSTRAINT\b.*\bFOREIGN\s+KEY\b",
    re.IGNORECASE | re.DOTALL,
)
NOT_VALID_RE = re.compile(r"\bNOT\s+VALID\b", re.IGNORECASE)
DESTRUCTIVE_RE = re.compile(
    r"\b(DROP\s+TABLE|TRUNCATE(?:\s+TABLE)?|ALTER\s+TABLE\b.*\bDROP\s+(?:COLUMN\s+)?\S+)\b",
    re.IGNORECASE | re.DOTALL,
)
LOCK_TIMEOUT_RE = re.compile(
    r"\bSET\s+(?:LOCAL\s+)?lock_timeout\b",
    re.IGNORECASE,
)
ANY_DDL_RE = re.compile(
    r"\b(ALTER\s+TABLE|CREATE\s+(?:UNIQUE\s+)?INDEX|DROP\s+TABLE|TRUNCATE)\b",
    re.IGNORECASE,
)

DEMO_MIGRATION_SQL = """-- 20261222_add_billing_columns.sql
CREATE INDEX idx_invoices_customer_id ON invoices (customer_id);
ALTER TABLE invoices ADD COLUMN created_ref uuid NOT NULL DEFAULT gen_random_uuid();
ALTER TABLE invoices ALTER COLUMN amount TYPE numeric(18, 4);
ALTER TABLE invoices ADD CONSTRAINT fk_invoices_customer FOREIGN KEY (customer_id) REFERENCES customers (id);
DROP TABLE legacy_invoice_snapshots;
"""


@dataclass(frozen=True)
class Finding:
    severity: str
    rule: str
    location: str
    message: str


def _parse_statements(sql_text: str) -> list[tuple[int, str, bool]]:
    """Return (start_line, statement_text, allow_destructive) tuples."""
    raw_lines = sql_text.splitlines()
    statements: list[tuple[int, str, bool]] = []
    buffer_lines: list[str] = []
    start_line = 0
    prev_line_allows = False

    def flush() -> None:
        nonlocal buffer_lines, start_line, prev_line_allows
        joined = "\n".join(buffer_lines).strip()
        if joined:
            inline_allows = "-- allow-destructive" in joined.lower()
            statements.append((start_line, joined, prev_line_allows or inline_allows))
        buffer_lines = []
        start_line = 0
        prev_line_allows = False

    for lineno, line in enumerate(raw_lines, start=1):
        stripped = line.strip()
        if not stripped:
            if not buffer_lines:
                prev_line_allows = False
            continue
        if stripped.startswith("--"):
            if "allow-destructive" in stripped.lower():
                prev_line_allows = True
            if buffer_lines:
                buffer_lines.append(line)
            continue
        if not buffer_lines:
            start_line = lineno
        if ";" in line:
            parts = line.split(";")
            for idx, part in enumerate(parts):
                if part.strip():
                    if not buffer_lines:
                        start_line = lineno
                    buffer_lines.append(part)
                if idx < len(parts) - 1:
                    flush()
        else:
            buffer_lines.append(line)

    if buffer_lines:
        flush()
    return statements


def _strip_comments(stmt: str) -> str:
    return "\n".join(
        line.split("--", 1)[0] for line in stmt.splitlines()
    ).strip()


def audit_migration_sql(sql_text: str, filename: str = "migration.sql") -> list[Finding]:
    """Inspect a SQL migration file for locking and destructive-DDL hazards."""
    statements = _parse_statements(sql_text)
    findings: list[Finding] = []
    has_lock_timeout = False
    has_ddl = False

    for start_line, raw_stmt, allow_destructive in statements:
        stmt = _strip_comments(raw_stmt)
        if not stmt:
            continue
        loc = f"{filename}:{start_line}"

        if LOCK_TIMEOUT_RE.search(stmt):
            has_lock_timeout = True
        if ANY_DDL_RE.search(stmt):
            has_ddl = True

        if CREATE_INDEX_RE.search(stmt):
            findings.append(
                Finding(
                    severity="high",
                    rule="sql-blocking-index",
                    location=loc,
                    message="CREATE INDEX without CONCURRENTLY blocks writes for the duration of the build.",
                )
            )

        if ALTER_ADD_NOT_NULL_RE.search(stmt):
            default_match = DEFAULT_CLAUSE_RE.search(stmt)
            if not default_match:
                findings.append(
                    Finding(
                        severity="high",
                        rule="sql-notnull-rewrite-lock",
                        location=loc,
                        message="ADD COLUMN ... NOT NULL without a DEFAULT forces a table rewrite/validation lock. Add nullable, backfill, then constrain.",
                    )
                )
            elif VOLATILE_DEFAULT_RE.search(default_match.group(1)):
                findings.append(
                    Finding(
                        severity="high",
                        rule="sql-notnull-rewrite-lock",
                        location=loc,
                        message=f"ADD COLUMN ... NOT NULL uses volatile default '{default_match.group(1).strip()}', which rewrites the table under an exclusive lock.",
                    )
                )

        if ALTER_TYPE_RE.search(stmt):
            findings.append(
                Finding(
                    severity="high",
                    rule="sql-column-type-rewrite",
                    location=loc,
                    message="ALTER COLUMN ... TYPE typically takes ACCESS EXCLUSIVE and rewrites the table. Use expand-and-contract.",
                )
            )

        if ADD_FK_RE.search(stmt) and not NOT_VALID_RE.search(stmt):
            findings.append(
                Finding(
                    severity="medium",
                    rule="sql-blocking-fk-validation",
                    location=loc,
                    message="FOREIGN KEY constraint added without NOT VALID locks writes while scanning existing rows. Add NOT VALID, then VALIDATE CONSTRAINT.",
                )
            )

        if DESTRUCTIVE_RE.search(stmt) and not allow_destructive:
            findings.append(
                Finding(
                    severity="high",
                    rule="sql-destructive-ddl",
                    location=loc,
                    message="Destructive DDL detected (DROP TABLE / DROP COLUMN / TRUNCATE). Guard with '-- allow-destructive' if intentional.",
                )
            )

    if has_ddl and not has_lock_timeout:
        findings.append(
            Finding(
                severity="medium",
                rule="sql-missing-lock-timeout",
                location=f"{filename}:1",
                message="Migration runs DDL without setting lock_timeout (e.g., SET lock_timeout = '3s';). Unbounded waits cause lock queues.",
            )
        )

    return findings


def format_report(findings: list[Finding], fmt: str) -> str:
    if fmt == "json":
        summary = {"high": 0, "medium": 0, "low": 0}
        for item in findings:
            summary[item.severity] = summary.get(item.severity, 0) + 1
        return json.dumps(
            {"summary": summary, "findings": [asdict(f) for f in findings]},
            indent=2,
        )

    if not findings:
        return "PASS: No migration lock hazards detected."

    lines = [
        f"[{item.severity.upper():6}] {item.rule} @ {item.location} -> {item.message}"
        for item in findings
    ]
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
        description="Zero-dependency SQL migration lock-hazard linter."
    )
    parser.add_argument("--demo", action="store_true", help="Run built-in risky migration demo.")
    parser.add_argument("--file", type=Path, help="Path to a .sql migration file.")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument("--fail-on", choices=("low", "medium", "high"), default="high")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.demo:
            findings = audit_migration_sql(DEMO_MIGRATION_SQL, "20261222_add_billing_columns.sql")
        else:
            if not args.file:
                parser.error("Provide --demo or --file <path>.")
            sql_text = args.file.read_text(encoding="utf-8")
            findings = audit_migration_sql(sql_text, str(args.file))
    except OSError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    print(format_report(findings, args.format))
    return _exit_code(findings, args.fail_on)


if __name__ == "__main__":
    raise SystemExit(main())
