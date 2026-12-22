#!/usr/bin/env python3
"""Zero-dependency Dockerfile and OpenSSH sshd_config hardening audit gate."""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}

PIPE_TO_SHELL_RE = re.compile(
    r"\b(curl|wget)\b[^|]*\|\s*(?:sudo\s+)?(?:env\s+)?(?:sh|bash|zsh)\b",
    re.IGNORECASE,
)
SECRET_KEY_RE = re.compile(
    r"(?:PASSWORD|SECRET|TOKEN|API_KEY|PRIVATE_KEY)",
    re.IGNORECASE,
)
FROM_RE = re.compile(
    r"^\s*FROM(?:\s+--platform=\S+)?\s+(\S+)(?:\s+AS\s+(\S+))?",
    re.IGNORECASE,
)
ENV_ARG_KV_RE = re.compile(
    r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:=|\s+)\s*(.+?)\s*$"
)
ENV_MULTI_RE = re.compile(
    r"([A-Za-z_][A-Za-z0-9_]*)=(?:\"([^\"]*)\"|'([^']*)'|(\S+))"
)

DEMO_DOCKERFILE = """FROM python:latest
WORKDIR /app
ENV API_KEY="prod-hardcoded-example-key"
RUN curl -fsSL https://example.com/install.sh | sh
COPY . .
CMD ["python3", "app.py"]
"""

DEMO_SSHD_CONFIG = """# Legacy production server sshd_config
Port 22
PermitRootLogin yes
PasswordAuthentication yes
PermitEmptyPasswords yes
X11Forwarding yes
MaxAuthTries 6
"""


@dataclass(frozen=True)
class Finding:
    severity: str
    rule: str
    location: str
    message: str


def _parse_dockerfile_instructions(text: str) -> list[tuple[int, str, str]]:
    """Join line continuations and return (start_line, INSTRUCTION, arguments)."""
    instructions: list[tuple[int, str, str]] = []
    buffer = ""
    start_line = 0

    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not buffer and (not stripped or stripped.startswith("#")):
            continue
        if not buffer:
            start_line = lineno
        if stripped.startswith("#") and buffer:
            continue
        if stripped.endswith("\\"):
            buffer += stripped[:-1] + " "
            continue
        buffer += stripped
        parts = buffer.split(None, 1)
        if parts:
            op = parts[0].upper()
            arg = parts[1].strip() if len(parts) > 1 else ""
            instructions.append((start_line, op, arg))
        buffer = ""

    if buffer.strip():
        parts = buffer.split(None, 1)
        op = parts[0].upper()
        arg = parts[1].strip() if len(parts) > 1 else ""
        instructions.append((start_line, op, arg))
    return instructions


def _is_image_pinned(image: str) -> bool:
    if "@sha256:" in image.lower():
        return True
    last_segment = image.rsplit("/", 1)[-1]
    if ":" not in last_segment:
        return False
    _, tag = last_segment.rsplit(":", 1)
    return bool(tag) and tag.lower() != "latest"


def _strip_quotes(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
        return value[1:-1].strip()
    return value


def _extract_env_arg_pairs(op: str, arg: str) -> list[tuple[str, str]]:
    if op == "ENV" and "=" in arg:
        pairs = []
        for match in ENV_MULTI_RE.finditer(arg):
            key = match.group(1)
            val = next((g for g in match.groups()[1:] if g is not None), "")
            pairs.append((key, val.strip()))
        if pairs:
            return pairs
    match = ENV_ARG_KV_RE.match(arg)
    if match:
        return [(match.group(1), _strip_quotes(match.group(2)))]
    return []


def audit_dockerfile(text: str, filename: str = "Dockerfile") -> list[Finding]:
    """Audit a Dockerfile for common container security misconfigurations."""
    instructions = _parse_dockerfile_instructions(text)
    findings: list[Finding] = []
    stage_aliases: set[str] = set()
    final_stage_user: str | None = None
    has_healthcheck = False
    stage_index = 0

    for lineno, op, arg in instructions:
        loc = f"{filename}:{lineno}"
        if op == "FROM":
            match = FROM_RE.match(f"FROM {arg}")
            if not match:
                continue
            stage_index += 1
            final_stage_user = None
            image, alias = match.group(1), match.group(2)
            image_lower = image.lower()
            if image_lower != "scratch" and image_lower not in stage_aliases and not _is_image_pinned(image):
                findings.append(
                    Finding(
                        severity="medium",
                        rule="docker-unpinned-base",
                        location=loc,
                        message=f"Base image '{image}' is unpinned or uses ':latest'. Pin a version tag or digest.",
                    )
                )
            if alias:
                stage_aliases.add(alias.lower())
        elif op == "USER":
            final_stage_user = arg.strip()
        elif op in {"ENV", "ARG"}:
            for key, val in _extract_env_arg_pairs(op, arg):
                if SECRET_KEY_RE.search(key) and val and not val.startswith("$"):
                    findings.append(
                        Finding(
                            severity="high",
                            rule="docker-hardcoded-secret",
                            location=loc,
                            message=f"{op} key '{key}' contains a hardcoded value. Pass secrets at runtime instead.",
                        )
                    )
        elif op == "RUN":
            if PIPE_TO_SHELL_RE.search(arg):
                findings.append(
                    Finding(
                        severity="high",
                        rule="docker-pipe-to-shell",
                        location=loc,
                        message="Piped remote script execution detected in RUN. Download, verify checksum, then run.",
                    )
                )
        elif op == "HEALTHCHECK":
            has_healthcheck = not arg.upper().startswith("NONE")

    if stage_index > 0:
        if not final_stage_user:
            findings.append(
                Finding(
                    severity="high",
                    rule="docker-root-user",
                    location=f"{filename}:EOF",
                    message="Final stage sets no non-root USER. Containers default to root (UID 0).",
                )
            )
        else:
            user_part = final_stage_user.split(":", 1)[0].strip().lower()
            if user_part in {"root", "0"}:
                findings.append(
                    Finding(
                        severity="high",
                        rule="docker-root-user",
                        location=f"{filename}:EOF",
                        message=f"Final stage runs as privileged user '{final_stage_user}'. Use a non-root user.",
                    )
                )

        if not has_healthcheck:
            findings.append(
                Finding(
                    severity="low",
                    rule="docker-missing-healthcheck",
                    location=f"{filename}:EOF",
                    message="No HEALTHCHECK instruction defined (or disabled via NONE).",
                )
            )

    return findings


def _parse_sshd_config(text: str) -> dict[str, tuple[int, str]]:
    """Parse global sshd_config directives using OpenSSH first-match-wins rules."""
    directives: dict[str, tuple[int, str]] = {}
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split(None, 1)
        if len(parts) < 2:
            continue
        key, value = parts[0].lower(), parts[1].strip()
        if key == "match":
            # Stop at the first conditional Match block so overrides do not mask global policy.
            break
        if key not in directives:
            directives[key] = (lineno, value)
    return directives


def audit_sshd_config(text: str, filename: str = "sshd_config") -> list[Finding]:
    """Audit OpenSSH daemon global settings against baseline hardening rules."""
    directives = _parse_sshd_config(text)
    findings: list[Finding] = []

    if "permitrootlogin" not in directives:
        findings.append(
            Finding(
                severity="medium",
                rule="sshd-missing-directive",
                location=f"{filename}:EOF",
                message="PermitRootLogin is not set explicitly. Set 'PermitRootLogin no'.",
            )
        )
    else:
        lineno, val = directives["permitrootlogin"]
        if val.lower() == "yes":
            findings.append(
                Finding(
                    severity="high",
                    rule="sshd-root-login",
                    location=f"{filename}:{lineno}",
                    message="PermitRootLogin is set to 'yes'. Disable direct root SSH logins.",
                )
            )

    if "passwordauthentication" not in directives:
        findings.append(
            Finding(
                severity="medium",
                rule="sshd-missing-directive",
                location=f"{filename}:EOF",
                message="PasswordAuthentication is not set explicitly. Set 'PasswordAuthentication no'.",
            )
        )
    else:
        lineno, val = directives["passwordauthentication"]
        if val.lower() == "yes":
            findings.append(
                Finding(
                    severity="high",
                    rule="sshd-password-auth",
                    location=f"{filename}:{lineno}",
                    message="PasswordAuthentication is enabled. Enforce key-based authentication.",
                )
            )

    if "permitemptypasswords" in directives:
        lineno, val = directives["permitemptypasswords"]
        if val.lower() == "yes":
            findings.append(
                Finding(
                    severity="high",
                    rule="sshd-empty-passwords",
                    location=f"{filename}:{lineno}",
                    message="PermitEmptyPasswords is set to 'yes'. Disable empty password logins immediately.",
                )
            )

    if "x11forwarding" in directives:
        lineno, val = directives["x11forwarding"]
        if val.lower() == "yes":
            findings.append(
                Finding(
                    severity="medium",
                    rule="sshd-x11-forwarding",
                    location=f"{filename}:{lineno}",
                    message="X11Forwarding is enabled. Disable it on headless servers.",
                )
            )

    if "maxauthtries" in directives:
        lineno, val = directives["maxauthtries"]
        try:
            tries = int(val)
        except ValueError:
            findings.append(
                Finding(
                    severity="medium",
                    rule="sshd-max-auth-tries",
                    location=f"{filename}:{lineno}",
                    message=f"MaxAuthTries has non-integer value '{val}'. Use an integer <= 4.",
                )
            )
        else:
            if tries > 4:
                findings.append(
                    Finding(
                        severity="medium",
                        rule="sshd-max-auth-tries",
                        location=f"{filename}:{lineno}",
                        message=f"MaxAuthTries is {tries}. Lower it to 4 or fewer to curb brute-force attempts.",
                    )
                )

    return findings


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
        description="Zero-dependency Dockerfile and sshd_config hardening audit gate."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    for name, help_text in (
        ("dockerfile", "Audit a Dockerfile for security hardening issues."),
        ("sshd", "Audit an OpenSSH sshd_config file."),
    ):
        cmd = sub.add_parser(name, help=help_text)
        cmd.add_argument("--demo", action="store_true", help="Run built-in vulnerable sample.")
        cmd.add_argument("--file", type=Path, help=f"Path to {name} input file.")
        cmd.add_argument("--format", choices=("text", "json"), default="text")
        cmd.add_argument("--fail-on", choices=("low", "medium", "high"), default="high")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.demo:
            if args.command == "dockerfile":
                findings = audit_dockerfile(DEMO_DOCKERFILE, "Dockerfile.demo")
            else:
                findings = audit_sshd_config(DEMO_SSHD_CONFIG, "sshd_config.demo")
        else:
            if not args.file:
                parser.error("Provide --demo or --file <path>.")
            content = args.file.read_text(encoding="utf-8")
            if args.command == "dockerfile":
                findings = audit_dockerfile(content, str(args.file))
            else:
                findings = audit_sshd_config(content, str(args.file))
    except OSError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    print(format_report(findings, args.format))
    return _exit_code(findings, args.fail_on)


if __name__ == "__main__":
    raise SystemExit(main())
