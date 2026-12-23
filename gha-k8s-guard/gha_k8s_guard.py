#!/usr/bin/env python3
"""Zero-dependency GitHub Actions & Kubernetes security gate (Python 3.10+ stdlib).

Rules:
  GHA-001 (CRITICAL): pull_request_target checking out untrusted PR head ref/sha
  GHA-002 (HIGH):     Third-party action not pinned to a 40-char commit SHA
  GHA-003 (MEDIUM):   permissions: write-all or missing top-level permissions block
  GHA-004 (CRITICAL): Untrusted ${{ github.event.* }} interpolated inside run:
  K8S-001 (CRITICAL): privileged: true, hostNetwork: true, hostPID: true, hostIPC: true
  K8S-002 (HIGH):     allowPrivilegeEscalation: true, runAsUser: 0, runAsNonRoot: false
  K8S-003 (MEDIUM):   Container image using :latest / missing tag, or missing resource limits

Exit codes:
  0 = pass (no findings at or above --fail-on)
  1 = findings at or above --fail-on
  2 = runtime or usage error
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable

TOOL_NAME = "gha-k8s-guard"
TOOL_VERSION = "1.0.0"

SEVERITY_ORDER = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

SARIF_LEVEL = {
    "low": "note",
    "medium": "warning",
    "high": "error",
    "critical": "error",
}

RULE_HELP = {
    "GHA-001": {
        "name": "PullRequestTargetUntrustedCheckout",
        "description": "Workflow uses pull_request_target and checks out untrusted PR head code.",
        "remediation": "Use pull_request for untrusted code builds, or avoid checking out head.sha/head.ref under pull_request_target.",
        "controls": ["ISO 27001 A.8.25", "SOC 2 CC8.1", "CIS GitHub 1.2"],
    },
    "GHA-002": {
        "name": "UnpinnedGitHubAction",
        "description": "Third-party GitHub Action is referenced by a mutable branch or tag instead of a full 40-char commit SHA.",
        "remediation": "Pin uses: owner/repo@<40-char-commit-sha> # vX.Y.Z.",
        "controls": ["ISO 27001 A.8.19", "SOC 2 CC8.1", "CIS GitHub 2.2"],
    },
    "GHA-003": {
        "name": "OverlyBroadWorkflowPermissions",
        "description": "Workflow grants permissions: write-all or omits an explicit top-level permissions block.",
        "remediation": "Declare least-privilege top-level permissions (e.g., permissions: { contents: read }).",
        "controls": ["ISO 27001 A.8.2", "SOC 2 CC6.1", "CIS GitHub 2.4"],
    },
    "GHA-004": {
        "name": "GitHubActionsScriptInjection",
        "description": "Untrusted github.event field is interpolated directly into a run: shell command.",
        "remediation": "Pass ${{ github.event.* }} through an env: variable and quote \"$VAR\" inside shell commands.",
        "controls": ["ISO 27001 A.8.28", "SOC 2 CC7.1", "OWASP CI/CD-SEC-4"],
    },
    "K8S-001": {
        "name": "PrivilegedOrHostNamespacePod",
        "description": "Kubernetes workload enables privileged mode or shares hostNetwork, hostPID, or hostIPC.",
        "remediation": "Remove privileged: true and disable hostNetwork, hostPID, and hostIPC unless strictly required and isolated.",
        "controls": ["ISO 27001 A.8.9", "SOC 2 CC6.1", "CIS K8s 5.2"],
    },
    "K8S-002": {
        "name": "ContainerRootOrPrivilegeEscalation",
        "description": "Container permits privilege escalation or runs explicitly as UID 0 / runAsNonRoot: false.",
        "remediation": "Set allowPrivilegeEscalation: false, runAsNonRoot: true, and a non-zero runAsUser.",
        "controls": ["ISO 27001 A.8.2", "SOC 2 CC6.1", "CIS K8s 5.2.5"],
    },
    "K8S-003": {
        "name": "MutableImageTagOrMissingLimits",
        "description": "Container image uses :latest (or omits tag/digest) or workload omits CPU/memory limits.",
        "remediation": "Pin immutable tags or @sha256: digests and define resources.limits.cpu and resources.limits.memory.",
        "controls": ["ISO 27001 A.8.19", "SOC 2 A1.2", "CIS K8s 5.5"],
    },
}

SHA40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
USES_RE = re.compile(r"^\s*(?:-\s*)?uses:\s*['\"]?([^'\"\s#]+)['\"]?")
UNTRUSTED_EXPR_RE = re.compile(
    r"\$\{\{\s*github\.event\.(?:"
    r"issue\.(?:title|body)"
    r"|pull_request\.(?:title|body|head\.(?:ref|label))"
    r"|comment\.body"
    r"|review\.body"
    r"|review_comment\.body"
    r"|discussion\.(?:title|body)"
    r"|head_commit\.(?:message|author\.(?:name|email))"
    r"|commits\[[^\]]+\]\.(?:message|author\.(?:name|email))"
    r"|pages\[[^\]]+\]\.page_name"
    r")\s*\}\}"
)
PR_HEAD_REF_RE = re.compile(
    r"github\.event\.pull_request\.head\.(?:sha|ref)",
    re.IGNORECASE,
)
IMAGE_RE = re.compile(r"^\s*(?:-\s*)?image:\s*['\"]?([^'\"\s#]+)['\"]?")
K8S_WORKLOAD_KINDS = {
    "Pod",
    "Deployment",
    "StatefulSet",
    "DaemonSet",
    "ReplicaSet",
    "Job",
    "CronJob",
}

DEMO_GHA = """\
name: PR Triage
on:
  pull_request_target:
    types: [opened, synchronize]
permissions: write-all
jobs:
  triage:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - name: Log PR title
        run: echo "Checking PR ${{ github.event.pull_request.title }}"
"""

DEMO_K8S = """\
apiVersion: apps/v1
kind: Deployment
metadata:
  name: payments-api
spec:
  template:
    spec:
      hostNetwork: true
      containers:
        - name: api
          image: ghcr.io/acme/payments-api:latest
          securityContext:
            privileged: true
            allowPrivilegeEscalation: true
            runAsUser: 0
"""


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    file: str
    line: int
    message: str
    remediation: str
    controls: list[str]


def _make_finding(rule_id: str, severity: str, file_path: str, line: int, message: str) -> Finding:
    meta = RULE_HELP[rule_id]
    return Finding(
        rule_id=rule_id,
        severity=severity,
        file=file_path,
        line=max(1, line),
        message=message,
        remediation=meta["remediation"],
        controls=list(meta["controls"]),
    )


def _strip_comment(line: str) -> str:
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            return line[:idx]
    return line


def _indent_of(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def is_github_workflow(path: str, text: str) -> bool:
    normalized = path.replace("\\", "/")
    if "/.github/workflows/" in normalized or normalized.startswith(".github/workflows/"):
        return True
    has_on = bool(re.search(r"^on\s*:", text, re.MULTILINE))
    has_jobs = bool(re.search(r"^jobs\s*:", text, re.MULTILINE))
    return has_on and has_jobs


def is_k8s_manifest(text: str) -> bool:
    has_api = bool(re.search(r"^apiVersion\s*:", text, re.MULTILINE))
    has_kind = bool(re.search(r"^kind\s*:\s*([A-Za-z]+)", text, re.MULTILINE))
    return has_api and has_kind


def scan_github_workflow(text: str, file_path: str) -> list[Finding]:
    findings: list[Finding] = []
    lines = text.splitlines()

    has_top_permissions = False
    uses_pr_target = False
    pr_target_line = 1
    in_on_block = False
    on_indent = 0
    in_run_block = False
    run_indent = 0

    for lineno, raw in enumerate(lines, start=1):
        code = _strip_comment(raw)
        stripped = code.strip()
        if not stripped:
            continue
        indent = _indent_of(code)

        if in_run_block:
            if indent > run_indent:
                m_inj = UNTRUSTED_EXPR_RE.search(code)
                if m_inj:
                    findings.append(
                        _make_finding(
                            "GHA-004",
                            "critical",
                            file_path,
                            lineno,
                            f"Untrusted expression {m_inj.group(0)} interpolated directly in run: block.",
                        )
                    )
                continue
            in_run_block = False

        if indent == 0:
            in_on_block = False
            if re.match(r"^permissions\s*:", code):
                has_top_permissions = True
                if re.search(r"^permissions\s*:\s*['\"]?write-all['\"]?\s*$", code):
                    findings.append(
                        _make_finding(
                            "GHA-003",
                            "medium",
                            file_path,
                            lineno,
                            "Workflow grants overly broad `permissions: write-all`.",
                        )
                    )
            if re.match(r"^on\s*:\s*pull_request_target\b", code):
                uses_pr_target = True
                pr_target_line = lineno
            elif re.match(r"^on\s*:\s*\[.*pull_request_target", code):
                uses_pr_target = True
                pr_target_line = lineno
            elif re.match(r"^on\s*:\s*$", code):
                in_on_block = True
                on_indent = indent
        elif in_on_block and indent > on_indent:
            if re.match(r"^\s*(?:-\s*)?pull_request_target\s*:?\s*$", code):
                uses_pr_target = True
                pr_target_line = lineno

        m_uses = USES_RE.match(code)
        if m_uses:
            ref = m_uses.group(1)
            if not ref.startswith("./") and not ref.startswith("docker://") and "@" in ref:
                action_name, version = ref.rsplit("@", 1)
                if not SHA40_RE.match(version):
                    findings.append(
                        _make_finding(
                            "GHA-002",
                            "high",
                            file_path,
                            lineno,
                            f"Action `{action_name}@{version}` is not pinned to a 40-char commit SHA.",
                        )
                    )

        if uses_pr_target and PR_HEAD_REF_RE.search(code):
            findings.append(
                _make_finding(
                    "GHA-001",
                    "critical",
                    file_path,
                    lineno,
                    f"pull_request_target (line {pr_target_line}) references untrusted PR head ref/sha.",
                )
            )

        m_run = re.match(r"^\s*(?:-\s*)?run\s*:\s*(.*)$", code)
        if m_run:
            tail = m_run.group(1).strip()
            if tail in ("|", "|-", "|+", ">", ">-", ">+"):
                in_run_block = True
                run_indent = indent
            else:
                m_inj = UNTRUSTED_EXPR_RE.search(tail)
                if m_inj:
                    findings.append(
                        _make_finding(
                            "GHA-004",
                            "critical",
                            file_path,
                            lineno,
                            f"Untrusted expression {m_inj.group(0)} interpolated directly in run: command.",
                        )
                    )

    if not has_top_permissions:
        findings.append(
            _make_finding(
                "GHA-003",
                "medium",
                file_path,
                1,
                "Workflow omits an explicit top-level `permissions:` block (defaults depend on repo settings).",
            )
        )

    return findings


def _check_image_ref(image: str, file_path: str, lineno: int) -> Finding | None:
    if "@sha256:" in image:
        return None
    # Split off registry port cleanly: only look after last '/'
    last_segment = image.rsplit("/", 1)[-1]
    if ":" not in last_segment:
        return _make_finding(
            "K8S-003",
            "medium",
            file_path,
            lineno,
            f"Container image `{image}` omits an explicit tag or @sha256: digest.",
        )
    tag = last_segment.rsplit(":", 1)[-1]
    if tag == "latest":
        return _make_finding(
            "K8S-003",
            "medium",
            file_path,
            lineno,
            f"Container image `{image}` uses mutable `:latest` tag.",
        )
    return None


def scan_k8s_document(doc_text: str, file_path: str, start_line: int = 1) -> list[Finding]:
    kind_match = re.search(r"^kind\s*:\s*['\"]?([A-Za-z0-9]+)['\"]?", doc_text, re.MULTILINE)
    if not kind_match:
        return []
    kind = kind_match.group(1)
    if kind not in K8S_WORKLOAD_KINDS:
        return []

    findings: list[Finding] = []
    lines = doc_text.splitlines()
    saw_image = False
    saw_limits = False
    saw_cpu_limit = False
    saw_memory_limit = False
    in_limits = False
    limits_indent = 0

    for offset, raw in enumerate(lines):
        lineno = start_line + offset
        code = _strip_comment(raw)
        stripped = code.strip()
        if not stripped:
            continue
        indent = _indent_of(code)

        if in_limits:
            if indent > limits_indent:
                if re.match(r"^\s*cpu\s*:", code):
                    saw_cpu_limit = True
                if re.match(r"^\s*memory\s*:", code):
                    saw_memory_limit = True
            else:
                in_limits = False

        if re.match(r"^\s*limits\s*:\s*$", code):
            saw_limits = True
            in_limits = True
            limits_indent = indent

        m_host = re.match(r"^\s*(privileged|hostNetwork|hostPID|hostIPC)\s*:\s*true\b", code, re.IGNORECASE)
        if m_host:
            key = m_host.group(1)
            findings.append(
                _make_finding(
                    "K8S-001",
                    "critical",
                    file_path,
                    lineno,
                    f"{kind} enables `{key}: true`.",
                )
            )

        if re.match(r"^\s*allowPrivilegeEscalation\s*:\s*true\b", code, re.IGNORECASE):
            findings.append(
                _make_finding(
                    "K8S-002",
                    "high",
                    file_path,
                    lineno,
                    f"{kind} sets `allowPrivilegeEscalation: true`.",
                )
            )
        if re.match(r"^\s*runAsUser\s*:\s*0\s*$", code):
            findings.append(
                _make_finding(
                    "K8S-002",
                    "high",
                    file_path,
                    lineno,
                    f"{kind} configures container to run as root (`runAsUser: 0`).",
                )
            )
        if re.match(r"^\s*runAsNonRoot\s*:\s*false\b", code, re.IGNORECASE):
            findings.append(
                _make_finding(
                    "K8S-002",
                    "high",
                    file_path,
                    lineno,
                    f"{kind} disables non-root enforcement (`runAsNonRoot: false`).",
                )
            )

        m_img = IMAGE_RE.match(code)
        if m_img:
            saw_image = True
            img_finding = _check_image_ref(m_img.group(1), file_path, lineno)
            if img_finding:
                findings.append(img_finding)

    if saw_image and not (saw_limits and saw_cpu_limit and saw_memory_limit):
        findings.append(
            _make_finding(
                "K8S-003",
                "medium",
                file_path,
                start_line,
                f"{kind} is missing explicit `resources.limits.cpu` and/or `resources.limits.memory`.",
            )
        )

    return findings


def scan_k8s_manifest(text: str, file_path: str) -> list[Finding]:
    findings: list[Finding] = []
    current_lines: list[str] = []
    doc_start = 1
    for lineno, line in enumerate(text.splitlines(), start=1):
        if re.match(r"^---\s*$", line):
            if current_lines:
                findings.extend(scan_k8s_document("\n".join(current_lines), file_path, doc_start))
                current_lines = []
            doc_start = lineno + 1
        else:
            if not current_lines:
                doc_start = lineno
            current_lines.append(line)
    if current_lines:
        findings.extend(scan_k8s_document("\n".join(current_lines), file_path, doc_start))
    return findings


def scan_text(text: str, file_path: str) -> list[Finding]:
    if is_github_workflow(file_path, text):
        return scan_github_workflow(text, file_path)
    if is_k8s_manifest(text):
        return scan_k8s_manifest(text, file_path)
    return []


def collect_yaml_files(paths: Iterable[str]) -> list[Path]:
    collected: list[Path] = []
    for raw in paths:
        p = Path(raw)
        if not p.exists():
            raise FileNotFoundError(f"Path not found: {raw}")
        if p.is_file():
            collected.append(p)
        else:
            for root, dirs, files in os.walk(p):
                dirs[:] = sorted(d for d in dirs if d not in {".git", "node_modules", ".venv", "__pycache__"})
                for name in sorted(files):
                    if name.endswith((".yml", ".yaml")):
                        collected.append(Path(root) / name)
    return collected


def build_summary(findings: list[Finding]) -> dict[str, int]:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "total": len(findings)}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return counts


def format_text(findings: list[Finding]) -> str:
    if not findings:
        return f"[{TOOL_NAME} v{TOOL_VERSION}] PASS — 0 findings."
    lines = [f"[{TOOL_NAME} v{TOOL_VERSION}] Found {len(findings)} issue(s):"]
    for f in findings:
        ctrls = ", ".join(f.controls)
        lines.append(
            f"  [{f.severity.upper()}] {f.rule_id} {f.file}:{f.line} — {f.message}\n"
            f"      Controls: {ctrls}\n"
            f"      Fix: {f.remediation}"
        )
    summary = build_summary(findings)
    lines.append(
        f"\nSummary: critical={summary['critical']} high={summary['high']} "
        f"medium={summary['medium']} low={summary['low']} total={summary['total']}"
    )
    return "\n".join(lines)


def format_json(findings: list[Finding]) -> str:
    payload = {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "summary": build_summary(findings),
        "findings": [asdict(f) for f in findings],
    }
    return json.dumps(payload, indent=2)


def format_sarif(findings: list[Finding]) -> str:
    used_rules = sorted({f.rule_id for f in findings})
    rules = []
    for rid in used_rules:
        meta = RULE_HELP[rid]
        rules.append(
            {
                "id": rid,
                "name": meta["name"],
                "shortDescription": {"text": meta["description"]},
                "help": {"text": f"{meta['remediation']} Controls: {', '.join(meta['controls'])}."},
                "properties": {"tags": meta["controls"]},
            }
        )

    results = []
    for f in findings:
        results.append(
            {
                "ruleId": f.rule_id,
                "level": SARIF_LEVEL.get(f.severity, "warning"),
                "message": {"text": f.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file.replace("\\", "/")},
                            "region": {"startLine": f.line},
                        }
                    }
                ],
            }
        )

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "informationUri": "https://github.com/mkpala/ci-audit-kits",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog=TOOL_NAME,
        description="Zero-dependency GitHub Actions & Kubernetes security audit gate.",
    )
    parser.add_argument("command", nargs="?", default="scan", choices=["scan"])
    parser.add_argument("paths", nargs="*", help="YAML files or directories to scan.")
    parser.add_argument("--demo", action="store_true", help="Run against built-in vulnerable workflow and pod samples.")
    parser.add_argument("--format", dest="fmt", default="text", choices=["text", "json", "sarif"])
    parser.add_argument("--fail-on", default="high", choices=list(SEVERITY_ORDER.keys()))
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    try:
        args = parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2

    findings: list[Finding] = []
    try:
        if args.demo:
            findings.extend(scan_text(DEMO_GHA, ".github/workflows/pr-triage.yml"))
            findings.extend(scan_text(DEMO_K8S, "k8s/payments-deployment.yaml"))
        else:
            if not args.paths:
                sys.stderr.write(f"{TOOL_NAME}: provide one or more paths, or pass --demo\n")
                return 2
            files = collect_yaml_files(args.paths)
            for path in files:
                text = path.read_text(encoding="utf-8", errors="replace")
                findings.extend(scan_text(text, str(path)))
    except Exception as exc:
        sys.stderr.write(f"{TOOL_NAME}: error: {exc}\n")
        return 2

    if args.fmt == "json":
        print(format_json(findings))
    elif args.fmt == "sarif":
        print(format_sarif(findings))
    else:
        print(format_text(findings))

    threshold = SEVERITY_ORDER[args.fail_on]
    if any(SEVERITY_ORDER[f.severity] >= threshold for f in findings):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
