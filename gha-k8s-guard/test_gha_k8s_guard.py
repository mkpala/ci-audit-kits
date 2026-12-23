"""Unit tests for gha_k8s_guard.py (zero external dependencies)."""

from __future__ import annotations

import io
import json
import unittest
from contextlib import redirect_stdout

import gha_k8s_guard as guard


class TestGitHubWorkflowRules(unittest.TestCase):
    def test_gha_001_pr_target_checkout(self) -> None:
        wf = """\
name: Unsafe PR
on: pull_request_target
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
        with:
          ref: ${{ github.event.pull_request.head.sha }}
"""
        findings = guard.scan_github_workflow(wf, ".github/workflows/pr.yml")
        ids = {f.rule_id for f in findings}
        self.assertIn("GHA-001", ids)
        self.assertNotIn("GHA-002", ids)
        self.assertNotIn("GHA-003", ids)

    def test_gha_002_unpinned_action_tag(self) -> None:
        wf = """\
name: Unpinned
on: push
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: ./local-action
      - uses: actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065
"""
        findings = guard.scan_github_workflow(wf, ".github/workflows/ci.yml")
        g2 = [f for f in findings if f.rule_id == "GHA-002"]
        self.assertEqual(len(g2), 1)
        self.assertIn("actions/checkout@v4", g2[0].message)

    def test_gha_003_missing_and_write_all_permissions(self) -> None:
        wf_missing = """\
name: NoPerms
on: push
jobs:
  ci:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
"""
        wf_write_all = """\
name: WriteAll
on: push
permissions: write-all
jobs:
  ci:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
"""
        f_missing = guard.scan_github_workflow(wf_missing, ".github/workflows/a.yml")
        f_write_all = guard.scan_github_workflow(wf_write_all, ".github/workflows/b.yml")
        self.assertEqual([f.rule_id for f in f_missing], ["GHA-003"])
        self.assertEqual([f.rule_id for f in f_write_all], ["GHA-003"])

    def test_gha_004_script_injection_inline_and_multiline(self) -> None:
        wf = """\
name: Inject
on: issues
permissions:
  contents: read
jobs:
  log:
    runs-on: ubuntu-latest
    steps:
      - run: echo "${{ github.event.issue.title }}"
      - name: Multiline
        run: |
          echo "starting"
          echo "${{ github.event.comment.body }}"
"""
        findings = guard.scan_github_workflow(wf, ".github/workflows/inj.yml")
        g4 = [f for f in findings if f.rule_id == "GHA-004"]
        self.assertEqual(len(g4), 2)

    def test_clean_workflow_passes(self) -> None:
        wf = """\
name: Clean CI
on:
  pull_request:
    branches: [main]
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
      - name: Safe env var
        env:
          PR_TITLE: ${{ github.event.pull_request.title }}
        run: |
          echo "$PR_TITLE"
"""
        self.assertEqual(guard.scan_github_workflow(wf, ".github/workflows/clean.yml"), [])


class TestKubernetesRules(unittest.TestCase):
    def test_k8s_001_and_002_privileged_root(self) -> None:
        manifest = """\
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  template:
    spec:
      hostPID: true
      containers:
        - name: web
          image: ghcr.io/org/web:1.2.3
          securityContext:
            privileged: true
            allowPrivilegeEscalation: true
            runAsUser: 0
          resources:
            limits:
              cpu: "500m"
              memory: "256Mi"
"""
        ids = {f.rule_id for f in guard.scan_k8s_manifest(manifest, "deploy.yaml")}
        self.assertIn("K8S-001", ids)
        self.assertIn("K8S-002", ids)
        self.assertNotIn("K8S-003", ids)

    def test_k8s_003_latest_tag_and_missing_limits(self) -> None:
        manifest = """\
apiVersion: v1
kind: Pod
metadata:
  name: debug-pod
spec:
  containers:
    - name: app
      image: localhost:5000/my-app
    - name: sidecar
      image: nginx:latest
"""
        findings = guard.scan_k8s_manifest(manifest, "pod.yaml")
        k3 = [f for f in findings if f.rule_id == "K8S-003"]
        self.assertEqual(len(k3), 3)

    def test_clean_k8s_manifest_with_digest_passes(self) -> None:
        manifest = """\
apiVersion: v1
kind: ConfigMap
metadata:
  name: app-config
data:
  MODE: prod
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
spec:
  template:
    spec:
      containers:
        - name: api
          image: ghcr.io/org/api@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
          securityContext:
            allowPrivilegeEscalation: false
            runAsNonRoot: true
            runAsUser: 10001
          resources:
            limits:
              cpu: "250m"
              memory: "256Mi"
"""
        self.assertEqual(guard.scan_k8s_manifest(manifest, "clean.yaml"), [])


class TestCliAndSarif(unittest.TestCase):
    def test_demo_sarif_output_and_exit_code(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = guard.main(["--demo", "--format", "sarif", "--fail-on", "high"])
        self.assertEqual(code, 1)
        payload = json.loads(buf.getvalue())
        self.assertEqual(payload["version"], "2.1.0")
        self.assertEqual(len(payload["runs"]), 1)
        results = payload["runs"][0]["results"]
        rule_ids = {r["ruleId"] for r in results}
        self.assertEqual(
            rule_ids,
            {"GHA-001", "GHA-002", "GHA-003", "GHA-004", "K8S-001", "K8S-002", "K8S-003"},
        )

    def test_missing_args_returns_exit_2(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = guard.main([])
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
