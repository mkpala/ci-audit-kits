import io
import json
import unittest
from contextlib import redirect_stdout

import hardening_audit


class HardeningAuditTests(unittest.TestCase):
    def test_vulnerable_dockerfile_flags_all_expected_rules(self):
        findings = hardening_audit.audit_dockerfile(hardening_audit.DEMO_DOCKERFILE, "Dockerfile")
        rules = {f.rule for f in findings}
        self.assertIn("docker-unpinned-base", rules)
        self.assertIn("docker-hardcoded-secret", rules)
        self.assertIn("docker-pipe-to-shell", rules)
        self.assertIn("docker-root-user", rules)
        self.assertIn("docker-missing-healthcheck", rules)

    def test_hardened_multistage_dockerfile_passes(self):
        dockerfile = """FROM python:3.13-slim AS builder
WORKDIR /build
COPY requirements.txt .
RUN pip install --no-cache-dir --prefix=/install -r requirements.txt

FROM builder AS final
WORKDIR /app
ENV APP_TOKEN=$APP_TOKEN
COPY --from=builder /install /usr/local
COPY app.py .
USER appuser:appgroup
HEALTHCHECK --interval=30s CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health')"
CMD ["python3", "app.py"]
"""
        findings = hardening_audit.audit_dockerfile(dockerfile, "Dockerfile.prod")
        self.assertEqual(findings, [])

    def test_vulnerable_sshd_config_flags_all_expected_rules(self):
        findings = hardening_audit.audit_sshd_config(hardening_audit.DEMO_SSHD_CONFIG, "sshd_config")
        rules = {f.rule for f in findings}
        self.assertIn("sshd-root-login", rules)
        self.assertIn("sshd-password-auth", rules)
        self.assertIn("sshd-empty-passwords", rules)
        self.assertIn("sshd-x11-forwarding", rules)
        self.assertIn("sshd-max-auth-tries", rules)

    def test_hardened_sshd_config_passes(self):
        sshd = """Port 2222
PermitRootLogin no
PasswordAuthentication no
PermitEmptyPasswords no
X11Forwarding no
MaxAuthTries 3
"""
        self.assertEqual(hardening_audit.audit_sshd_config(sshd, "sshd_config"), [])

    def test_sshd_first_match_wins_and_stops_at_match_block(self):
        sshd = """PermitRootLogin no
PermitRootLogin yes
PasswordAuthentication no
Match User deploy
    PasswordAuthentication yes
"""
        findings = hardening_audit.audit_sshd_config(sshd, "sshd_config")
        self.assertEqual(findings, [])

    def test_demo_cli_exit_codes_and_json_output(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = hardening_audit.main(["dockerfile", "--demo", "--format", "json"])
        self.assertEqual(rc, 1)
        payload = json.loads(buf.getvalue())
        self.assertIn("summary", payload)
        self.assertGreaterEqual(payload["summary"]["high"], 3)

        buf2 = io.StringIO()
        with redirect_stdout(buf2):
            rc2 = hardening_audit.main(["sshd", "--demo", "--format", "text"])
        self.assertEqual(rc2, 1)
        self.assertIn("sshd-root-login", buf2.getvalue())


if __name__ == "__main__":
    unittest.main()
