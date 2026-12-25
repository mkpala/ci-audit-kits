# ci-audit-kits

Four lightweight, **zero-dependency Python 3 CLI audit gates** designed for CI/CD pipelines. Every tool relies solely on the Python standard library (`ast`, `sqlite3`, `urllib.request`, `re`, `json`, `argparse`), produces human-readable text or structured JSON (plus **SARIF 2.1.0** in `gha-k8s-guard`), and exits with standard Unix codes (`0` pass, `1` finding at/above `--fail-on`, `2` runtime error).

## Included Tools

| Directory | Script | Purpose |
| --- | --- | --- |
| `sql-security-audit/` | `audit_tool.py` | Detects dynamic string-formatted SQL via Python `ast`, static `SELECT *` / missing `WHERE` writes, unindexed full-table scans via SQLite `EXPLAIN QUERY PLAN`, and missing/leaky HTTP security headers. |
| `hardening-audit/` | `hardening_audit.py` | Audits multi-stage Dockerfiles (root `USER`, unpinned base images, hardcoded `ENV`/`ARG` secrets, piped remote shell installs, missing `HEALTHCHECK`) and OpenSSH `sshd_config` using first-match-wins semantics. |
| `migration-guard/` | `migration_guard.py` | Catches lock-heavy and destructive SQL migration hazards (`CREATE INDEX` without `CONCURRENTLY`, `NOT NULL` volatile defaults, `ALTER COLUMN ... TYPE`, blocking foreign keys, unguarded `DROP`/`TRUNCATE`, missing `lock_timeout`). |
| `gha-k8s-guard/` | `gha_k8s_guard.py` | Flags GitHub Actions `pull_request_target` checkouts, unpinned third-party actions, `write-all`/missing permissions, `${{ github.event.* }}` shell injection, privileged/host-namespace Kubernetes pods, root containers, `:latest` images, and missing CPU/memory limits. Emits **SARIF 2.1.0**. |

## GitHub Action (1-Minute Setup + GitHub Code Scanning SARIF)

```yaml
name: Security Audit Gate
on: [push, pull_request]
permissions:
  contents: read
  security-events: write

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
      - uses: mkpala/ci-audit-kits@v1
        with:
          paths: ".github/workflows k8s/"
          dockerfile: "Dockerfile"
          migration-file: ""
          fail-on: "high"
          sarif-file: "ci-audit-kits.sarif"
```

## pre-commit Hook

```yaml
repos:
  - repo: https://github.com/mkpala/ci-audit-kits
    rev: v1.0.0
    hooks:
      - id: gha-k8s-guard
      - id: dockerfile-hardening-audit
```

## Quick Demos

```bash
python3 sql-security-audit/audit_tool.py sql-audit --demo --format text
python3 hardening-audit/hardening_audit.py dockerfile --demo --format json
python3 hardening-audit/hardening_audit.py sshd --demo --format text
python3 migration-guard/migration_guard.py --demo --format json
python3 gha-k8s-guard/gha_k8s_guard.py --demo --format sarif
```

## Running Tests

```bash
python3 -m unittest discover -s sql-security-audit -v
python3 -m unittest discover -s hardening-audit -v
python3 -m unittest discover -s migration-guard -v
python3 -m unittest discover -s gha-k8s-guard -v
```

## Enterprise Compliance Edition (`ecaudit` v1.0.0)

Teams preparing for **ISO/IEC 27001:2022**, **SOC 2 Type II**, and **CIS Benchmark** audits can compare the open-source starter gates in this repository with the unified offline commercial edition:

| Capability | Open-Source `ci-audit-kits` (MIT) | Enterprise Compliance Audit Suite (`ecaudit` v1.0.0) |
| --- | --- | --- |
| Zero-dependency Python CLI | Yes | Yes (offline-first, zero outbound calls) |
| SQLite / Basic SQL checks | Yes | Deep **PostgreSQL** (`PG-001`–`PG-007`) + **Oracle** (`ORA-001`–`ORA-005`) |
| Dockerfiles & OpenSSH (first-match-wins) | Yes | Yes + unified **GitHub Actions** (`GHA-001`–`GHA-004`) & **Kubernetes** (`K8S-001`–`K8S-004`) |
| Report formats | Text, JSON (SARIF in `gha-k8s-guard`) | Text, JSON, **Markdown**, **Print-ready HTML**, **Formula-safe CSV**, **SARIF 2.1.0** |
| Control mapping | Basic controls in `gha-k8s-guard` | Full **ISO 27001:2022**, **SOC 2 Type II**, **CIS Benchmarks** across all 24 rules |
| Evidence integrity | — | Deterministic **SHA-256 evidence digest** over canonical JSON |
| CI/CD Gate Templates | — | Ready-made **GitHub Actions SARIF** + **GitLab CI** templates |
| Licensing | MIT | [Pro Team (`$499`)](https://buy.polar.sh/polar_cl_oyqs2lASvJtVgCVMCrZAn21VGkna12xqFOcrG05TgZV) / [Enterprise & Agency Unlimited (`$999`)](https://buy.polar.sh/polar_cl_JQYBHJQwj9CI0PgiqK57FuSgFnL8yDhDJXczi0xPepW) via **Polar.sh** |

- **[Buy Pro Team License — $499 one-time](https://buy.polar.sh/polar_cl_oyqs2lASvJtVgCVMCrZAn21VGkna12xqFOcrG05TgZV)** *(1 organization, instant ZIP release + license key)*
- **[Buy Enterprise & Agency Unlimited — $999 one-time](https://buy.polar.sh/polar_cl_JQYBHJQwj9CI0PgiqK57FuSgFnL8yDhDJXczi0xPepW)** *(unlimited business units & client audit engagements + instant ZIP release + license key)*

## Ecosystem & Cloud Integrations

- **Apify Store B2B Security & MCP Auditors (`$0.03` per domain scan):**
  - [Security Posture Auditor (TLS, Headers, Cookies, CORS)](https://apify.com/correctable_copse/apify-security-posture-auditor)
  - [Email Security Auditor (SPF, DMARC, DKIM, MX, MTA-STS)](https://apify.com/correctable_copse/apify-email-security-auditor)
  - [SSL Certificate, DNS & Tech Stack Auditor (TLS, CAA, WAF)](https://apify.com/correctable_copse/apify-ssl-tech-auditor)
- **Atlassian Jira Cloud (`Runs on Atlassian`, zero external egress):**
  - [jira-drift-auditor](https://github.com/mkpala/jira-drift-auditor) — ISO 27001 / SOC 2 permission scheme & workflow drift auditor *(submitted to Atlassian Marketplace under review `ECOHELP-201986`)*.
  - [jira-secret-pii-scanner](https://github.com/mkpala/jira-secret-pii-scanner) — 12-rule Secret, Token & PII Exposure Scanner (Luhn, IBAN Mod-97, TCKN, Shannon entropy) with zero raw secret storage & SHA-256 redacted evidence *(submitted to Atlassian Marketplace under review `ECOHELP-202808`)*.

Questions or custom enterprise procurement? Reach out via GitHub (`@mkpala`) or `mehmetkerempala@gmail.com`.

## License

MIT License — see [LICENSE](LICENSE).
