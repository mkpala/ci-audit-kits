# ci-audit-kits

Three lightweight, **zero-dependency Python 3 CLI audit gates** designed for CI/CD pipelines. Every tool relies solely on the Python standard library (`ast`, `sqlite3`, `urllib.request`, `re`, `json`, `argparse`), produces human-readable text or structured JSON, and exits with standard Unix codes (`0` pass, `1` finding at/above `--fail-on`, `2` runtime error).

## Included Tools

| Directory | Script | Purpose |
| --- | --- | --- |
| `sql-security-audit/` | `audit_tool.py` | Detects dynamic string-formatted SQL via Python `ast`, static `SELECT *` / missing `WHERE` writes, unindexed full-table scans via SQLite `EXPLAIN QUERY PLAN`, and missing/leaky HTTP security headers. |
| `hardening-audit/` | `hardening_audit.py` | Audits multi-stage Dockerfiles (root `USER`, unpinned base images, hardcoded `ENV`/`ARG` secrets, piped remote shell installs, missing `HEALTHCHECK`) and OpenSSH `sshd_config` using first-match-wins semantics. |
| `migration-guard/` | `migration_guard.py` | Catches lock-heavy and destructive SQL migration hazards (`CREATE INDEX` without `CONCURRENTLY`, `NOT NULL` volatile defaults, `ALTER COLUMN ... TYPE`, blocking foreign keys, unguarded `DROP`/`TRUNCATE`, missing `lock_timeout`). |

## Quick Demos

```bash
python3 sql-security-audit/audit_tool.py sql-audit --demo --format text
python3 hardening-audit/hardening_audit.py dockerfile --demo --format json
python3 hardening-audit/hardening_audit.py sshd --demo --format text
python3 migration-guard/migration_guard.py --demo --format json
```

## Running Tests

```bash
python3 -m unittest discover -s sql-security-audit -v
python3 -m unittest discover -s hardening-audit -v
python3 -m unittest discover -s migration-guard -v
```

## Enterprise Compliance Edition (`ecaudit` v1.0.0)

Need auditor-ready **ISO/IEC 27001:2022**, **SOC 2 Type II**, and **CIS Benchmark** compliance evidence directly from CI/CD pipelines? Compare the open-source starter gates in this repository with the commercial Enterprise Edition:

| Capability | Open-Source `ci-audit-kits` (MIT) | Enterprise Compliance Audit Suite (`ecaudit` v1.0.0) |
| --- | --- | --- |
| Zero-dependency Python CLI | Yes | Yes (offline-first, zero outbound calls) |
| SQLite / Basic SQL checks | Yes | Deep **PostgreSQL** (`PG-001`–`PG-007`) + **Oracle** (`ORA-001`–`ORA-005`) |
| Dockerfiles & OpenSSH (first-match-wins) | Yes | Yes + **GitHub Actions** (`GHA-001`–`GHA-004`) & **Kubernetes** (`K8S-001`–`K8S-004`) |
| Report formats | Text, JSON | Text, JSON, **Markdown**, **Print-ready HTML**, **Formula-safe CSV**, **SARIF 2.1.0** |
| Control mapping | — | **ISO 27001:2022**, **SOC 2 Type II**, **CIS Benchmarks** |
| Evidence integrity | — | Deterministic **SHA-256 evidence digest** over canonical JSON |
| CI/CD Gate Templates | — | Ready-made **GitHub Actions SARIF** + **GitLab CI** templates |
| Licensing | MIT | [Pro Team (`$499`)](https://buy.polar.sh/polar_cl_oyqs2lASvJtVgCVMCrZAn21VGkna12xqFOcrG05TgZV) / [Enterprise & Agency Unlimited (`$999`)](https://buy.polar.sh/polar_cl_JQYBHJQwj9CI0PgiqK57FuSgFnL8yDhDJXczi0xPepW) via **Polar.sh** |

- **[Buy Pro Team License — $499 one-time](https://buy.polar.sh/polar_cl_oyqs2lASvJtVgCVMCrZAn21VGkna12xqFOcrG05TgZV)** *(1 organization, instant ZIP release + license key)*
- **[Buy Enterprise & Agency Unlimited — $999 one-time](https://buy.polar.sh/polar_cl_JQYBHJQwj9CI0PgiqK57FuSgFnL8yDhDJXczi0xPepW)** *(unlimited business units & client audit engagements + instant ZIP release + license key)*

Questions or custom enterprise procurement? Reach out via GitHub (`@mkpala`) or `mehmetkerempala@gmail.com`.

## License

MIT License — see [LICENSE](LICENSE).
