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

## License

MIT License — see [LICENSE](LICENSE).
