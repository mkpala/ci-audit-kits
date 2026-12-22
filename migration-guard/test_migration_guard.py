import io
import json
import unittest
from contextlib import redirect_stdout

import migration_guard


class MigrationGuardTests(unittest.TestCase):
    def test_demo_flags_all_six_rules(self):
        findings = migration_guard.audit_migration_sql(
            migration_guard.DEMO_MIGRATION_SQL,
            "demo.sql",
        )
        rules = {f.rule for f in findings}
        expected = {
            "sql-blocking-index",
            "sql-notnull-rewrite-lock",
            "sql-column-type-rewrite",
            "sql-blocking-fk-validation",
            "sql-destructive-ddl",
            "sql-missing-lock-timeout",
        }
        self.assertEqual(rules, expected)

    def test_safe_zero_downtime_migration_passes(self):
        safe_sql = """SET lock_timeout = '3s';
CREATE INDEX CONCURRENTLY idx_invoices_customer_id ON invoices (customer_id);
ALTER TABLE invoices ADD COLUMN state text DEFAULT 'active' NOT NULL;
ALTER TABLE invoices ADD CONSTRAINT fk_invoices_customer FOREIGN KEY (customer_id) REFERENCES customers (id) NOT VALID;
"""
        findings = migration_guard.audit_migration_sql(safe_sql, "safe.sql")
        self.assertEqual(findings, [])

    def test_allow_destructive_annotation_suppresses_drop(self):
        sql = """SET lock_timeout = '3s';
-- allow-destructive
DROP TABLE old_temp_audit;
"""
        findings = migration_guard.audit_migration_sql(sql, "cleanup.sql")
        self.assertEqual(findings, [])

    def test_cli_demo_text_and_json_exit_codes(self):
        buf_text = io.StringIO()
        with redirect_stdout(buf_text):
            rc_text = migration_guard.main(["--demo", "--format", "text"])
        self.assertEqual(rc_text, 1)
        self.assertIn("sql-blocking-index", buf_text.getvalue())

        buf_json = io.StringIO()
        with redirect_stdout(buf_json):
            rc_json = migration_guard.main(["--demo", "--format", "json"])
        self.assertEqual(rc_json, 1)
        data = json.loads(buf_json.getvalue())
        self.assertEqual(data["summary"]["high"], 4)
        self.assertEqual(data["summary"]["medium"], 2)


if __name__ == "__main__":
    unittest.main()
