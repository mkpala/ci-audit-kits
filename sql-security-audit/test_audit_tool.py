import io
import json
import unittest
from email.message import Message
from unittest import mock
import urllib.error

import audit_tool


class _FakeResponse:
    def __init__(self, headers: dict[str, str]):
        msg = Message()
        for key, value in headers.items():
            msg[key] = value
        self.headers = msg

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


class AuditToolTests(unittest.TestCase):
    def test_ast_detects_dynamic_sql_and_allows_parameterized(self):
        sample = """
def unsafe_fstring(cur, uid):
    return cur.execute(f"SELECT id FROM users WHERE id = {uid}")

def unsafe_variable(cur, email):
    sql = "SELECT id FROM users WHERE email = '%s'" % email
    return cur.execute(sql)

def safe_query(cur, email):
    return cur.execute("SELECT id FROM users WHERE email = ?", (email,))
"""
        findings = audit_tool.scan_python_sql_ast(sample, "app.py")
        self.assertEqual(len(findings), 2)
        self.assertTrue(all(f.rule == "sql-injection-risk" for f in findings))
        self.assertTrue(all(f.severity == "high" for f in findings))

    def test_explain_query_plan_flags_unindexed_then_passes_with_index(self):
        base_schema = """
CREATE TABLE orders (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL,
    status TEXT NOT NULL
);
"""
        query = "SELECT id FROM orders WHERE user_id = 10 AND status = 'paid';"

        unindexed = audit_tool.audit_sql_statements(base_schema, query, "orders.sql")
        self.assertTrue(any(f.rule == "sql-full-table-scan" and f.severity == "high" for f in unindexed))

        indexed_schema = base_schema + "\nCREATE INDEX idx_orders_user_status ON orders(user_id, status);\n"
        indexed = audit_tool.audit_sql_statements(indexed_schema, query, "orders.sql")
        self.assertEqual(indexed, [])

    def test_write_without_where_flagged_high(self):
        schema = "CREATE TABLE sessions (id INTEGER PRIMARY KEY, token TEXT);"
        findings = audit_tool.audit_sql_statements(schema, "DELETE FROM sessions;", "cleanup.sql")
        self.assertTrue(any(f.rule == "sql-write-without-where" and f.severity == "high" for f in findings))

    def test_header_audit_insecure_vs_hardened_and_405_fallback(self):
        insecure_resp = _FakeResponse(
            {
                "Server": "nginx/1.24.0",
                "X-Powered-By": "Express",
            }
        )
        with mock.patch("urllib.request.urlopen", return_value=insecure_resp):
            exit_code = audit_tool.main(["header-audit", "--url", "https://example.test"])
        self.assertEqual(exit_code, 1)

        hardened_headers = {
            "Server": "app",
            "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
            "Content-Security-Policy": "default-src 'self'",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "strict-origin-when-cross-origin",
        }
        hardened_resp = _FakeResponse(hardened_headers)
        with mock.patch("urllib.request.urlopen", return_value=hardened_resp):
            exit_code2 = audit_tool.main(["header-audit", "--url", "https://example.test"])
        self.assertEqual(exit_code2, 0)

        calls = []

        def head_405_then_get(req, timeout=10.0):
            calls.append(req.get_method())
            if req.get_method() == "HEAD":
                raise urllib.error.HTTPError(req.full_url, 405, "Method Not Allowed", Message(), io.BytesIO(b""))
            return _FakeResponse(hardened_headers)

        with mock.patch("urllib.request.urlopen", side_effect=head_405_then_get):
            exit_code3 = audit_tool.main(["header-audit", "--url", "https://example.test"])
        self.assertEqual(exit_code3, 0)
        self.assertEqual(calls, ["HEAD", "GET"])

    def test_demo_json_output_is_valid(self):
        text_report = audit_tool.format_report(
            audit_tool.audit_sql_statements(audit_tool.DEMO_SCHEMA_SQL, audit_tool.DEMO_QUERIES_SQL, "demo.sql")
            + audit_tool.scan_python_sql_ast(audit_tool.DEMO_PYTHON_SOURCE, "demo.py"),
            "json",
        )
        parsed = json.loads(text_report)
        self.assertIn("summary", parsed)
        self.assertIn("findings", parsed)
        self.assertGreaterEqual(parsed["summary"]["high"], 3)


if __name__ == "__main__":
    unittest.main()
