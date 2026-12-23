from contextlib import closing
from io import BytesIO
from pathlib import Path
import secrets
import re
import sqlite3
from time import time
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from itsdangerous import URLSafeTimedSerializer

from dashboard.app import create_app


BASE = "http://127.0.0.1:5001"
ORIGIN = {"Origin": BASE}
FIXTURE = Path(__file__).resolve().parents[1] / "examples" / "ssh-demo.log"


class DashboardTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.database = Path(temp.name) / "reports.sqlite3"
        self.credential = secrets.token_urlsafe(36)
        self.app = create_app(credential=self.credential, database=self.database)
        self.app.config["TESTING"] = True
        self.client = self.app.test_client()

    def login(self, client=None, credential=None):
        client = client or self.client
        if credential is None:
            credential = self.credential
        return client.post("/login", base_url=BASE, headers=ORIGIN, data={"token": credential})

    def upload(self, filename="ssh-demo.log", data=None):
        content = FIXTURE.read_bytes() if data is None else data
        return self.client.post(
            "/analyze", base_url=BASE, headers=ORIGIN, data={"file": (BytesIO(content), filename)}
        )

    def test_history_pagination_preserves_older_reports(self):
        self.login()
        with closing(sqlite3.connect(self.database)) as db, db:
            db.executemany("INSERT INTO reports VALUES (?, ?, ?, 'INFO', 0, '')",
                           [(str(i), f"sample-{i}.log", "2026-01-01") for i in range(101)])
        first = self.client.get("/", base_url=BASE)
        self.assertNotIn(b"sample-0.log", first.data)
        self.assertIn(b"page=2", first.data)
        second = self.client.get("/?page=2", base_url=BASE)
        self.assertIn(b"sample-0.log", second.data)
        self.assertNotIn(b"sample-1.log", second.data)
        for query in ("page=-1", "page=two", "page=", "page=2&page=3", "page=1000001"):
            with self.subTest(query=query):
                self.assertEqual(self.client.get("/?" + query, base_url=BASE).status_code, 400)

    def test_access_is_local_and_requires_login(self):
        self.assertEqual(self.client.get("/", base_url=BASE).location, "/login")
        self.assertEqual(self.upload().location, "/login")
        self.assertEqual(self.client.get("/example", base_url=BASE).location, "/login")
        self.assertEqual(self.client.get("/login", base_url="http://other.test:5001").status_code, 403)
        remote = {"REMOTE_ADDR": "192.0.2.12"}
        self.assertEqual(self.client.get("/login", base_url=BASE, environ_overrides=remote).status_code, 403)
        with self.client.get("/login", base_url=BASE) as login_page:
            self.assertNotIn(self.credential.encode(), login_page.data)
            self.assertIn("frame-ancestors 'none'", login_page.headers["Content-Security-Policy"])
        response = self.login()
        self.assertEqual(response.status_code, 303)
        cookie = response.headers["Set-Cookie"]
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Strict", cookie)
        self.assertEqual(self.client.get("/socket.io/", base_url=BASE).status_code, 404)
        self.assertEqual(self.client.get("/static/app.js", base_url=BASE).status_code, 404)

    def test_limit_expires_without_invalidating_an_active_session(self):
        self.assertEqual(self.login().status_code, 303)
        visitor = self.app.test_client()
        with patch("operator_access.monotonic", return_value=100):
            for _ in range(5):
                self.assertEqual(self.login(visitor, "wrong").status_code, 401)
            response = self.login(visitor)
            self.assertEqual(response.status_code, 429)
            self.assertEqual(response.headers["Retry-After"], "60")
        self.assertEqual(self.client.get("/", base_url=BASE).status_code, 200)
        with patch("operator_access.monotonic", return_value=160):
            self.assertEqual(self.login(visitor).status_code, 303)

    def test_upload_and_report_survive_restart_then_can_be_deleted(self):
        self.assertEqual(self.login().status_code, 303)
        with self.client.get("/example", base_url=BASE) as example:
            self.assertEqual(example.status_code, 200)
            self.assertEqual(example.data, FIXTURE.read_bytes())
        result = self.upload()
        self.assertEqual(result.status_code, 303)
        path = result.location
        page = self.client.get(path, base_url=BASE)
        self.assertIn(b"MEDIUM", page.data)
        self.assertIn(b"2 alertas", page.data)
        self.assertIn(b"L7:", page.data)
        with self.client.get(path + "/download", base_url=BASE) as markdown:
            self.assertIn("attachment", markdown.headers["Content-Disposition"])
            self.assertIn(b"L7:", markdown.data)
        self.assertEqual(list(self.database.parent.iterdir()), [self.database])

        restarted = create_app(credential=self.credential, database=self.database).test_client()
        self.assertEqual(self.login(restarted).status_code, 303)
        self.assertIn(b"ssh-demo.log", restarted.get("/", base_url=BASE).data)
        self.assertEqual(restarted.get(path, base_url=BASE).status_code, 200)
        self.assertEqual(restarted.post(path + "/delete", base_url=BASE).status_code, 403)
        self.assertEqual(restarted.post(path + "/delete", base_url=BASE, headers=ORIGIN).status_code, 403)
        response = restarted.get(path, base_url=BASE)
        confirmation = re.search(rb'name="confirmation" value="([^"]+)"', response.data)[1].decode()
        self.assertEqual(restarted.post(path + "/delete", base_url=BASE, headers=ORIGIN,
                                        data={"confirmation": confirmation}).status_code, 303)
        self.assertEqual(restarted.get(path, base_url=BASE).status_code, 404)
        self.assertNotIn(b"ssh-demo.log", restarted.get("/", base_url=BASE).data)

    def test_invalid_uploads_and_cross_origin_requests(self):
        self.assertEqual(self.login().status_code, 303)
        self.assertEqual(self.upload("capture.pcap").status_code, 400)
        self.assertEqual(self.upload(data=b"\xff\xfe").status_code, 400)
        self.assertEqual(self.upload(data=b"a\x00b").status_code, 400)
        self.assertEqual(self.upload(data=b"\n").status_code, 400)
        with patch("dashboard.app.MAX_UPLOAD", 20):
            self.assertEqual(self.upload().status_code, 413)
        response = self.client.post("/analyze", base_url=BASE, headers={"Origin": "http://localhost:5001"})
        self.assertEqual(response.status_code, 403)

    def test_report_and_filename_are_rendered_as_text(self):
        self.assertEqual(self.login().status_code, 303)
        content = FIXTURE.read_bytes().replace(b"ssh2", b"<script>example</script>")
        result = self.upload('x<img src=x onerror=alert(1)>.log', content)
        page = self.client.get(result.location, base_url=BASE).data
        self.assertIn(b"&lt;script&gt;example&lt;/script&gt;", page)
        self.assertIn(b"&lt;img", page)
        self.assertNotIn(b"<script>", page)
        self.assertNotIn(b"<img", page)

    def test_logout_revokes_a_previously_issued_cookie(self):
        self.assertEqual(self.login().status_code, 303)
        name = "cyberai_ssh_dashboard"
        cookie = self.client.get_cookie(name, domain="127.0.0.1").value
        self.assertEqual(self.client.post("/logout", base_url=BASE, headers=ORIGIN).status_code, 303)
        self.client.set_cookie(name, cookie, domain="127.0.0.1")
        self.assertEqual(self.client.get("/", base_url=BASE).location, "/login")

    def test_inventory_audit_and_confirmation_are_session_bound(self):
        self.assertEqual(self.login().status_code, 303)
        data = FIXTURE.with_name("inventory.xml").read_bytes()
        path = self.upload("inventory.xml", data).location
        page = self.client.get(path, base_url=BASE)
        self.assertIn(b"Hosts observados", page.data)
        confirmation = re.search(rb'name="confirmation" value="([^"]+)"', page.data)[1].decode()
        other = self.app.test_client()
        self.assertEqual(self.login(other).status_code, 303)
        self.assertEqual(other.post(path + "/delete", base_url=BASE, headers=ORIGIN,
                                    data={"confirmation": confirmation}).status_code, 403)
        serializer = URLSafeTimedSerializer(self.app.secret_key, salt="cyberai-report-delete")
        payload = serializer.loads(confirmation)
        with patch("itsdangerous.timed.TimestampSigner.get_timestamp", return_value=int(time()) - 301):
            expired = serializer.dumps(payload)
        self.assertEqual(self.client.post(path + "/delete", base_url=BASE, headers=ORIGIN,
                                          data={"confirmation": expired}).status_code, 403)
        self.assertEqual(self.client.post(path + "/delete", base_url=BASE, headers=ORIGIN,
                                          data={"confirmation": confirmation}).status_code, 303)
        with closing(sqlite3.connect(self.database)) as db:
            rows = db.execute("SELECT operator_session, action, scope, approval, outcome, report_id "
                              "FROM audit_events ORDER BY id").fetchall()
        self.assertEqual([row[4] for row in rows], ["completed", "denied", "denied", "completed"])
        self.assertEqual(rows[0][1:4], ("analyze", "offline_inventory", "operator_submission"))
        self.assertEqual(rows[-1][1:4], ("delete", "report", "confirmed"))
        self.assertEqual(rows[0][0], rows[-1][0])
        self.assertNotEqual(rows[0][0], rows[1][0])
        self.assertTrue(all(row[5] == rows[0][5] for row in rows))
        self.assertNotIn(self.credential, repr(rows))

    def test_expired_session_cannot_submit_an_upload(self):
        with patch("operator_access.monotonic", return_value=100):
            self.assertEqual(self.login().status_code, 303)
        with patch("operator_access.monotonic", return_value=100 + 8 * 60 * 60):
            self.assertEqual(self.upload().location, "/login")
        with closing(sqlite3.connect(self.database)) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM reports").fetchone()[0], 0)

    def test_audit_failure_rolls_back_report_creation(self):
        self.assertEqual(self.login().status_code, 303)
        with patch("dashboard.store.ReportStore.record", side_effect=sqlite3.OperationalError):
            with self.assertRaises(sqlite3.OperationalError):
                self.upload()
        with closing(sqlite3.connect(self.database)) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM reports").fetchone()[0], 0)

    def test_filters_are_literal_and_preserved_across_pages_and_report_links(self):
        from html import unescape
        from uuid import uuid4

        self.login()
        with closing(sqlite3.connect(self.database)) as db, db:
            rows = [(str(uuid4()), f"REVISÃO_%{i}.log", "MEDIUM") for i in range(101)]
            rows += [(str(uuid4()), "REVISÃO_%different.log", "LOW"),
                     (str(uuid4()), "REVISÃO_more.log", "MEDIUM")]
            db.executemany("INSERT INTO reports VALUES (?, ?, '2026-01-01', ?, 4, 'legacy')", rows)
        page = self.client.get("/", base_url=BASE, query_string={"q": "revisão_%", "severity": "MEDIUM"})
        self.assertEqual(page.status_code, 200)
        self.assertNotIn(b"different.log", page.data)
        self.assertNotIn(b"more.log", page.data)
        self.assertIn(b"<dd>400</dd>", page.data)
        next_url = re.search(r'href="([^"]+)">Próxima página', page.text)[1]
        second = self.client.get(unescape(next_url), base_url=BASE)
        self.assertIn(rows[0][1], second.text)
        self.assertIn(b"<dd>4</dd>", second.data)
        self.assertNotIn(rows[1][1], second.text)
        report_url = re.search(r'href="(/reports/[^"]+)"', second.text)[1]
        report = self.client.get(unescape(report_url), base_url=BASE)
        self.assertIn("sem registro do hash", report.text)
        self.assertIn("Página 2", report.text)
        self.assertIn("Página anterior", report.text)
        self.assertNotIn("more.log", report.text)

    def test_filters_validate_shape_and_escape_text(self):
        self.login()
        for query in ("severity=UNKNOWN", "q=a&q=b", "severity=HIGH&severity=LOW", "q=%00", "q=" + "a"*161):
            with self.subTest(query=query):
                self.assertEqual(self.client.get("/?" + query, base_url=BASE).status_code, 400)
        page = self.client.get("/", base_url=BASE, query_string={"q": '<tag>"'})
        self.assertIn(b"&lt;tag&gt;", page.data)
        self.assertNotIn(b"<tag>", page.data)

    def test_provenance_hashes_original_bytes_persists_and_follows_deletion(self):
        from hashlib import sha256

        self.login()
        raw = b"\xef\xbb\xbf" + FIXTURE.read_bytes().replace(b"\n", b"\r\n")
        path = self.upload(data=raw).location
        digest = sha256(raw).hexdigest()
        other = create_app(credential=self.credential, database=self.database).test_client()
        self.login(other)
        page = other.get(path, base_url=BASE)
        self.assertIn(digest, page.text)
        self.assertIn(f"{len(raw)} bytes", page.text)
        with other.get(path + "/download", base_url=BASE) as download:
            self.assertIn(digest, download.text)
            self.assertIn("openssh/2", download.text)
        confirmation = re.search(rb'name="confirmation" value="([^"]+)"', page.data)[1].decode()
        response = other.post(path + "/delete", base_url=BASE, headers=ORIGIN,
                              data={"confirmation": confirmation})
        self.assertEqual(response.status_code, 303)
        with closing(sqlite3.connect(self.database)) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM report_provenance").fetchone()[0], 0)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0], 3)

    def test_session_reentry_invalid_inventory_and_removed_resource(self):
        self.login()
        self.assertEqual(self.client.get("/login", base_url=BASE).location, "/")
        self.assertEqual(self.login().location, "/")
        for payload in (b"<other/>", b"<nmaprun>", b"<!DOCTYPE nmaprun><!DOCTYPE nmaprun><nmaprun/>"):
            self.assertEqual(self.upload("inventory.xml", payload).status_code, 400)
        path = "/reports/00000000-0000-0000-0000-000000000000"
        self.assertEqual(self.client.get(path + "/download", base_url=BASE).status_code, 404)
        with closing(sqlite3.connect(self.database)) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM reports").fetchone()[0], 0)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM audit_events WHERE outcome='invalid_input'").fetchone()[0], 3)

    def test_weak_application_credential_is_rejected(self):
        with self.assertRaises(RuntimeError):
            create_app(credential="too-short", database=self.database)

    def test_local_startup_configuration(self):
        from dashboard.app import main
        import os

        with (patch("dashboard.app.os.geteuid", return_value=1000),
              patch("dashboard.app.os.umask") as mask,
              patch.dict(os.environ, APP_TOKEN=self.credential, CYBERAI_SSH_DATA_DIR=str(self.database.parent)),
              patch("sys.argv", ["dashboard", "--port", "5123"]),
              patch("dashboard.app.Flask.run") as run):
            main()
            mask.assert_called_once_with(0o077)
            run.assert_called_once_with(host="127.0.0.1", port=5123, debug=False, threaded=False)
