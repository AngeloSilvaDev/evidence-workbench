"""Persist each analysis and its report as one SQLite record."""

from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
import sqlite3
from uuid import uuid4

PAGE_SIZE = 100


class ReportStore:
    def __init__(self, database: Path):
        self.database = database
        database.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        database.touch(mode=0o600, exist_ok=True)
        with closing(self.connect()) as connection, connection:
            connection.execute(
                """CREATE TABLE IF NOT EXISTS reports (
                    id TEXT PRIMARY KEY,
                    filename TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    severity TEXT NOT NULL CHECK (severity IN ('INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
                    alert_count INTEGER NOT NULL CHECK (alert_count >= 0),
                    body TEXT NOT NULL
                )"""
            )

            connection.execute("CREATE INDEX IF NOT EXISTS reports_created ON reports(created_at)")
            connection.execute(
                "CREATE INDEX IF NOT EXISTS reports_severity_created ON reports(severity, created_at)"
            )
            connection.execute(
                """CREATE TABLE IF NOT EXISTS report_provenance (
                    report_id TEXT PRIMARY KEY REFERENCES reports(id) ON DELETE CASCADE,
                    source_sha256 TEXT NOT NULL CHECK (length(source_sha256) = 64),
                    source_size INTEGER NOT NULL CHECK (source_size >= 0),
                    parser TEXT NOT NULL
                )"""
            )
            connection.execute(
                """CREATE TABLE IF NOT EXISTS audit_events (
                    id INTEGER PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    operator_session TEXT NOT NULL,
                    action TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    approval TEXT NOT NULL,
                    outcome TEXT NOT NULL,
                    report_id TEXT
                )"""
            )

    @staticmethod
    def record(connection, actor, action, scope, approval, outcome, report_id=None):
        connection.execute(
            """INSERT INTO audit_events
               (created_at, operator_session, action, scope, approval, outcome, report_id)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
             actor, action, scope, approval, outcome, report_id),
        )

    def audit(self, actor, action, scope, approval, outcome, report_id=None):
        with closing(self.connect()) as connection, connection:
            self.record(connection, actor, action, scope, approval, outcome, report_id)

    def connect(self):
        connection = sqlite3.connect(self.database)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA secure_delete = ON")
        connection.execute("PRAGMA foreign_keys = ON")
        return connection

    def save(self, filename, severity, alert_count, body, *, actor, scope, provenance=None):
        report_id = str(uuid4())
        created_at = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
        with closing(self.connect()) as connection, connection:
            connection.execute(
                """INSERT INTO reports (id, filename, created_at, severity, alert_count, body)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (report_id, filename, created_at, severity, alert_count, body),
            )
            if provenance is not None:
                connection.execute(
                    """INSERT INTO report_provenance (report_id, source_sha256, source_size, parser)
                       VALUES (?, ?, ?, ?)""",
                    (report_id, *provenance),
                )
            self.record(connection, actor, "analyze", scope, "operator_submission", "completed", report_id)
        return report_id

    def recent(self, page=1, *, query="", severity=""):
        """Fetch one page plus a lookahead row. Treat wildcard characters literally."""
        conditions = []
        parameters = []
        if severity:
            conditions.append("severity = ?")
            parameters.append(severity)
        if query:
            conditions.append("instr(casefold(filename), ?) > 0")
            parameters.append(query.casefold())
        where = " WHERE " + " AND ".join(conditions) if conditions else ""
        parameters.extend([PAGE_SIZE + 1, (page - 1) * PAGE_SIZE])
        with closing(self.connect()) as connection:
            if query:
                connection.create_function("casefold", 1, str.casefold)
            return connection.execute(
                "SELECT id, filename, created_at, severity, alert_count FROM reports"
                + where + " ORDER BY created_at DESC, rowid DESC LIMIT ? OFFSET ?",
                parameters,
            ).fetchall()

    def get(self, report_id):
        with closing(self.connect()) as connection:
            return connection.execute(
                """SELECT reports.*, source_sha256, source_size, parser
                   FROM reports LEFT JOIN report_provenance ON reports.id = report_provenance.report_id
                   WHERE reports.id = ?""", (report_id,)
            ).fetchone()

    def delete(self, report_id, *, actor):
        with closing(self.connect()) as connection, connection:
            deleted = connection.execute(
                "DELETE FROM reports WHERE id = ?", (report_id,)
            ).rowcount > 0
            outcome = "completed" if deleted else "not_found"
            self.record(connection, actor, "delete", "report", "confirmed", outcome, report_id)
            return deleted
