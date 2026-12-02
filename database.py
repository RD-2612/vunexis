"""SQLite database manager for VULNEXIS scan history, findings, and audit logs."""

import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

DB_PATH = Path(__file__).resolve().parent / "vulnexis.db"
IST = timezone(timedelta(hours=5, minutes=30))


def get_connection(db_path: Path = DB_PATH) -> sqlite3.Connection:
    """Open a SQLite connection with row dictionary access enabled."""
    conn = sqlite3.connect(str(db_path), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_db(db_path: Path = DB_PATH) -> None:
    """Create VULNEXIS database tables and apply lightweight column migrations."""
    with get_connection(db_path) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target_url TEXT NOT NULL,
                normalized_url TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'running',
                progress INTEGER NOT NULL DEFAULT 0,
                current_check TEXT DEFAULT 'Initializing',
                checks_json TEXT NOT NULL DEFAULT '[]',
                header_results_json TEXT NOT NULL DEFAULT '[]',
                ssl_details_json TEXT NOT NULL DEFAULT '{}',
                security_score INTEGER DEFAULT 100,
                risk_grade TEXT DEFAULT 'A',
                assessment_summary TEXT DEFAULT '',
                requests_sent INTEGER DEFAULT 0,
                duration_seconds REAL DEFAULT 0.0,
                http_status INTEGER,
                ssl_status TEXT DEFAULT 'Unknown',
                error_message TEXT,
                created_at TEXT NOT NULL,
                completed_at TEXT
            );

            CREATE TABLE IF NOT EXISTS vulnerabilities (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                name TEXT NOT NULL,
                category TEXT NOT NULL,
                severity TEXT NOT NULL,
                confidence TEXT NOT NULL DEFAULT 'Potential',
                affected_endpoint TEXT NOT NULL,
                description TEXT NOT NULL,
                evidence TEXT NOT NULL,
                impact TEXT NOT NULL,
                recommendation TEXT NOT NULL,
                FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS scan_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER,
                event_type TEXT NOT NULL,
                target_url TEXT NOT NULL,
                message TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE SET NULL
            );
            """
        )

        # Safe migration for existing databases created prior to v1.1 columns
        existing_cols = {
            row["name"] for row in conn.execute("PRAGMA table_info(scans)").fetchall()
        }
        if "header_results_json" not in existing_cols:
            conn.execute("ALTER TABLE scans ADD COLUMN header_results_json TEXT NOT NULL DEFAULT '[]'")
        if "ssl_details_json" not in existing_cols:
            conn.execute("ALTER TABLE scans ADD COLUMN ssl_details_json TEXT NOT NULL DEFAULT '{}'")

        conn.execute(
            "UPDATE scans SET status = 'failed', current_check = 'Interrupted', "
            "error_message = 'Server restarted before scan completed.' WHERE status = 'running'"
        )

        _migrate_utc_timestamps_to_ist(conn)


def _utc_str_to_ist(ts: Optional[str]) -> Optional[str]:
    """Convert legacy UTC timestamp strings to Indian Standard Time (IST)."""
    if not ts or not ts.endswith(" UTC"):
        return ts
    try:
        dt = datetime.strptime(ts, "%Y-%m-%d %H:%M:%S UTC").replace(tzinfo=timezone.utc)
        return dt.astimezone(IST).strftime("%Y-%m-%d %I:%M:%S %p IST")
    except ValueError:
        return ts


def _migrate_utc_timestamps_to_ist(conn: sqlite3.Connection) -> None:
    """Upgrade any stored UTC timestamps in scans and scan_logs to IST."""
    for row in conn.execute("SELECT id, created_at, completed_at FROM scans").fetchall():
        new_created = _utc_str_to_ist(row["created_at"])
        new_completed = _utc_str_to_ist(row["completed_at"])
        if new_created != row["created_at"] or new_completed != row["completed_at"]:
            conn.execute(
                "UPDATE scans SET created_at = ?, completed_at = ? WHERE id = ?",
                (new_created, new_completed, row["id"]),
            )
    for row in conn.execute("SELECT id, created_at FROM scan_logs").fetchall():
        new_created = _utc_str_to_ist(row["created_at"])
        if new_created != row["created_at"]:
            conn.execute(
                "UPDATE scan_logs SET created_at = ? WHERE id = ?",
                (new_created, row["id"]),
            )


def ist_now_str() -> str:
    """Return the current Indian Standard Time (IST, UTC+05:30) timestamp string."""
    return datetime.now(IST).strftime("%Y-%m-%d %I:%M:%S %p IST")


def count_running_scans(db_path: Path = DB_PATH) -> int:
    """Return the number of scans currently in 'running' state."""
    with get_connection(db_path) as conn:
        row = conn.execute("SELECT COUNT(*) AS cnt FROM scans WHERE status = 'running'").fetchone()
        return int(row["cnt"]) if row else 0


def create_scan(target_url: str, normalized_url: str, checks: List[Dict[str, Any]], db_path: Path = DB_PATH) -> int:
    """Insert a new scan record and return its primary key."""
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO scans (target_url, normalized_url, status, progress, current_check, checks_json, created_at)
            VALUES (?, ?, 'running', 0, 'Validating Target URL', ?, ?)
            """,
            (target_url, normalized_url, json.dumps(checks), ist_now_str()),
        )
        return int(cursor.lastrowid)


def update_scan_progress(
    scan_id: int,
    progress: int,
    current_check: str,
    checks: List[Dict[str, Any]],
    requests_sent: int = 0,
    db_path: Path = DB_PATH,
) -> None:
    """Update live progress and check statuses for an active scan."""
    with get_connection(db_path) as conn:
        conn.execute(
            """
            UPDATE scans
            SET progress = ?, current_check = ?, checks_json = ?, requests_sent = ?
            WHERE id = ?
            """,
            (progress, current_check, json.dumps(checks), requests_sent, scan_id),
        )


def complete_scan(
    scan_id: int,
    status: str,
    security_score: int,
    risk_grade: str,
    assessment_summary: str,
    checks: List[Dict[str, Any]],
    requests_sent: int,
    duration_seconds: float,
    http_status: Optional[int],
    ssl_status: str,
    header_results: Optional[List[Dict[str, Any]]] = None,
    ssl_details: Optional[Dict[str, Any]] = None,
    error_message: Optional[str] = None,
    db_path: Path = DB_PATH,
) -> None:
    """Finalize a scan record with summary metrics, header matrix, and SSL metadata."""
    with get_connection(db_path) as conn:
        conn.execute(
            """
            UPDATE scans
            SET status = ?, progress = 100, current_check = ?, checks_json = ?,
                header_results_json = ?, ssl_details_json = ?,
                security_score = ?, risk_grade = ?, assessment_summary = ?,
                requests_sent = ?, duration_seconds = ?, http_status = ?,
                ssl_status = ?, error_message = ?, completed_at = ?
            WHERE id = ?
            """,
            (
                status,
                "Completed" if status == "completed" else "Failed",
                json.dumps(checks),
                json.dumps(header_results or []),
                json.dumps(ssl_details or {}),
                security_score,
                risk_grade,
                assessment_summary,
                requests_sent,
                round(duration_seconds, 2),
                http_status,
                ssl_status,
                error_message,
                ist_now_str(),
                scan_id,
            ),
        )


def add_vulnerabilities(scan_id: int, findings: List[Dict[str, Any]], db_path: Path = DB_PATH) -> None:
    """Persist detected vulnerabilities for a completed scan."""
    if not findings:
        return
    with get_connection(db_path) as conn:
        conn.executemany(
            """
            INSERT INTO vulnerabilities (
                scan_id, name, category, severity, confidence,
                affected_endpoint, description, evidence, impact, recommendation
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    scan_id,
                    f["name"],
                    f["category"],
                    f["severity"],
                    f.get("confidence", "Potential"),
                    f["affected_endpoint"],
                    f["description"],
                    f["evidence"],
                    f["impact"],
                    f["recommendation"],
                )
                for f in findings
            ],
        )


def log_event(
    event_type: str,
    target_url: str,
    message: str,
    scan_id: Optional[int] = None,
    db_path: Path = DB_PATH,
) -> None:
    """Write an audit log entry for accountability without storing sensitive secrets."""
    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO scan_logs (scan_id, event_type, target_url, message, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (scan_id, event_type, target_url, message, ist_now_str()),
        )


def _severity_counts(findings: List[Dict[str, Any]]) -> Dict[str, int]:
    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Informational": 0}
    for item in findings:
        sev = item.get("severity", "Informational")
        counts[sev] = counts.get(sev, 0) + 1
    counts["total"] = len(findings)
    return counts


def _hydrate_scan_row(row: sqlite3.Row) -> Dict[str, Any]:
    scan = dict(row)
    scan["checks"] = json.loads(scan.pop("checks_json", "[]") or "[]")
    scan["header_results"] = json.loads(scan.pop("header_results_json", "[]") or "[]")
    scan["ssl_details"] = json.loads(scan.pop("ssl_details_json", "{}") or "{}")
    return scan


def get_scan(scan_id: int, db_path: Path = DB_PATH) -> Optional[Dict[str, Any]]:
    """Fetch a single scan with its vulnerabilities and severity breakdown."""
    with get_connection(db_path) as conn:
        row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        if not row:
            return None
        vulns = [
            dict(v)
            for v in conn.execute(
                "SELECT * FROM vulnerabilities WHERE scan_id = ? ORDER BY id ASC",
                (scan_id,),
            ).fetchall()
        ]
    scan = _hydrate_scan_row(row)
    scan["vulnerabilities"] = vulns
    scan["counts"] = _severity_counts(vulns)
    return scan


def list_scans(limit: int = 50, db_path: Path = DB_PATH) -> List[Dict[str, Any]]:
    """Return scan history ordered newest-first with severity summaries."""
    with get_connection(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
        results: List[Dict[str, Any]] = []
        for row in rows:
            scan = _hydrate_scan_row(row)
            vulns = [
                dict(v)
                for v in conn.execute(
                    "SELECT severity FROM vulnerabilities WHERE scan_id = ?",
                    (scan["id"],),
                ).fetchall()
            ]
            scan["counts"] = _severity_counts(vulns)
            results.append(scan)
    return results


def delete_scan(scan_id: int, db_path: Path = DB_PATH) -> bool:
    """Delete a scan record and its associated vulnerabilities."""
    with get_connection(db_path) as conn:
        cur = conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
        return cur.rowcount > 0


def list_logs(limit: int = 100, db_path: Path = DB_PATH) -> List[Dict[str, Any]]:
    """Return recent scan audit logs."""
    with get_connection(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM scan_logs ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    return [dict(r) for r in rows]
