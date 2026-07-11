"""
Alert Database - Persistent SQLite storage for alert history

Author: Nnaemeka Duru
Email: emekaduru09@gmail.com

Stores processed alerts for historical tracking, trend analysis, and
cross-run deduplication. Uses only the Python standard library (sqlite3).
"""

import os
import json
import sqlite3
import logging
import hashlib
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Any, Optional

logger = logging.getLogger(__name__)

DEFAULT_DB_PATH = os.getenv('WAZUH_DB_PATH', 'wazuh_alerts.db')


class AlertDatabase:
    """SQLite-backed store for processed Wazuh alerts."""

    def __init__(self, db_path: str = DEFAULT_DB_PATH):
        self.db_path = db_path
        self.conn = sqlite3.connect(self.db_path)
        self.conn.row_factory = sqlite3.Row
        # WAL mode lets the dashboard (readers) and monitor daemon (writer)
        # access the database concurrently without SQLITE_BUSY errors.
        self.conn.execute("PRAGMA journal_mode=WAL")
        self._init_schema()

    def _init_schema(self) -> None:
        """Create tables and indexes if they do not exist."""
        self.conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS alerts (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                fingerprint     TEXT UNIQUE,
                timestamp       TEXT,
                rule_id         TEXT,
                rule_description TEXT,
                agent_name      TEXT,
                agent_ip        TEXT,
                source_ip       TEXT,
                severity        TEXT,
                level           INTEGER,
                threats         TEXT,
                mitre_tactics   TEXT,
                ingested_at     TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
            CREATE INDEX IF NOT EXISTS idx_alerts_agent    ON alerts(agent_name);
            CREATE INDEX IF NOT EXISTS idx_alerts_ingested ON alerts(ingested_at);
            CREATE INDEX IF NOT EXISTS idx_alerts_rule     ON alerts(rule_id);
            """
        )
        self.conn.commit()

    @staticmethod
    def _fingerprint(alert: Dict[str, Any]) -> str:
        """
        Build a stable fingerprint so the same alert isn't stored twice
        across monitoring runs. Based on rule, agent, source, and timestamp.
        """
        key = "|".join([
            str(alert.get('rule_id', '')),
            str(alert.get('agent_name', '')),
            str(alert.get('source_ip', '')),
            str(alert.get('timestamp', '')),
        ])
        return hashlib.sha256(key.encode('utf-8')).hexdigest()

    def save_alerts(self, alerts: List[Dict[str, Any]]) -> int:
        """
        Persist processed alerts, skipping duplicates.

        Returns:
            Number of new rows inserted.
        """
        inserted = 0
        now = datetime.now(timezone.utc).isoformat()

        for alert in alerts:
            fingerprint = self._fingerprint(alert)
            try:
                self.conn.execute(
                    """
                    INSERT INTO alerts (
                        fingerprint, timestamp, rule_id, rule_description,
                        agent_name, agent_ip, source_ip, severity, level,
                        threats, mitre_tactics, ingested_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        fingerprint,
                        alert.get('timestamp', ''),
                        str(alert.get('rule_id', '')),
                        alert.get('rule_description', ''),
                        alert.get('agent_name', ''),
                        alert.get('agent_ip', ''),
                        alert.get('source_ip', ''),
                        alert.get('severity', ''),
                        int(alert.get('level', 0) or 0),
                        json.dumps(alert.get('threats', [])),
                        json.dumps(alert.get('mitre_tactics', [])),
                        now,
                    ),
                )
                inserted += 1
            except sqlite3.IntegrityError:
                # Duplicate fingerprint — already stored.
                continue

        self.conn.commit()
        logger.info(f"Saved {inserted} new alerts to {self.db_path} "
                    f"({len(alerts) - inserted} duplicates skipped)")
        return inserted

    def _row_to_dict(self, row: sqlite3.Row) -> Dict[str, Any]:
        alert = dict(row)
        alert['threats'] = json.loads(alert.get('threats') or '[]')
        alert['mitre_tactics'] = json.loads(alert.get('mitre_tactics') or '[]')
        return alert

    def get_recent_alerts(self, limit: int = 100, offset: int = 0,
                          severity: Optional[str] = None) -> List[Dict[str, Any]]:
        """Return the most recently ingested alerts, newest first."""
        query = "SELECT * FROM alerts"
        params: List[Any] = []
        if severity:
            query += " WHERE severity = ?"
            params.append(severity)
        query += " ORDER BY ingested_at DESC, id DESC LIMIT ? OFFSET ?"
        params.extend([limit, offset])

        rows = self.conn.execute(query, params).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def count_alerts(self, severity: Optional[str] = None) -> int:
        """Count stored alerts, optionally filtered by severity."""
        if severity:
            row = self.conn.execute(
                "SELECT COUNT(*) AS n FROM alerts WHERE severity = ?", (severity,)
            ).fetchone()
        else:
            row = self.conn.execute("SELECT COUNT(*) AS n FROM alerts").fetchone()
        return row['n']

    def get_severity_counts(self) -> Dict[str, int]:
        """Return total stored alert counts grouped by severity."""
        rows = self.conn.execute(
            "SELECT severity, COUNT(*) AS n FROM alerts GROUP BY severity"
        ).fetchall()
        counts = {r['severity']: r['n'] for r in rows}
        counts['total'] = sum(counts.values())
        return counts

    def get_daily_trend(self, days: int = 7) -> List[Dict[str, Any]]:
        """
        Return per-day alert counts for the last `days` days, based on the
        ingestion date. Useful for trend charts.
        """
        since = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
        rows = self.conn.execute(
            """
            SELECT substr(ingested_at, 1, 10) AS day, COUNT(*) AS n
            FROM alerts
            WHERE ingested_at >= ?
            GROUP BY day
            ORDER BY day ASC
            """,
            (since,),
        ).fetchall()
        return [{'day': r['day'], 'count': r['n']} for r in rows]

    def get_top_agents(self, limit: int = 10) -> List[Dict[str, Any]]:
        """Return agents with the most stored alerts."""
        rows = self.conn.execute(
            """
            SELECT agent_name, COUNT(*) AS n FROM alerts
            GROUP BY agent_name ORDER BY n DESC LIMIT ?
            """,
            (limit,),
        ).fetchall()
        return [{'agent_name': r['agent_name'], 'count': r['n']} for r in rows]

    def total_count(self) -> int:
        return self.conn.execute("SELECT COUNT(*) AS n FROM alerts").fetchone()['n']

    def close(self) -> None:
        self.conn.close()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
