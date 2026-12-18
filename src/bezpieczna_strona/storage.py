"""Scan history in SQLite (standard library only).

Three tables: `scans` (one scanner run), `findings` (its findings after the risk
assessment) and `instances` (every place a finding was seen). The stored instances
are the training data for the ML classifier.
"""

from __future__ import annotations
import json
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from bezpieczna_strona.domain import Confidence, Finding, Instance, Location, Severity, Verdict


class Storage:
    """Usage: with Storage("scans.db") as db: scan_id = db.save_scan(target, findings)"""

    def __init__(self, path: str | Path) -> None:
        self._connection = sqlite3.connect(str(path))
        self._connection.execute("PRAGMA foreign_keys = ON")
        if str(path) != ":memory:":
            self._connection.execute("PRAGMA journal_mode = WAL")
            self._connection.execute("PRAGMA synchronous = NORMAL")
            self._connection.execute("PRAGMA busy_timeout = 5000")
        self._connection.executescript(_SCHEMA)
        columns = {row[1] for row in self._connection.execute("PRAGMA table_info(scans)")}
        if "mode" not in columns:  # bazy sprzed zapisywania trybu skanu
            self._connection.execute("ALTER TABLE scans ADD COLUMN mode TEXT")
        if "duration_sec" not in columns:
            self._connection.execute("ALTER TABLE scans ADD COLUMN duration_sec INTEGER")
        if "options_json" not in columns:
            self._connection.execute("ALTER TABLE scans ADD COLUMN options_json TEXT")

    def save_scan(
        self,
        target: str,
        findings: list[Finding],
        mode: str | None = None,
        created_at: str | None = None,
        duration_sec: int | None = None,
        options: dict | None = None,
    ) -> int:
        """Save the scan and its findings in one transaction. Returns the scan id.

        `mode` is the scan mode (baseline, focused, full) or None when it is unknown.
        """
        created_at = created_at or datetime.now(timezone.utc).isoformat(timespec="seconds")
        options_json = json.dumps(options, ensure_ascii=False, separators=(",", ":")) if options else None
        with self._connection:
            cursor = self._connection.execute(
                "INSERT INTO scans (target, created_at, mode, duration_sec, options_json) VALUES (?, ?, ?, ?, ?)",
                (target, created_at, mode, duration_sec, options_json),
            )
            scan_id = cursor.lastrowid
            placeholders = ", ".join("?" * (len(_FINDING_COLUMNS) + 1))
            for finding in findings:
                cursor = self._connection.execute(
                    f"INSERT INTO findings (scan_id, {_COLUMN_LIST}) VALUES ({placeholders})",
                    (scan_id, *_finding_to_row(finding)),
                )
                self._connection.executemany(
                    "INSERT INTO instances (finding_id, uri, method, param, attack, evidence, other_info) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    [(cursor.lastrowid, *_instance_to_row(instance)) for instance in finding.instances],
                )
        return scan_id

    def find_duplicate_scan(
        self,
        target: str,
        findings: list[Finding],
        mode: str | None = None,
        created_at: str | None = None,
    ) -> int | None:
        """Return existing scan_id if an identical scan is already stored, otherwise None."""
        norm_target = _normalize_target_key(target)
        norm_mode = (mode or "").strip().lower()
        target_sig = _findings_signature(findings)

        if created_at:
            rows = self._connection.execute(
                "SELECT id, target, mode FROM scans WHERE created_at = ? ORDER BY id ASC",
                (created_at,),
            ).fetchall()
        else:
            rows = self._connection.execute(
                "SELECT id, target, mode FROM scans ORDER BY id DESC LIMIT 50",
            ).fetchall()

        for scan_id, row_target, row_mode in rows:
            if _normalize_target_key(row_target) != norm_target:
                continue
            if norm_mode and (row_mode or "").strip().lower() not in ("", norm_mode):
                continue
            existing_findings = self.load_findings(scan_id)
            if _findings_signature(existing_findings) == target_sig:
                return scan_id
        return None

    def load_findings(self, scan_id: int) -> list[Finding]:
        """Real findings by rank first, then the filtered ones."""
        rows = self._connection.execute(
            f"SELECT id, {_COLUMN_LIST} FROM findings WHERE scan_id = ? "
            "ORDER BY rank IS NULL, rank, id",
            (scan_id,),
        ).fetchall()
        return [_row_to_finding(row[1:], self._load_instances(row[0])) for row in rows]

    def _load_instances(self, finding_id: int) -> tuple[Instance, ...]:
        rows = self._connection.execute(
            "SELECT uri, method, param, attack, evidence, other_info FROM instances "
            "WHERE finding_id = ? ORDER BY id",
            (finding_id,),
        ).fetchall()
        return tuple(_row_to_instance(row) for row in rows)

    def scan_target(self, scan_id: int) -> str | None:
        row = self._connection.execute(
            "SELECT target FROM scans WHERE id = ?", (scan_id,)
        ).fetchone()
        return row[0] if row else None

    def delete_scan(self, scan_id: int) -> bool:
        """Delete a scan and its findings/instances. Returns False if it did not exist."""
        with self._connection:
            cursor = self._connection.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
        return cursor.rowcount > 0

    def list_scans(self) -> list[ScanSummary]:
        """Newest first."""
        rows = self._connection.execute(
            """
            SELECT s.id, s.target, s.created_at,
                   COUNT(f.id),
                   COALESCE(SUM(f.verdict = ?), 0),
                   s.mode,
                   s.duration_sec,
                   s.options_json
            FROM scans s LEFT JOIN findings f ON f.scan_id = s.id
            GROUP BY s.id ORDER BY s.created_at DESC, s.id DESC
            """,
            (int(Verdict.REAL),),
        ).fetchall()
        summaries: list[ScanSummary] = []
        for scan_id, target, created_at, finding_count, real_count, mode, duration_sec, options_json in rows:
            parsed_opts: dict | None = None
            if options_json:
                try:
                    raw_opts = json.loads(options_json)
                    if isinstance(raw_opts, dict):
                        parsed_opts = raw_opts
                except ValueError:
                    parsed_opts = None
            summaries.append(
                ScanSummary(
                    id=scan_id,
                    target=target,
                    created_at=created_at,
                    finding_count=finding_count,
                    real_count=real_count,
                    mode=mode,
                    duration_sec=duration_sec,
                    options=parsed_opts,
                )
            )
        return summaries

    def close(self) -> None:
        self._connection.close()

    def __enter__(self) -> Storage:
        return self

    def __exit__(self, *exc_info) -> None:
        self.close()


@dataclass(frozen=True, slots=True)
class ScanSummary:
    id: int
    target: str
    created_at: str
    finding_count: int
    real_count: int
    mode: str | None = None
    duration_sec: int | None = None
    options: dict | None = None


def _normalize_target_key(target: str) -> str:
    return (target or "").strip().rstrip("/").lower()


def _findings_signature(findings: list[Finding]) -> tuple:
    return tuple(
        sorted(
            (
                f.rule_id,
                f.name,
                int(f.severity),
                int(f.confidence),
                f.location.uri,
                f.location.method,
                f.location.param,
                f.occurrences,
                None if f.verdict is None else int(f.verdict),
            )
            for f in findings
        )
    )


def _finding_to_row(finding: Finding) -> tuple:
    return (
        finding.rule_id, finding.name, int(finding.severity), int(finding.confidence),
        finding.location.uri, finding.location.method, finding.location.param,
        finding.cwe_id, finding.wasc_id, finding.description, finding.solution,
        finding.occurrences, finding.attack, finding.evidence,
        None if finding.verdict is None else int(finding.verdict), finding.rank,
    )


def _instance_to_row(instance: Instance) -> tuple:
    return (
        instance.location.uri, instance.location.method, instance.location.param,
        instance.attack, instance.evidence, instance.other_info,
    )


def _row_to_instance(row: tuple) -> Instance:
    uri, method, param, attack, evidence, other_info = row
    return Instance(Location(uri=uri, method=method, param=param), attack, evidence, other_info)


def _row_to_finding(row: tuple, instances: tuple[Instance, ...]) -> Finding:
    (rule_id, name, severity, confidence, uri, method, param, cwe_id, wasc_id,
     description, solution, occurrences, attack, evidence, verdict, rank) = row
    return Finding(
        rule_id=rule_id,
        name=name,
        severity=Severity(severity),
        confidence=Confidence(confidence),
        location=Location(uri=uri, method=method, param=param),
        cwe_id=cwe_id,
        wasc_id=wasc_id,
        description=description,
        solution=solution,
        occurrences=occurrences,
        attack=attack,
        evidence=evidence,
        instances=instances,
        verdict=None if verdict is None else Verdict(verdict),
        rank=rank,
    )


_SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    target       TEXT    NOT NULL,
    created_at   TEXT    NOT NULL,
    mode         TEXT,
    duration_sec INTEGER,
    options_json TEXT
);
CREATE INDEX IF NOT EXISTS idx_scans_target_created ON scans(target, created_at DESC);
CREATE TABLE IF NOT EXISTS findings (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id     INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    rule_id     TEXT    NOT NULL,
    name        TEXT    NOT NULL,
    severity    INTEGER NOT NULL,
    confidence  INTEGER NOT NULL,
    uri         TEXT    NOT NULL,
    method      TEXT    NOT NULL,
    param       TEXT    NOT NULL,
    cwe_id      INTEGER,
    wasc_id     INTEGER,
    description TEXT    NOT NULL,
    solution    TEXT    NOT NULL,
    occurrences INTEGER NOT NULL,
    attack      TEXT    NOT NULL,
    evidence    TEXT    NOT NULL,
    verdict     INTEGER,
    rank        INTEGER
);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_scan_verdict ON findings(scan_id, verdict);
CREATE TABLE IF NOT EXISTS instances (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id  INTEGER NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    uri         TEXT    NOT NULL,
    method      TEXT    NOT NULL,
    param       TEXT    NOT NULL,
    attack      TEXT    NOT NULL,
    evidence    TEXT    NOT NULL,
    other_info  TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_instances_finding ON instances(finding_id);
"""

_FINDING_COLUMNS = (
    "rule_id", "name", "severity", "confidence", "uri", "method", "param", "cwe_id", "wasc_id",
    "description", "solution", "occurrences", "attack", "evidence", "verdict", "rank",
)
_COLUMN_LIST = ", ".join(_FINDING_COLUMNS)
