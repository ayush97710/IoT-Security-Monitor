"""SQLite database layer for the IoT Device Security and Network Monitoring System."""

from __future__ import annotations

import os
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Any, Iterator

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_DB_PATH = os.path.join(BASE_DIR, "database", "iot_security.db")

_EVENT_COND = threading.Condition()
_EVENT_SEQ = 0
_LAST_EVENT_TYPE = "init"


def notify_change(event_type: str = "update") -> int:
    """Wake up connected SSE listeners when database state changes."""
    global _EVENT_SEQ, _LAST_EVENT_TYPE
    with _EVENT_COND:
        _EVENT_SEQ += 1
        _LAST_EVENT_TYPE = event_type
        _EVENT_COND.notify_all()
        return _EVENT_SEQ


def get_event_seq() -> int:
    """Return the current monotonic change sequence number."""
    with _EVENT_COND:
        return _EVENT_SEQ


def wait_for_change(last_seq: int, timeout: float = 15.0) -> tuple[int, str]:
    """Block until a change newer than last_seq occurs or timeout expires."""
    with _EVENT_COND:
        if _EVENT_SEQ <= last_seq:
            _EVENT_COND.wait(timeout=timeout)
        return _EVENT_SEQ, _LAST_EVENT_TYPE


def get_db_path(db_path: str | None = None) -> str:
    """Resolve the active SQLite database path."""
    if db_path:
        return db_path
    return os.environ.get("IOT_DB_PATH", DEFAULT_DB_PATH)


def local_now_iso() -> str:
    """Return a local system timestamp truncated to seconds."""
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def utc_now_iso() -> str:
    """Compatibility alias returning the current local system timestamp."""
    return local_now_iso()


@contextmanager
def get_connection(db_path: str | None = None) -> Iterator[sqlite3.Connection]:
    """Yield a thread-safe SQLite connection with foreign keys enabled."""
    resolved = get_db_path(db_path)
    os.makedirs(os.path.dirname(resolved), exist_ok=True)
    conn = sqlite3.connect(resolved, timeout=15.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA journal_mode = WAL;")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(db_path: str | None = None) -> None:
    """Create database schema and indexes if they do not exist."""
    with get_connection(db_path) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS devices (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                device_id TEXT NOT NULL UNIQUE,
                device_name TEXT NOT NULL,
                ip_address TEXT NOT NULL,
                device_type TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'ONLINE' CHECK (status IN ('ONLINE', 'OFFLINE')),
                security_status TEXT NOT NULL DEFAULT 'NORMAL' CHECK (security_status IN ('NORMAL', 'WARNING', 'SUSPICIOUS')),
                is_simulated INTEGER NOT NULL DEFAULT 1,
                connection_frequency REAL NOT NULL DEFAULT 0.0,
                last_seen TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS network_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                device_id TEXT NOT NULL,
                ip_address TEXT NOT NULL,
                connection_type TEXT NOT NULL,
                activity_status TEXT NOT NULL CHECK (activity_status IN ('NORMAL', 'WARNING', 'SUSPICIOUS', 'FAILED', 'ONLINE', 'OFFLINE')),
                event_description TEXT NOT NULL,
                packet_count INTEGER NOT NULL DEFAULT 1,
                bytes_transferred INTEGER NOT NULL DEFAULT 0,
                is_simulated INTEGER NOT NULL DEFAULT 1,
                timestamp TEXT NOT NULL,
                FOREIGN KEY (device_id) REFERENCES devices(device_id) ON DELETE CASCADE ON UPDATE CASCADE
            );

            CREATE TABLE IF NOT EXISTS security_alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                device_id TEXT NOT NULL,
                device_name TEXT NOT NULL,
                alert_type TEXT NOT NULL,
                severity TEXT NOT NULL CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
                description TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'OPEN' CHECK (status IN ('OPEN', 'RESOLVED')),
                is_simulated INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL,
                resolved_at TEXT,
                FOREIGN KEY (device_id) REFERENCES devices(device_id) ON DELETE CASCADE ON UPDATE CASCADE
            );

            CREATE TABLE IF NOT EXISTS device_metrics (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                device_id TEXT NOT NULL,
                connections_per_min REAL NOT NULL DEFAULT 0.0,
                failed_attempts INTEGER NOT NULL DEFAULT 0,
                avg_bytes REAL NOT NULL DEFAULT 0.0,
                anomaly_score REAL NOT NULL DEFAULT 0.0,
                status_snapshot TEXT NOT NULL DEFAULT 'ONLINE',
                is_simulated INTEGER NOT NULL DEFAULT 1,
                recorded_at TEXT NOT NULL,
                FOREIGN KEY (device_id) REFERENCES devices(device_id) ON DELETE CASCADE ON UPDATE CASCADE
            );

            CREATE TABLE IF NOT EXISTS system_settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_logs_device_ts ON network_logs(device_id, timestamp DESC);
            CREATE INDEX IF NOT EXISTS idx_logs_status_ts ON network_logs(activity_status, timestamp DESC);
            CREATE INDEX IF NOT EXISTS idx_alerts_status_ts ON security_alerts(status, created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_alerts_device ON security_alerts(device_id, created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_metrics_device_ts ON device_metrics(device_id, recorded_at DESC);
            """
        )

        now = utc_now_iso()
        defaults = {
            "simulation_mode": "NORMAL",
            "simulation_interval_sec": "3",
            "freq_threshold_per_min": "12",
            "failed_attempts_threshold": "4",
            "spike_multiplier": "2.5",
            "flapping_threshold": "3",
            "demo_mode": "true",
            "monitoring_scope": os.environ.get("DEFAULT_SCOPE", "REAL_ONLY"),
            "auto_discover_lan": "true",
        }
        for key, value in defaults.items():
            conn.execute(
                """
                INSERT OR IGNORE INTO system_settings (key, value, updated_at)
                VALUES (?, ?, ?)
                """,
                (key, value, now),
            )


def get_settings(db_path: str | None = None) -> dict[str, str]:
    """Return all key-value system settings."""
    with get_connection(db_path) as conn:
        rows = conn.execute("SELECT key, value FROM system_settings").fetchall()
        return {row["key"]: row["value"] for row in rows}


def get_monitoring_scope(db_path: str | None = None) -> str:
    """Return active monitoring scope: ALL, REAL_ONLY, or VIRTUAL_ONLY."""
    scope = get_settings(db_path).get("monitoring_scope", "REAL_ONLY").upper()
    return scope if scope in ("ALL", "REAL_ONLY", "VIRTUAL_ONLY") else "REAL_ONLY"


def scope_to_is_simulated(scope: str | None = None, db_path: str | None = None) -> int | None:
    """Map a scope name to an is_simulated SQL filter (0, 1, or None)."""
    resolved = (scope or get_monitoring_scope(db_path)).upper()
    if resolved == "REAL_ONLY":
        return 0
    if resolved == "VIRTUAL_ONLY":
        return 1
    return None


def update_settings(updates: dict[str, Any], db_path: str | None = None) -> dict[str, str]:
    """Persist setting updates and return the updated settings dictionary."""
    now = utc_now_iso()
    with get_connection(db_path) as conn:
        for key, value in updates.items():
            conn.execute(
                """
                INSERT INTO system_settings (key, value, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
                """,
                (str(key), str(value), now),
            )
    return get_settings(db_path)


def seed_sample_data(db_path: str | None = None, force: bool = False) -> bool:
    """Populate realistic virtual IoT demo data if database is empty (or force=True)."""
    init_db(db_path)
    with get_connection(db_path) as conn:
        existing = conn.execute("SELECT COUNT(*) AS cnt FROM devices").fetchone()["cnt"]
        if existing > 0 and not force:
            return False

        if force:
            conn.execute("DELETE FROM security_alerts")
            conn.execute("DELETE FROM device_metrics")
            conn.execute("DELETE FROM network_logs")
            conn.execute("DELETE FROM devices")

        now_dt = datetime.now()
        now = now_dt.strftime("%Y-%m-%d %H:%M:%S")

        sample_devices = [
            ("SIM-CAM-001", "Virtual Lobby Camera", "192.168.10.21", "Smart Camera", "ONLINE", "NORMAL", 4.2),
            ("SIM-THM-002", "Virtual HVAC Thermostat", "192.168.10.22", "Thermostat", "ONLINE", "NORMAL", 2.0),
            ("SIM-LCK-003", "Virtual Main Entry Lock", "192.168.10.23", "Smart Lock", "ONLINE", "WARNING", 7.5),
            ("SIM-SEN-004", "Virtual Perimeter Motion Sensor", "192.168.10.24", "Motion Sensor", "ONLINE", "NORMAL", 3.1),
            ("SIM-GTW-005", "Virtual Edge IoT Gateway", "192.168.10.10", "Industrial Gateway", "ONLINE", "SUSPICIOUS", 16.4),
            ("SIM-PLG-006", "Virtual Server Rack Smart Plug", "192.168.10.26", "Smart Plug", "OFFLINE", "NORMAL", 0.0),
        ]

        for dev_id, name, ip, dtype, status, sec_status, freq in sample_devices:
            last_seen_dt = now_dt - timedelta(minutes=8 if status == "OFFLINE" else 0)
            conn.execute(
                """
                INSERT INTO devices (
                    device_id, device_name, ip_address, device_type, status,
                    security_status, is_simulated, connection_frequency,
                    last_seen, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?)
                """,
                (
                    dev_id,
                    name,
                    ip,
                    dtype,
                    status,
                    sec_status,
                    freq,
                    last_seen_dt.strftime("%Y-%m-%d %H:%M:%S"),
                    (now_dt - timedelta(hours=12)).strftime("%Y-%m-%d %H:%M:%S"),
                    now,
                ),
            )

        # Generate 45 minutes of realistic baseline logs + metrics across virtual devices
        log_entries: list[tuple[Any, ...]] = []
        metric_entries: list[tuple[Any, ...]] = []

        for step in range(15, 0, -1):
            ts = (now_dt - timedelta(minutes=step * 2)).strftime("%Y-%m-%d %H:%M:%S")
            for dev_id, _, ip, dtype, status, _, base_freq in sample_devices:
                if status == "OFFLINE" and step < 5:
                    continue
                act_status = "NORMAL"
                conn_type = "MQTT" if "Sensor" in dtype or "Thermostat" in dtype else "HTTPS"
                desc = f"[SIMULATED] Routine telemetry heartbeat from {dtype}"
                packets = 8 + (step % 5)
                bytes_tx = 512 + (step * 42)
                failed = 0
                score = 8.0

                if dev_id == "SIM-GTW-005" and step <= 4:
                    act_status = "SUSPICIOUS"
                    conn_type = "TCP"
                    desc = "[SIMULATED] Unusual burst of outbound port-scan style connections detected"
                    packets = 140 + (5 - step) * 25
                    bytes_tx = 18400 + (5 - step) * 2100
                    failed = 3
                    score = 84.0
                elif dev_id == "SIM-LCK-003" and step <= 3:
                    act_status = "FAILED"
                    conn_type = "SSH"
                    desc = "[SIMULATED] Repeated authentication retry attempt on virtual smart lock"
                    packets = 28
                    bytes_tx = 2240
                    failed = 4
                    score = 62.0

                log_entries.append(
                    (dev_id, ip, conn_type, act_status, desc, packets, bytes_tx, 1, ts)
                )
                metric_entries.append(
                    (
                        dev_id,
                        round(base_freq + (1.5 if act_status != "NORMAL" else 0.0), 2),
                        failed,
                        float(bytes_tx),
                        score,
                        "ONLINE" if status == "ONLINE" else "OFFLINE",
                        1,
                        ts,
                    )
                )

        # Add an explicit offline event for SIM-PLG-006
        log_entries.append(
            (
                "SIM-PLG-006",
                "192.168.10.26",
                "MQTT",
                "OFFLINE",
                "[SIMULATED] Virtual smart plug disconnected from simulated broker",
                1,
                0,
                1,
                (now_dt - timedelta(minutes=8)).strftime("%Y-%m-%d %H:%M:%S"),
            )
        )

        conn.executemany(
            """
            INSERT INTO network_logs (
                device_id, ip_address, connection_type, activity_status,
                event_description, packet_count, bytes_transferred, is_simulated, timestamp
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            log_entries,
        )
        conn.executemany(
            """
            INSERT INTO device_metrics (
                device_id, connections_per_min, failed_attempts, avg_bytes,
                anomaly_score, status_snapshot, is_simulated, recorded_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            metric_entries,
        )

        sample_alerts = [
            (
                "SIM-GTW-005",
                "Virtual Edge IoT Gateway",
                "HIGH_CONNECTION_FREQUENCY",
                "HIGH",
                "[SIMULATED] Connection rate (16.4/min) exceeded configured threshold (12/min) with burst TCP traffic.",
                "OPEN",
                1,
                (now_dt - timedelta(minutes=4)).strftime("%Y-%m-%d %H:%M:%S"),
                None,
            ),
            (
                "SIM-LCK-003",
                "Virtual Main Entry Lock",
                "REPEATED_CONNECTION_ATTEMPTS",
                "MEDIUM",
                "[SIMULATED] 4 consecutive failed SSH authentication retries within monitoring window.",
                "OPEN",
                1,
                (now_dt - timedelta(minutes=6)).strftime("%Y-%m-%d %H:%M:%S"),
                None,
            ),
            (
                "SIM-CAM-001",
                "Virtual Lobby Camera",
                "TRAFFIC_SPIKE",
                "LOW",
                "[SIMULATED] Temporary bandwidth increase observed during virtual firmware check.",
                "RESOLVED",
                1,
                (now_dt - timedelta(minutes=52)).strftime("%Y-%m-%d %H:%M:%S"),
                (now_dt - timedelta(minutes=38)).strftime("%Y-%m-%d %H:%M:%S"),
            ),
        ]

        conn.executemany(
            """
            INSERT INTO security_alerts (
                device_id, device_name, alert_type, severity,
                description, status, is_simulated, created_at, resolved_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            sample_alerts,
        )

    return True


def _rows_to_dicts(rows: list[sqlite3.Row]) -> list[dict[str, Any]]:
    return [dict(row) for row in rows]


# --- Device CRUD ---

def get_all_devices(
    search: str = "",
    status: str = "",
    security_status: str = "",
    device_type: str = "",
    is_simulated: int | None = None,
    use_scope: bool = False,
    db_path: str | None = None,
) -> list[dict[str, Any]]:
    """Fetch registered devices with optional filters."""
    query = "SELECT * FROM devices WHERE 1=1"
    params: list[Any] = []

    effective_sim = scope_to_is_simulated(db_path=db_path) if (use_scope and is_simulated is None) else is_simulated
    if effective_sim is not None:
        query += " AND is_simulated = ?"
        params.append(int(effective_sim))

    if search:
        like = f"%{search.strip()}%"
        query += " AND (device_id LIKE ? OR device_name LIKE ? OR ip_address LIKE ? OR device_type LIKE ?)"
        params.extend([like, like, like, like])
    if status:
        query += " AND status = ?"
        params.append(status.upper())
    if security_status:
        query += " AND security_status = ?"
        params.append(security_status.upper())
    if device_type:
        query += " AND device_type = ?"
        params.append(device_type)

    query += " ORDER BY CASE security_status WHEN 'SUSPICIOUS' THEN 0 WHEN 'WARNING' THEN 1 ELSE 2 END, device_id ASC"
    with get_connection(db_path) as conn:
        return _rows_to_dicts(conn.execute(query, params).fetchall())


def get_device_by_id(device_id: str, db_path: str | None = None) -> dict[str, Any] | None:
    """Return a single device by its unique string device_id."""
    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM devices WHERE device_id = ?", (device_id,)
        ).fetchone()
        return dict(row) if row else None


def create_device(data: dict[str, Any], db_path: str | None = None) -> dict[str, Any]:
    """Register a new device in SQLite."""
    now = utc_now_iso()
    status = str(data.get("status", "ONLINE")).upper()
    if status not in ("ONLINE", "OFFLINE"):
        status = "ONLINE"
    sec_status = str(data.get("security_status", "NORMAL")).upper()
    if sec_status not in ("NORMAL", "WARNING", "SUSPICIOUS"):
        sec_status = "NORMAL"

    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO devices (
                device_id, device_name, ip_address, device_type, status,
                security_status, is_simulated, connection_frequency,
                last_seen, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                data["device_id"].strip(),
                data["device_name"].strip(),
                data["ip_address"].strip(),
                data["device_type"].strip(),
                status,
                sec_status,
                int(bool(data.get("is_simulated", 1))),
                float(data.get("connection_frequency", 1.0)),
                now,
                now,
                now,
            ),
        )
        conn.execute(
            """
            INSERT INTO network_logs (
                device_id, ip_address, connection_type, activity_status,
                event_description, packet_count, bytes_transferred, is_simulated, timestamp
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                data["device_id"].strip(),
                data["ip_address"].strip(),
                "SYSTEM",
                status,
                f"{'[SIMULATED]' if int(bool(data.get('is_simulated', 1))) else '[REAL]'} Device '{data['device_name'].strip()}' registered in monitoring inventory",
                1,
                128,
                int(bool(data.get("is_simulated", 1))),
                now,
            ),
        )
    created = get_device_by_id(data["device_id"].strip(), db_path=db_path)
    assert created is not None
    notify_change("device_created")
    return created


def update_device(device_id: str, data: dict[str, Any], db_path: str | None = None) -> dict[str, Any] | None:
    """Update editable fields for an existing device."""
    existing = get_device_by_id(device_id, db_path=db_path)
    if not existing:
        return None

    now = utc_now_iso()
    new_name = str(data.get("device_name", existing["device_name"])).strip()
    new_ip = str(data.get("ip_address", existing["ip_address"])).strip()
    new_type = str(data.get("device_type", existing["device_type"])).strip()
    new_status = str(data.get("status", existing["status"])).upper()
    if new_status not in ("ONLINE", "OFFLINE"):
        new_status = existing["status"]

    with get_connection(db_path) as conn:
        conn.execute(
            """
            UPDATE devices
            SET device_name = ?, ip_address = ?, device_type = ?, status = ?, updated_at = ?
            WHERE device_id = ?
            """,
            (new_name, new_ip, new_type, new_status, now, device_id),
        )
        if new_status != existing["status"]:
            conn.execute(
                """
                INSERT INTO network_logs (
                    device_id, ip_address, connection_type, activity_status,
                    event_description, packet_count, bytes_transferred, is_simulated, timestamp
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    device_id,
                    new_ip,
                    "SYSTEM",
                    new_status,
                    f"Device status manually changed from {existing['status']} to {new_status}",
                    1,
                    64,
                    existing["is_simulated"],
                    now,
                ),
            )
    updated = get_device_by_id(device_id, db_path=db_path)
    notify_change("device_updated")
    return updated


def delete_device(device_id: str, db_path: str | None = None) -> bool:
    """Delete a device and cascade its logs, metrics, and alerts."""
    with get_connection(db_path) as conn:
        cursor = conn.execute("DELETE FROM devices WHERE device_id = ?", (device_id,))
        deleted = cursor.rowcount > 0
    if deleted:
        notify_change("device_deleted")
    return deleted


# --- Logs, Metrics, Alerts ---

def add_network_log(
    device_id: str,
    ip_address: str,
    connection_type: str,
    activity_status: str,
    event_description: str,
    packet_count: int = 1,
    bytes_transferred: int = 256,
    is_simulated: int = 1,
    timestamp: str | None = None,
    db_path: str | None = None,
) -> int:
    """Insert a network activity log entry and update device last_seen."""
    ts = timestamp or utc_now_iso()
    status_norm = activity_status.upper()
    with get_connection(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO network_logs (
                device_id, ip_address, connection_type, activity_status,
                event_description, packet_count, bytes_transferred, is_simulated, timestamp
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                device_id,
                ip_address,
                connection_type.upper(),
                status_norm,
                event_description,
                int(packet_count),
                int(bytes_transferred),
                int(is_simulated),
                ts,
            ),
        )
        if status_norm in ("ONLINE", "OFFLINE"):
            conn.execute(
                "UPDATE devices SET status = ?, last_seen = ?, updated_at = ? WHERE device_id = ?",
                (status_norm, ts, ts, device_id),
            )
        else:
            conn.execute(
                "UPDATE devices SET last_seen = ?, updated_at = ? WHERE device_id = ?",
                (ts, ts, device_id),
            )
        log_id = int(cur.lastrowid)
    notify_change("network_log")
    return log_id


def get_network_logs(
    search: str = "",
    device_id: str = "",
    connection_type: str = "",
    activity_status: str = "",
    page: int = 1,
    per_page: int = 20,
    is_simulated: int | None = None,
    use_scope: bool = False,
    db_path: str | None = None,
) -> dict[str, Any]:
    """Query paginated network logs with search and multi-field filters."""
    page = max(1, int(page))
    per_page = max(1, min(100, int(per_page)))

    where = "WHERE 1=1"
    params: list[Any] = []
    effective_sim = scope_to_is_simulated(db_path=db_path) if (use_scope and is_simulated is None) else is_simulated
    if effective_sim is not None:
        where += " AND is_simulated = ?"
        params.append(int(effective_sim))
    if search:
        like = f"%{search.strip()}%"
        where += " AND (device_id LIKE ? OR ip_address LIKE ? OR event_description LIKE ? OR connection_type LIKE ?)"
        params.extend([like, like, like, like])
    if device_id:
        where += " AND device_id = ?"
        params.append(device_id)
    if connection_type:
        where += " AND connection_type = ?"
        params.append(connection_type.upper())
    if activity_status:
        where += " AND activity_status = ?"
        params.append(activity_status.upper())

    with get_connection(db_path) as conn:
        total = conn.execute(f"SELECT COUNT(*) AS cnt FROM network_logs {where}", params).fetchone()["cnt"]
        offset = (page - 1) * per_page
        rows = conn.execute(
            f"""
            SELECT * FROM network_logs
            {where}
            ORDER BY timestamp DESC, id DESC
            LIMIT ? OFFSET ?
            """,
            [*params, per_page, offset],
        ).fetchall()

    total_pages = max(1, (total + per_page - 1) // per_page)
    return {
        "logs": _rows_to_dicts(rows),
        "total": total,
        "page": page,
        "per_page": per_page,
        "total_pages": total_pages,
    }


def record_device_metric(
    device_id: str,
    connections_per_min: float,
    failed_attempts: int,
    avg_bytes: float,
    anomaly_score: float,
    status_snapshot: str,
    is_simulated: int = 1,
    recorded_at: str | None = None,
    db_path: str | None = None,
) -> None:
    """Insert a time-series metric row and update device connection_frequency."""
    ts = recorded_at or utc_now_iso()
    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO device_metrics (
                device_id, connections_per_min, failed_attempts, avg_bytes,
                anomaly_score, status_snapshot, is_simulated, recorded_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                device_id,
                round(float(connections_per_min), 2),
                int(failed_attempts),
                round(float(avg_bytes), 2),
                round(float(anomaly_score), 2),
                status_snapshot.upper(),
                int(is_simulated),
                ts,
            ),
        )
        conn.execute(
            "UPDATE devices SET connection_frequency = ?, updated_at = ? WHERE device_id = ?",
            (round(float(connections_per_min), 2), ts, device_id),
        )


def get_device_metrics(
    device_id: str,
    limit: int = 30,
    db_path: str | None = None,
) -> list[dict[str, Any]]:
    """Fetch chronological recent metrics for a device."""
    with get_connection(db_path) as conn:
        rows = conn.execute(
            """
            SELECT * FROM device_metrics
            WHERE device_id = ?
            ORDER BY recorded_at DESC, id DESC
            LIMIT ?
            """,
            (device_id, limit),
        ).fetchall()
    return list(reversed(_rows_to_dicts(rows)))


def create_security_alert(
    device_id: str,
    device_name: str,
    alert_type: str,
    severity: str,
    description: str,
    is_simulated: int = 1,
    created_at: str | None = None,
    dedup_minutes: int = 3,
    db_path: str | None = None,
) -> int | None:
    """Create a security alert unless an identical OPEN alert was created recently."""
    ts = created_at or utc_now_iso()
    sev = severity.upper()
    if sev not in ("LOW", "MEDIUM", "HIGH", "CRITICAL"):
        sev = "MEDIUM"

    cutoff = (datetime.now() - timedelta(minutes=dedup_minutes)).strftime("%Y-%m-%d %H:%M:%S")
    with get_connection(db_path) as conn:
        dup = conn.execute(
            """
            SELECT id FROM security_alerts
            WHERE device_id = ? AND alert_type = ? AND status = 'OPEN' AND created_at >= ?
            LIMIT 1
            """,
            (device_id, alert_type, cutoff),
        ).fetchone()
        if dup:
            return None

        cur = conn.execute(
            """
            INSERT INTO security_alerts (
                device_id, device_name, alert_type, severity,
                description, status, is_simulated, created_at, resolved_at
            ) VALUES (?, ?, ?, ?, ?, 'OPEN', ?, ?, NULL)
            """,
            (device_id, device_name, alert_type, sev, description, int(is_simulated), ts),
        )
        sec_level = "SUSPICIOUS" if sev in ("HIGH", "CRITICAL") else "WARNING"
        conn.execute(
            """
            UPDATE devices
            SET security_status = CASE
                WHEN security_status = 'SUSPICIOUS' THEN 'SUSPICIOUS'
                ELSE ?
            END,
            updated_at = ?
            WHERE device_id = ?
            """,
            (sec_level, ts, device_id),
        )
        alert_id = int(cur.lastrowid)
    notify_change("security_alert")
    return alert_id


def get_security_alerts(
    status: str = "",
    severity: str = "",
    device_id: str = "",
    search: str = "",
    limit: int = 200,
    is_simulated: int | None = None,
    use_scope: bool = False,
    db_path: str | None = None,
) -> list[dict[str, Any]]:
    """Query security alerts filtered by status, severity, device, or search string."""
    query = "SELECT * FROM security_alerts WHERE 1=1"
    params: list[Any] = []
    effective_sim = scope_to_is_simulated(db_path=db_path) if (use_scope and is_simulated is None) else is_simulated
    if effective_sim is not None:
        query += " AND is_simulated = ?"
        params.append(int(effective_sim))
    if status:
        query += " AND status = ?"
        params.append(status.upper())
    if severity:
        query += " AND severity = ?"
        params.append(severity.upper())
    if device_id:
        query += " AND device_id = ?"
        params.append(device_id)
    if search:
        like = f"%{search.strip()}%"
        query += " AND (device_id LIKE ? OR device_name LIKE ? OR alert_type LIKE ? OR description LIKE ?)"
        params.extend([like, like, like, like])

    query += " ORDER BY CASE status WHEN 'OPEN' THEN 0 ELSE 1 END, created_at DESC, id DESC LIMIT ?"
    params.append(limit)
    with get_connection(db_path) as conn:
        return _rows_to_dicts(conn.execute(query, params).fetchall())


def resolve_security_alert(alert_id: int, db_path: str | None = None) -> dict[str, Any] | None:
    """Mark an alert as RESOLVED and re-evaluate the device's security_status."""
    now = utc_now_iso()
    with get_connection(db_path) as conn:
        row = conn.execute("SELECT * FROM security_alerts WHERE id = ?", (alert_id,)).fetchone()
        if not row:
            return None
        conn.execute(
            "UPDATE security_alerts SET status = 'RESOLVED', resolved_at = ? WHERE id = ?",
            (now, alert_id),
        )
        dev_id = row["device_id"]
        open_alerts = conn.execute(
            "SELECT severity FROM security_alerts WHERE device_id = ? AND status = 'OPEN'",
            (dev_id,),
        ).fetchall()
        if not open_alerts:
            new_sec = "NORMAL"
        elif any(a["severity"] in ("HIGH", "CRITICAL") for a in open_alerts):
            new_sec = "SUSPICIOUS"
        else:
            new_sec = "WARNING"
        conn.execute(
            "UPDATE devices SET security_status = ?, updated_at = ? WHERE device_id = ?",
            (new_sec, now, dev_id),
        )
        updated = conn.execute("SELECT * FROM security_alerts WHERE id = ?", (alert_id,)).fetchone()
        res = dict(updated) if updated else None
    if res:
        notify_change("alert_resolved")
    return res


def resolve_all_alerts(db_path: str | None = None) -> int:
    """Resolve all OPEN security alerts and reset device security_status to NORMAL."""
    now = utc_now_iso()
    with get_connection(db_path) as conn:
        cur = conn.execute(
            "UPDATE security_alerts SET status = 'RESOLVED', resolved_at = ? WHERE status = 'OPEN'",
            (now,),
        )
        conn.execute("UPDATE devices SET security_status = 'NORMAL', updated_at = ?", (now,))
        count = int(cur.rowcount)
    notify_change("alerts_resolved_all")
    return count


def get_dashboard_summary(db_path: str | None = None, scope: str | None = None) -> dict[str, Any]:
    """Compute live dashboard KPIs, activity time-series, and recent events directly from SQLite."""
    active_scope = (scope or get_monitoring_scope(db_path)).upper()
    sim_filter = scope_to_is_simulated(active_scope, db_path=db_path)
    where_sim = "" if sim_filter is None else "WHERE is_simulated = ?"
    sim_params: list[Any] = [] if sim_filter is None else [sim_filter]

    with get_connection(db_path) as conn:
        device_counts = conn.execute(
            f"""
            SELECT
                COUNT(*) AS total_devices,
                SUM(CASE WHEN status = 'ONLINE' THEN 1 ELSE 0 END) AS online_devices,
                SUM(CASE WHEN status = 'OFFLINE' THEN 1 ELSE 0 END) AS offline_devices,
                SUM(CASE WHEN security_status IN ('WARNING', 'SUSPICIOUS') THEN 1 ELSE 0 END) AS suspicious_devices
            FROM devices
            {where_sim}
            """,
            sim_params,
        ).fetchone()

        alert_counts = conn.execute(
            f"""
            SELECT
                COUNT(*) AS total_alerts,
                SUM(CASE WHEN status = 'OPEN' THEN 1 ELSE 0 END) AS open_alerts,
                SUM(CASE WHEN status = 'OPEN' AND severity = 'CRITICAL' THEN 1 ELSE 0 END) AS critical_alerts,
                SUM(CASE WHEN status = 'OPEN' AND severity = 'HIGH' THEN 1 ELSE 0 END) AS high_alerts
            FROM security_alerts
            {where_sim}
            """,
            sim_params,
        ).fetchone()

        # Group recent network logs by minute (last 20 distinct active buckets)
        series_rows = conn.execute(
            f"""
            SELECT
                substr(timestamp, 12, 5) AS time_bucket,
                substr(timestamp, 1, 16) AS sort_key,
                COUNT(*) AS total_events,
                SUM(CASE WHEN activity_status IN ('SUSPICIOUS', 'FAILED', 'WARNING') THEN 1 ELSE 0 END) AS anomalous_events,
                SUM(packet_count) AS total_packets
            FROM network_logs
            {where_sim}
            GROUP BY sort_key
            ORDER BY sort_key DESC
            LIMIT 20
            """,
            sim_params,
        ).fetchall()

        severity_rows = conn.execute(
            f"""
            SELECT severity, COUNT(*) AS cnt
            FROM security_alerts
            {where_sim}
            GROUP BY severity
            """,
            sim_params,
        ).fetchall()

        recent_alerts = _rows_to_dicts(
            conn.execute(
                f"""
                SELECT * FROM security_alerts
                {where_sim}
                ORDER BY created_at DESC, id DESC
                LIMIT 6
                """,
                sim_params,
            ).fetchall()
        )
        recent_logs = _rows_to_dicts(
            conn.execute(
                f"""
                SELECT * FROM network_logs
                {where_sim}
                ORDER BY timestamp DESC, id DESC
                LIMIT 8
                """,
                sim_params,
            ).fetchall()
        )
        devices = _rows_to_dicts(
            conn.execute(
                f"""
                SELECT * FROM devices
                {where_sim}
                ORDER BY CASE security_status WHEN 'SUSPICIOUS' THEN 0 WHEN 'WARNING' THEN 1 ELSE 2 END, device_id ASC
                """,
                sim_params,
            ).fetchall()
        )

    series = list(reversed(_rows_to_dicts(series_rows)))
    sev_map = {"LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0}
    for row in severity_rows:
        sev_map[row["severity"]] = row["cnt"]

    return {
        "monitoring_scope": active_scope,
        "kpis": {
            "total_devices": device_counts["total_devices"] or 0,
            "online_devices": device_counts["online_devices"] or 0,
            "offline_devices": device_counts["offline_devices"] or 0,
            "suspicious_devices": device_counts["suspicious_devices"] or 0,
            "total_alerts": alert_counts["total_alerts"] or 0,
            "open_alerts": alert_counts["open_alerts"] or 0,
            "critical_alerts": alert_counts["critical_alerts"] or 0,
            "high_alerts": alert_counts["high_alerts"] or 0,
        },
        "activity_series": series,
        "severity_breakdown": sev_map,
        "recent_alerts": recent_alerts,
        "recent_logs": recent_logs,
        "devices": devices,
    }
