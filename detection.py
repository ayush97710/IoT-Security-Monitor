"""Rule-based and statistical anomaly detection engine using Pandas and NumPy."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

import numpy as np
import pandas as pd

import database as db


def _load_thresholds(settings: dict[str, str] | None = None, db_path: str | None = None) -> dict[str, float]:
    cfg = settings if settings is not None else db.get_settings(db_path)
    return {
        "freq_threshold": float(cfg.get("freq_threshold_per_min", 12)),
        "failed_threshold": float(cfg.get("failed_attempts_threshold", 4)),
        "spike_multiplier": float(cfg.get("spike_multiplier", 2.5)),
        "flapping_threshold": float(cfg.get("flapping_threshold", 3)),
    }


def _fetch_recent_logs_df(
    device_id: str | None = None,
    window_minutes: int = 30,
    db_path: str | None = None,
) -> pd.DataFrame:
    """Load recent network logs into a Pandas DataFrame."""
    cutoff = (datetime.now() - timedelta(minutes=window_minutes)).strftime("%Y-%m-%d %H:%M:%S")
    query = "SELECT * FROM network_logs WHERE timestamp >= ?"
    params: list[Any] = [cutoff]
    if device_id:
        query += " AND device_id = ?"
        params.append(device_id)
    query += " ORDER BY timestamp ASC, id ASC"

    with db.get_connection(db_path) as conn:
        rows = conn.execute(query, params).fetchall()

    if not rows:
        return pd.DataFrame(
            columns=[
                "id",
                "device_id",
                "ip_address",
                "connection_type",
                "activity_status",
                "event_description",
                "packet_count",
                "bytes_transferred",
                "is_simulated",
                "timestamp",
            ]
        )
    df = pd.DataFrame([dict(r) for r in rows])
    df["ts"] = pd.to_datetime(df["timestamp"], errors="coerce")
    return df


def analyze_device(
    device_id: str,
    db_path: str | None = None,
    settings: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Run anomaly detection rules on a single device's recent logs and metrics."""
    device = db.get_device_by_id(device_id, db_path=db_path)
    if not device:
        return {"device_id": device_id, "findings": [], "anomaly_score": 0.0}

    thresholds = _load_thresholds(settings=settings, db_path=db_path)
    df = _fetch_recent_logs_df(device_id=device_id, window_minutes=30, db_path=db_path)

    findings: list[dict[str, str]] = []
    score = 0.0
    is_sim = int(device.get("is_simulated", 1))
    prefix = "[SIMULATED] " if is_sim else "[REAL] "

    if df.empty:
        db.record_device_metric(
            device_id=device_id,
            connections_per_min=0.0,
            failed_attempts=0,
            avg_bytes=0.0,
            anomaly_score=0.0,
            status_snapshot=device["status"],
            is_simulated=is_sim,
            db_path=db_path,
        )
        return {"device_id": device_id, "findings": findings, "anomaly_score": 0.0}

    now_local = pd.Timestamp.now()
    recent_5m = df[df["ts"] >= (now_local - pd.Timedelta(minutes=5))]
    recent_10m = df[df["ts"] >= (now_local - pd.Timedelta(minutes=10))]

    # Effective per-minute connection rate over the active 5-minute window (minimum 1 min span)
    if not recent_5m.empty:
        span_mins = max(1.0, (now_local - recent_5m["ts"].min()).total_seconds() / 60.0)
        span_mins = min(5.0, span_mins)
        conn_per_min = float(len(recent_5m)) / span_mins
    else:
        conn_per_min = float(len(df)) / 30.0

    # Include simulated burst packets/connections proxy if connection_frequency was already elevated
    packet_array = recent_5m["packet_count"].to_numpy(dtype=float) if not recent_5m.empty else np.array([0.0])
    bytes_array = df["bytes_transferred"].to_numpy(dtype=float)
    avg_bytes = float(np.mean(bytes_array)) if bytes_array.size > 0 else 0.0

    # Rule 1: Unusually high connection frequency
    effective_rate = max(conn_per_min, float(np.sum(packet_array) / 10.0) if not recent_5m.empty else 0.0)
    if effective_rate >= thresholds["freq_threshold"]:
        sev = "CRITICAL" if effective_rate >= thresholds["freq_threshold"] * 1.8 else "HIGH"
        score += 35.0 if sev == "HIGH" else 45.0
        findings.append(
            {
                "alert_type": "HIGH_CONNECTION_FREQUENCY",
                "severity": sev,
                "description": (
                    f"{prefix}High connection frequency detected ({effective_rate:.1f}/min vs "
                    f"threshold {thresholds['freq_threshold']:.1f}/min)."
                ),
            }
        )

    # Rule 2: Repeated connection attempts (failed auth / retry bursts)
    failed_df = recent_10m[recent_10m["activity_status"] == "FAILED"]
    failed_count = int(len(failed_df))
    if failed_count >= thresholds["failed_threshold"]:
        sev = "HIGH" if failed_count >= thresholds["failed_threshold"] * 1.75 else "MEDIUM"
        score += 25.0 if sev == "MEDIUM" else 35.0
        findings.append(
            {
                "alert_type": "REPEATED_CONNECTION_ATTEMPTS",
                "severity": sev,
                "description": (
                    f"{prefix}{failed_count} failed or repeated connection attempts within 10 minutes."
                ),
            }
        )

    # Rule 3: Unexpected offline/online behavior (status flapping)
    status_events = recent_10m[recent_10m["activity_status"].isin(["ONLINE", "OFFLINE"])]["activity_status"].tolist()
    transitions = sum(1 for i in range(1, len(status_events)) if status_events[i] != status_events[i - 1])
    if transitions >= thresholds["flapping_threshold"]:
        sev = "HIGH" if transitions >= thresholds["flapping_threshold"] + 2 else "MEDIUM"
        score += 22.0
        findings.append(
            {
                "alert_type": "UNEXPECTED_STATUS_FLAPPING",
                "severity": sev,
                "description": (
                    f"{prefix}Device toggled ONLINE/OFFLINE {transitions} times in 10 minutes "
                    "(unexpected availability instability)."
                ),
            }
        )

    # Rule 4: Sudden increases in network activity (traffic spike using NumPy mean + std)
    if len(df) >= 5:
        normal_df = df[df["activity_status"] == "NORMAL"]
        if len(normal_df) >= 2:
            baseline = normal_df["bytes_transferred"].to_numpy(dtype=float)
            latest = recent_5m["bytes_transferred"].to_numpy(dtype=float) if not recent_5m.empty else df.iloc[-2:]["bytes_transferred"].to_numpy(dtype=float)
        else:
            baseline = df.iloc[:-2]["bytes_transferred"].to_numpy(dtype=float)
            latest = df.iloc[-2:]["bytes_transferred"].to_numpy(dtype=float)

        baseline_mean = float(np.mean(baseline)) if baseline.size > 0 else 0.0
        baseline_std = float(np.std(baseline)) if baseline.size > 0 else 0.0
        latest_max = float(np.max(latest)) if latest.size > 0 else 0.0
        spike_limit = max(baseline_mean * thresholds["spike_multiplier"], baseline_mean + 2.5 * baseline_std, 4000.0)
        if baseline_mean > 0 and latest_max > spike_limit:
            ratio = latest_max / max(baseline_mean, 1.0)
            sev = "HIGH" if ratio >= 4.0 else "MEDIUM"
            score += 20.0
            findings.append(
                {
                    "alert_type": "TRAFFIC_SPIKE",
                    "severity": sev,
                    "description": (
                        f"{prefix}Sudden network traffic spike: {latest_max:.0f} bytes "
                        f"({ratio:.1f}x baseline mean {baseline_mean:.0f} bytes)."
                    ),
                }
            )

    # Rule 5: Repeated suspicious events from one device
    suspicious_df = recent_10m[recent_10m["activity_status"].isin(["SUSPICIOUS", "WARNING", "FAILED"])]
    suspicious_count = int(len(suspicious_df))
    if suspicious_count >= 4:
        sev = "CRITICAL" if suspicious_count >= 7 else "HIGH"
        score += 30.0 if sev == "HIGH" else 40.0
        findings.append(
            {
                "alert_type": "REPEATED_SUSPICIOUS_EVENTS",
                "severity": sev,
                "description": (
                    f"{prefix}{suspicious_count} suspicious or anomalous events recorded from "
                    f"{device['device_name']} in the past 10 minutes."
                ),
            }
        )

    anomaly_score = float(min(100.0, round(score, 2)))

    # Persist security alerts and device metric snapshot
    created_alerts: list[int] = []
    for finding in findings:
        alert_id = db.create_security_alert(
            device_id=device_id,
            device_name=device["device_name"],
            alert_type=finding["alert_type"],
            severity=finding["severity"],
            description=finding["description"],
            is_simulated=is_sim,
            db_path=db_path,
        )
        if alert_id is not None:
            created_alerts.append(alert_id)

    # Update device security status based on open alerts & current findings
    open_alerts = db.get_security_alerts(status="OPEN", device_id=device_id, db_path=db_path)
    if any(a["severity"] in ("HIGH", "CRITICAL") for a in open_alerts) or any(
        f["severity"] in ("HIGH", "CRITICAL") for f in findings
    ):
        sec_status = "SUSPICIOUS"
    elif open_alerts or findings:
        sec_status = "WARNING"
    else:
        sec_status = "NORMAL"

    with db.get_connection(db_path) as conn:
        conn.execute(
            "UPDATE devices SET security_status = ?, updated_at = ? WHERE device_id = ?",
            (sec_status, db.utc_now_iso(), device_id),
        )

    db.record_device_metric(
        device_id=device_id,
        connections_per_min=round(effective_rate, 2),
        failed_attempts=failed_count,
        avg_bytes=round(avg_bytes, 2),
        anomaly_score=anomaly_score,
        status_snapshot=device["status"],
        is_simulated=is_sim,
        db_path=db_path,
    )

    return {
        "device_id": device_id,
        "connections_per_min": round(effective_rate, 2),
        "failed_attempts": failed_count,
        "anomaly_score": anomaly_score,
        "security_status": sec_status,
        "findings": findings,
        "created_alert_ids": created_alerts,
    }


def analyze_all_devices(db_path: str | None = None) -> list[dict[str, Any]]:
    """Run anomaly detection across all registered devices."""
    settings = db.get_settings(db_path)
    devices = db.get_all_devices(db_path=db_path)
    return [analyze_device(d["device_id"], db_path=db_path, settings=settings) for d in devices]


def compute_network_analytics(db_path: str | None = None, scope: str | None = None) -> dict[str, Any]:
    """Compute Pandas/NumPy network monitoring statistics for the Monitoring page."""
    df = _fetch_recent_logs_df(window_minutes=60, db_path=db_path)
    sim_filter = db.scope_to_is_simulated(scope=scope, db_path=db_path)
    if sim_filter is not None and not df.empty:
        df = df[df["is_simulated"] == sim_filter]
    devices = db.get_all_devices(is_simulated=sim_filter, db_path=db_path)

    if df.empty:
        return {
            "total_recent_events": 0,
            "anomalous_rate_pct": 0.0,
            "avg_bytes_per_event": 0.0,
            "p95_bytes": 0.0,
            "protocol_breakdown": {},
            "status_breakdown": {},
            "top_active_devices": [],
        }

    bytes_arr = df["bytes_transferred"].to_numpy(dtype=float)
    anomalous_mask = df["activity_status"].isin(["SUSPICIOUS", "FAILED", "WARNING"])
    anomalous_pct = float(np.mean(anomalous_mask.to_numpy(dtype=float)) * 100.0)

    proto_counts = {str(k): int(v) for k, v in df["connection_type"].value_counts().items()}
    status_counts = {str(k): int(v) for k, v in df["activity_status"].value_counts().items()}

    dev_name_map = {d["device_id"]: d["device_name"] for d in devices}
    grouped = (
        df.groupby("device_id")
        .agg(
            events=("id", "count"),
            packets=("packet_count", "sum"),
            bytes_total=("bytes_transferred", "sum"),
            anomalies=("activity_status", lambda s: int(s.isin(["SUSPICIOUS", "FAILED", "WARNING"]).sum())),
        )
        .reset_index()
        .sort_values(by=["anomalies", "events"], ascending=[False, False])
        .head(8)
    )

    top_devices = [
        {
            "device_id": row["device_id"],
            "device_name": dev_name_map.get(row["device_id"], row["device_id"]),
            "events": int(row["events"]),
            "packets": int(row["packets"]),
            "bytes_total": int(row["bytes_total"]),
            "anomalies": int(row["anomalies"]),
        }
        for _, row in grouped.iterrows()
    ]

    return {
        "total_recent_events": int(len(df)),
        "anomalous_rate_pct": round(anomalous_pct, 1),
        "avg_bytes_per_event": round(float(np.mean(bytes_arr)), 1),
        "p95_bytes": round(float(np.percentile(bytes_arr, 95)), 1),
        "protocol_breakdown": proto_counts,
        "status_breakdown": status_counts,
        "top_active_devices": top_devices,
    }
