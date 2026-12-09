"""Automated test suite for the IoT Device Security and Network Monitoring System."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

ROOT_DIR = str(Path(__file__).resolve().parent.parent)
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

import database as db
import detection
import real_monitor
from app import create_app


@pytest.fixture()
def client(tmp_path):
    db_file = str(tmp_path / "test_iot_security.db")
    app = create_app(db_path=db_file, auto_seed=True)
    app.config["TESTING"] = True
    with app.test_client() as test_client:
        yield test_client, db_file
    app.extensions["simulator"].stop()
    app.extensions["real_monitor"].stop()


def test_all_pages_render(client):
    test_client, _ = client
    routes = [
        "/",
        "/devices",
        "/devices/SIM-CAM-001",
        "/monitoring",
        "/alerts",
        "/logs",
        "/settings",
    ]
    for route in routes:
        resp = test_client.get(route)
        assert resp.status_code == 200, f"Route {route} failed with {resp.status_code}"

    missing = test_client.get("/devices/NON-EXISTENT-999")
    assert missing.status_code == 404


def test_device_crud_and_validation(client):
    test_client, _ = client

    # Invalid IP rejected
    bad_ip = test_client.post(
        "/api/devices",
        json={
            "device_id": "SIM-TST-100",
            "device_name": "Test Sensor",
            "ip_address": "999.999.1.1",
            "device_type": "Motion Sensor",
        },
    )
    assert bad_ip.status_code == 400

    # Valid registration
    created = test_client.post(
        "/api/devices",
        json={
            "device_id": "SIM-TST-100",
            "device_name": "Virtual Test Sensor",
            "ip_address": "192.168.10.99",
            "device_type": "Motion Sensor",
            "status": "ONLINE",
        },
    )
    assert created.status_code == 201
    assert created.get_json()["device"]["device_id"] == "SIM-TST-100"

    # Duplicate ID rejected with 409
    dup = test_client.post(
        "/api/devices",
        json={
            "device_id": "SIM-TST-100",
            "device_name": "Duplicate",
            "ip_address": "192.168.10.100",
            "device_type": "Motion Sensor",
        },
    )
    assert dup.status_code == 409

    # Edit device
    updated = test_client.put(
        "/api/devices/SIM-TST-100",
        json={
            "device_name": "Updated Test Sensor",
            "ip_address": "192.168.10.101",
            "device_type": "Motion Sensor",
            "status": "OFFLINE",
        },
    )
    assert updated.status_code == 200
    assert updated.get_json()["device"]["status"] == "OFFLINE"

    # Delete device
    deleted = test_client.delete("/api/devices/SIM-TST-100")
    assert deleted.status_code == 200

    after = test_client.get("/api/devices/SIM-TST-100")
    assert after.status_code == 404


def test_detection_rules_trigger_alerts(client):
    test_client, db_file = client

    test_client.post(
        "/api/devices",
        json={
            "device_id": "SIM-SEC-200",
            "device_name": "Virtual Security Probe",
            "ip_address": "192.168.10.200",
            "device_type": "Smart Lock",
            "status": "ONLINE",
        },
    )

    # Normal baseline logs for spike detection
    for _ in range(4):
        db.add_network_log(
            "SIM-SEC-200",
            "192.168.10.200",
            "MQTT",
            "NORMAL",
            "[SIMULATED] Baseline heartbeat",
            packet_count=2,
            bytes_transferred=300,
            db_path=db_file,
        )

    # Inject flapping + failed attempts + high packet/freq + traffic spike
    for st in ("OFFLINE", "ONLINE", "OFFLINE", "ONLINE"):
        db.add_network_log(
            "SIM-SEC-200",
            "192.168.10.200",
            "MQTT",
            st,
            f"[SIMULATED] Flapping {st}",
            packet_count=2,
            bytes_transferred=200,
            db_path=db_file,
        )

    for _ in range(5):
        db.add_network_log(
            "SIM-SEC-200",
            "192.168.10.200",
            "SSH",
            "FAILED",
            "[SIMULATED] Failed SSH login attempt",
            packet_count=30,
            bytes_transferred=15000,
            db_path=db_file,
        )

    result = detection.analyze_device("SIM-SEC-200", db_path=db_file)
    alert_types = {f["alert_type"] for f in result["findings"]}

    assert "HIGH_CONNECTION_FREQUENCY" in alert_types
    assert "REPEATED_CONNECTION_ATTEMPTS" in alert_types
    assert "UNEXPECTED_STATUS_FLAPPING" in alert_types
    assert "TRAFFIC_SPIKE" in alert_types
    assert "REPEATED_SUSPICIOUS_EVENTS" in alert_types
    assert result["anomaly_score"] > 50.0


def test_simulator_and_alert_resolution(client):
    test_client, _ = client
    test_client.post("/api/scope", json={"scope": "ALL"})

    # Start & stop simulator
    start_resp = test_client.post("/api/simulator/start", json={"mode": "NORMAL", "interval_sec": 2})
    assert start_resp.status_code == 200
    assert start_resp.get_json()["simulator"]["running"] is True

    stop_resp = test_client.post("/api/simulator/stop")
    assert stop_resp.status_code == 200
    assert stop_resp.get_json()["simulator"]["running"] is False

    # Single step & burst
    step_resp = test_client.post("/api/simulator/step", json={"mode": "NORMAL"})
    assert step_resp.status_code == 200
    assert step_resp.get_json()["result"]["generated_logs"] > 0

    burst_resp = test_client.post("/api/simulator/burst", json={"device_id": "SIM-CAM-001"})
    assert burst_resp.status_code == 200
    assert burst_resp.get_json()["result"]["generated_logs"] == 4

    # Resolve all alerts
    resolve_all = test_client.post("/api/alerts/resolve-all")
    assert resolve_all.status_code == 200

    open_alerts = test_client.get("/api/alerts?status=OPEN").get_json()["alerts"]
    assert len(open_alerts) == 0


def test_logs_pagination_and_settings(client):
    test_client, _ = client
    test_client.post("/api/scope", json={"scope": "ALL"})

    logs_resp = test_client.get("/api/logs?page=1&per_page=5")
    assert logs_resp.status_code == 200
    data = logs_resp.get_json()
    assert len(data["logs"]) <= 5
    assert data["total"] >= len(data["logs"])

    # Invalid settings rejected
    bad_settings = test_client.post("/api/settings", json={"freq_threshold_per_min": 0})
    assert bad_settings.status_code == 400

    # Valid settings persisted
    good_settings = test_client.post(
        "/api/settings",
        json={"freq_threshold_per_min": 15, "simulation_interval_sec": 4},
    )
    assert good_settings.status_code == 200
    assert good_settings.get_json()["settings"]["freq_threshold_per_min"] == "15.0"

    # Demo reset
    reset_resp = test_client.post("/api/demo/reset")
    assert reset_resp.status_code == 200


def test_real_device_ingest_and_probe(client, monkeypatch):
    test_client, db_file = client

    # 1. Live hardware telemetry ingestion (/api/ingest) auto-registers REAL device
    ingest_resp = test_client.post(
        "/api/ingest",
        json={
            "device_id": "ESP32-LAB-01",
            "device_name": "Real Lab ESP32",
            "ip_address": "192.168.1.55",
            "device_type": "Environmental Sensor",
            "connection_type": "HTTP",
            "activity_status": "NORMAL",
            "event_description": "Temperature 25.2C",
            "packet_count": 3,
            "bytes_transferred": 220,
        },
    )
    assert ingest_resp.status_code == 201
    dev = test_client.get("/api/devices/ESP32-LAB-01").get_json()["device"]
    assert dev["is_simulated"] == 0

    # 2. Simulator step must NOT inject fake logs into REAL devices
    before_logs = len(db.get_network_logs(device_id="ESP32-LAB-01", db_path=db_file)["logs"])
    test_client.post("/api/simulator/step", json={"mode": "NORMAL"})
    after_logs = len(db.get_network_logs(device_id="ESP32-LAB-01", db_path=db_file)["logs"])
    assert after_logs == before_logs

    # 3. Probe real device (mocking network calls for deterministic test) with insecure Telnet port 23
    monkeypatch.setattr(real_monitor, "ping_host", lambda ip, timeout_ms=800: (True, 3.4))
    monkeypatch.setattr(
        real_monitor,
        "scan_open_ports",
        lambda ip, ports=None, timeout=0.3: [
            {"port": 23, "service": "Telnet", "insecure": True},
            {"port": 80, "service": "HTTP", "insecure": False},
        ],
    )
    monkeypatch.setattr(
        real_monitor,
        "get_netstat_connections_for_ip",
        lambda ip: {"ESTABLISHED": 2, "SYN_SENT": 0, "TIME_WAIT": 0, "CLOSE_WAIT": 0, "TOTAL": 2},
    )

    probe_resp = test_client.post("/api/real/probe/ESP32-LAB-01")
    assert probe_resp.status_code == 200
    probe_data = probe_resp.get_json()["result"]
    assert probe_data["reachable"] is True
    assert any(p["port"] == 23 for p in probe_data["open_ports"])

    alerts = test_client.get("/api/alerts?device_id=ESP32-LAB-01").get_json()["alerts"]
    assert any(a["alert_type"] == "INSECURE_PORT_EXPOSED" for a in alerts)

    # 4. Real LAN discover endpoint & monitor start/stop
    disc_resp = test_client.post("/api/real/discover", json={"ping_sweep": False})
    assert disc_resp.status_code == 200
    assert "devices" in disc_resp.get_json()

    start_mon = test_client.post("/api/real/monitor/start", json={"interval_sec": 10})
    assert start_mon.status_code == 200
    assert start_mon.get_json()["real_monitor"]["running"] is True

    stop_mon = test_client.post("/api/real/monitor/stop")
    assert stop_mon.status_code == 200
    assert stop_mon.get_json()["real_monitor"]["running"] is False


def test_monitoring_scope_isolation(client):
    test_client, _ = client

    # Fresh database defaults to REAL_ONLY -> simulated devices & alerts must be hidden
    dash_real = test_client.get("/api/dashboard").get_json()
    assert dash_real["monitoring_scope"] == "REAL_ONLY"
    assert dash_real["kpis"]["total_devices"] == 0
    assert dash_real["kpis"]["total_alerts"] == 0

    # Simulator start is blocked while in REAL_ONLY
    assert test_client.post("/api/simulator/start", json={}).status_code == 400

    # Ingest 1 real RFID device -> only 1 device visible in REAL_ONLY
    test_client.post(
        "/api/ingest",
        json={
            "device_id": "ESP32-RFID-01",
            "device_name": "Gate RFID Reader",
            "ip_address": "192.168.1.77",
            "device_type": "RFID Reader",
            "activity_status": "NORMAL",
            "event_description": "Card scanned",
        },
    )
    dash_real_after = test_client.get("/api/dashboard").get_json()
    assert dash_real_after["kpis"]["total_devices"] == 1
    assert dash_real_after["devices"][0]["device_id"] == "ESP32-RFID-01"

    # Switch to VIRTUAL_ONLY -> real RFID device hidden, only 6 simulated devices shown
    res_virt = test_client.post("/api/scope", json={"scope": "VIRTUAL_ONLY"})
    assert res_virt.status_code == 200
    dash_virt = test_client.get("/api/dashboard").get_json()
    assert dash_virt["kpis"]["total_devices"] == 6
    assert all(d["is_simulated"] == 1 for d in dash_virt["devices"])

    # Real monitor start is blocked while in VIRTUAL_ONLY
    assert test_client.post("/api/real/monitor/start", json={}).status_code == 400

    # Switch back to ALL -> 7 total devices
    test_client.post("/api/scope", json={"scope": "ALL"})
    dash_all = test_client.get("/api/dashboard").get_json()
    assert dash_all["kpis"]["total_devices"] == 7


def test_realtime_sse_stream(client):
    test_client, _ = client
    seq_before = db.get_event_seq()
    test_client.post(
        "/api/ingest",
        json={
            "device_id": "ESP8266-SSE-01",
            "device_name": "SSE Test Node",
            "ip_address": "192.168.31.88",
            "device_type": "RFID Reader",
            "activity_status": "NORMAL",
            "event_description": "Live SSE ping",
        },
    )
    assert db.get_event_seq() > seq_before

    stream_resp = test_client.get("/api/stream?once=1")
    assert stream_resp.status_code == 200
    assert "text/event-stream" in stream_resp.content_type
    assert b'"type": "connected"' in stream_resp.data


def test_auto_discover_and_register_real_devices(client, monkeypatch):
    test_client, _ = client
    monkeypatch.setattr(
        real_monitor,
        "discover_lan_devices",
        lambda ping_sweep=True, db_path=None: {
            "local_ip": "192.168.31.94",
            "subnet": "192.168.31.0/24",
            "count": 1,
            "devices": [
                {
                    "ip_address": "192.168.31.123",
                    "mac_address": "AA:BB:CC:DD:EE:FF",
                    "arp_type": "dynamic",
                    "hostname": "ESP-NEW-NODE.lan",
                    "suggested_type": "Environmental Sensor",
                    "already_registered": False,
                    "registered_device_id": None,
                }
            ],
        },
    )

    resp = test_client.post("/api/real/auto-discover", json={"ping_sweep": False})
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["added_count"] == 1
    assert data["added"][0]["device_id"] == "REAL-192-168-31-123"
    assert data["added"][0]["is_simulated"] == 0
    assert data["added"][0]["device_type"] == "ESP32 / Microcontroller"


def test_session_isolation_between_visitors(tmp_path):
    default_db = str(tmp_path / "default.db")
    sessions_dir = str(tmp_path / "sessions")
    app = create_app(
        db_path=default_db,
        auto_seed=True,
        session_isolation=True,
        sessions_dir=sessions_dir,
    )
    app.config["TESTING"] = True

    try:
        with app.test_client() as visitor_a, app.test_client() as visitor_b:
            res_a = visitor_a.post(
                "/api/devices",
                json={
                    "device_id": "USERA-CAM-01",
                    "device_name": "Visitor A Private Cam",
                    "ip_address": "192.168.50.10",
                    "device_type": "Smart Camera",
                    "status": "ONLINE",
                    "is_simulated": 0,
                },
            )
            assert res_a.status_code == 201

            list_a = visitor_a.get("/api/devices").get_json()["devices"]
            assert any(d["device_id"] == "USERA-CAM-01" for d in list_a)

            list_b = visitor_b.get("/api/devices").get_json()["devices"]
            assert not any(d["device_id"] == "USERA-CAM-01" for d in list_b)

            # Health endpoint must stay stateless and not require/leak visitor devices
            health = visitor_b.get("/api/health")
            assert health.status_code == 200
            assert health.get_json()["session_isolation"] is True
    finally:
        app.extensions["workspaces"].stop_all()
