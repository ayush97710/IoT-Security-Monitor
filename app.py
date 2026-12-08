"""Flask web application for the IoT Device Security and Network Monitoring System."""

from __future__ import annotations

import ipaddress
import json
import os
import re
from typing import Any

from flask import Flask, Response, jsonify, render_template, request, stream_with_context

import database as db
import detection
import real_monitor
from real_monitor import RealNetworkMonitor
from simulator import IoTSimulator

DEVICE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{3,32}$")
DEVICE_TYPES = [
    "Smart Camera",
    "Thermostat",
    "Smart Lock",
    "Motion Sensor",
    "Industrial Gateway",
    "Smart Plug",
    "Environmental Sensor",
    "Network Router",
    "RFID Reader",
    "ESP32 / Microcontroller",
    "Wi-Fi / LAN Device",
]


def _validate_ip(ip_str: str) -> bool:
    try:
        ipaddress.ip_address(ip_str.strip())
        return True
    except ValueError:
        return False


def _validate_device_payload(payload: dict[str, Any], is_create: bool = True) -> tuple[bool, str]:
    if not isinstance(payload, dict):
        return False, "Invalid JSON payload."

    if is_create:
        device_id = str(payload.get("device_id", "")).strip()
        if not device_id or not DEVICE_ID_RE.match(device_id):
            return False, "Device ID must be 3-32 characters (letters, numbers, '-' or '_')."

    device_name = str(payload.get("device_name", "")).strip()
    if len(device_name) < 2 or len(device_name) > 80:
        return False, "Device name must be between 2 and 80 characters."

    ip_address = str(payload.get("ip_address", "")).strip()
    if not ip_address or not _validate_ip(ip_address):
        return False, "Please enter a valid IPv4 or IPv6 address (e.g., 192.168.10.50)."

    device_type = str(payload.get("device_type", "")).strip()
    if len(device_type) < 2 or len(device_type) > 50:
        return False, "Device type must be between 2 and 50 characters."

    status = str(payload.get("status", "ONLINE")).strip().upper()
    if status not in ("ONLINE", "OFFLINE"):
        return False, "Device status must be ONLINE or OFFLINE."

    return True, ""


def create_app(db_path: str | None = None, auto_seed: bool = True) -> Flask:
    """Create and configure the Flask application instance."""
    app = Flask(__name__, template_folder="templates", static_folder="static")
    app.config["SECRET_KEY"] = os.environ.get("IOT_SECRET_KEY", "iot-sec-monitor-dev-key")
    app.config["DB_PATH"] = db_path

    resolved_db = db.get_db_path(db_path)
    db.init_db(resolved_db)
    if auto_seed:
        db.seed_sample_data(resolved_db, force=False)

    simulator = IoTSimulator(db_path=resolved_db)
    real_mon = RealNetworkMonitor(db_path=resolved_db)
    app.extensions["simulator"] = simulator
    app.extensions["real_monitor"] = real_mon

    @app.context_processor
    def inject_global_scope() -> dict[str, Any]:
        return {
            "monitoring_scope": db.get_monitoring_scope(resolved_db),
            "real_status": real_mon.get_status(),
        }

    # --- Page Routes ---

    @app.route("/")
    def dashboard_page() -> str:
        summary = db.get_dashboard_summary(resolved_db)
        sim_status = simulator.get_status()
        return render_template(
            "dashboard.html",
            active_page="dashboard",
            summary=summary,
            sim_status=sim_status,
        )

    @app.route("/devices")
    def devices_page() -> str:
        devices = db.get_all_devices(use_scope=True, db_path=resolved_db)
        return render_template(
            "devices.html",
            active_page="devices",
            devices=devices,
            device_types=DEVICE_TYPES,
            sim_status=simulator.get_status(),
        )

    @app.route("/devices/<device_id>")
    def device_details_page(device_id: str) -> tuple[str, int] | str:
        device = db.get_device_by_id(device_id, db_path=resolved_db)
        if not device:
            return render_template(
                "404.html",
                active_page="devices",
                message=f"Device '{device_id}' was not found.",
            ), 404

        logs_data = db.get_network_logs(device_id=device_id, page=1, per_page=25, db_path=resolved_db)
        alerts = db.get_security_alerts(device_id=device_id, db_path=resolved_db)
        metrics = db.get_device_metrics(device_id=device_id, limit=30, db_path=resolved_db)
        return render_template(
            "device_details.html",
            active_page="devices",
            device=device,
            logs=logs_data["logs"],
            alerts=alerts,
            metrics=metrics,
            sim_status=simulator.get_status(),
        )

    @app.route("/monitoring")
    def monitoring_page() -> str:
        analytics = detection.compute_network_analytics(db_path=resolved_db)
        devices = db.get_all_devices(use_scope=True, db_path=resolved_db)
        recent_logs = db.get_network_logs(page=1, per_page=15, use_scope=True, db_path=resolved_db)["logs"]
        return render_template(
            "monitoring.html",
            active_page="monitoring",
            analytics=analytics,
            devices=devices,
            recent_logs=recent_logs,
            sim_status=simulator.get_status(),
            real_status=real_mon.get_status(),
        )

    @app.route("/alerts")
    def alerts_page() -> str:
        alerts = db.get_security_alerts(use_scope=True, db_path=resolved_db)
        return render_template(
            "alerts.html",
            active_page="alerts",
            alerts=alerts,
            sim_status=simulator.get_status(),
        )

    @app.route("/logs")
    def logs_page() -> str:
        devices = db.get_all_devices(use_scope=True, db_path=resolved_db)
        logs_data = db.get_network_logs(page=1, per_page=20, use_scope=True, db_path=resolved_db)
        return render_template(
            "logs.html",
            active_page="logs",
            devices=devices,
            logs_data=logs_data,
            sim_status=simulator.get_status(),
        )

    @app.route("/settings")
    def settings_page() -> str:
        settings = db.get_settings(resolved_db)
        return render_template(
            "settings.html",
            active_page="settings",
            settings=settings,
            sim_status=simulator.get_status(),
        )

    # --- API Routes ---

    @app.route("/api/health")
    def api_health():
        return jsonify({"status": "ok", "database": resolved_db})

    @app.route("/api/stream")
    def api_stream():
        """Server-Sent Events stream pushing instant update notifications to browsers."""
        once = request.args.get("once") == "1"

        def event_generator():
            seq = db.get_event_seq()
            yield f"data: {json.dumps({'type': 'connected', 'seq': seq})}\n\n"
            if once:
                return
            while True:
                new_seq, evt_type = db.wait_for_change(seq, timeout=15.0)
                if new_seq > seq:
                    seq = new_seq
                    yield f"event: update\ndata: {json.dumps({'type': evt_type, 'seq': seq})}\n\n"
                else:
                    yield ": keepalive\n\n"

        return Response(
            stream_with_context(event_generator()),
            mimetype="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "X-Accel-Buffering": "no",
            },
        )

    @app.route("/api/scope", methods=["GET", "POST"])
    def api_scope():
        if request.method == "GET":
            return jsonify({"monitoring_scope": db.get_monitoring_scope(resolved_db)})
        payload = request.get_json(silent=True) or {}
        scope = str(payload.get("scope", "")).strip().upper()
        if scope not in ("ALL", "REAL_ONLY", "VIRTUAL_ONLY"):
            return jsonify({"error": "Scope must be ALL, REAL_ONLY, or VIRTUAL_ONLY."}), 400
        db.update_settings({"monitoring_scope": scope}, db_path=resolved_db)
        if scope == "REAL_ONLY" and simulator.get_status()["running"]:
            simulator.stop()
        elif scope == "VIRTUAL_ONLY" and real_mon.get_status()["running"]:
            real_mon.stop()
        return jsonify(
            {
                "monitoring_scope": scope,
                "simulator": simulator.get_status(),
                "real_monitor": real_mon.get_status(),
                "message": f"Monitoring scope switched to {scope.replace('_', ' ')}.",
            }
        )

    @app.route("/api/dashboard")
    def api_dashboard():
        summary = db.get_dashboard_summary(resolved_db)
        summary["simulator"] = simulator.get_status()
        summary["real_monitor"] = real_mon.get_status()
        return jsonify(summary)

    @app.route("/api/devices", methods=["GET"])
    def api_list_devices():
        sim_arg = request.args.get("is_simulated")
        is_sim = int(sim_arg) if sim_arg in ("0", "1") else None
        devices = db.get_all_devices(
            search=request.args.get("search", ""),
            status=request.args.get("status", ""),
            security_status=request.args.get("security_status", ""),
            device_type=request.args.get("device_type", ""),
            is_simulated=is_sim,
            use_scope=True,
            db_path=resolved_db,
        )
        return jsonify({"devices": devices, "count": len(devices), "monitoring_scope": db.get_monitoring_scope(resolved_db)})

    @app.route("/api/devices", methods=["POST"])
    def api_create_device():
        payload = request.get_json(silent=True) or {}
        valid, err = _validate_device_payload(payload, is_create=True)
        if not valid:
            return jsonify({"error": err}), 400

        dev_id = str(payload["device_id"]).strip()
        if db.get_device_by_id(dev_id, db_path=resolved_db):
            return jsonify({"error": f"Device ID '{dev_id}' already exists."}), 409

        created = db.create_device(payload, db_path=resolved_db)
        return jsonify({"device": created, "message": "Device registered successfully."}), 201

    @app.route("/api/devices/<device_id>", methods=["GET"])
    def api_get_device(device_id: str):
        device = db.get_device_by_id(device_id, db_path=resolved_db)
        if not device:
            return jsonify({"error": f"Device '{device_id}' not found."}), 404
        logs_data = db.get_network_logs(device_id=device_id, page=1, per_page=25, db_path=resolved_db)
        alerts = db.get_security_alerts(device_id=device_id, db_path=resolved_db)
        metrics = db.get_device_metrics(device_id=device_id, limit=30, db_path=resolved_db)
        return jsonify(
            {
                "device": device,
                "logs": logs_data["logs"],
                "alerts": alerts,
                "metrics": metrics,
            }
        )

    @app.route("/api/devices/<device_id>", methods=["PUT"])
    def api_update_device(device_id: str):
        payload = request.get_json(silent=True) or {}
        valid, err = _validate_device_payload(payload, is_create=False)
        if not valid:
            return jsonify({"error": err}), 400

        updated = db.update_device(device_id, payload, db_path=resolved_db)
        if not updated:
            return jsonify({"error": f"Device '{device_id}' not found."}), 404
        return jsonify({"device": updated, "message": "Device updated successfully."})

    @app.route("/api/devices/<device_id>", methods=["DELETE"])
    def api_delete_device(device_id: str):
        deleted = db.delete_device(device_id, db_path=resolved_db)
        if not deleted:
            return jsonify({"error": f"Device '{device_id}' not found."}), 404
        return jsonify({"message": f"Device '{device_id}' deleted successfully."})

    @app.route("/api/devices/<device_id>/analyze", methods=["POST"])
    def api_analyze_device(device_id: str):
        if not db.get_device_by_id(device_id, db_path=resolved_db):
            return jsonify({"error": f"Device '{device_id}' not found."}), 404
        result = detection.analyze_device(device_id, db_path=resolved_db)
        return jsonify(result)

    @app.route("/api/monitoring")
    def api_monitoring():
        analytics = detection.compute_network_analytics(db_path=resolved_db)
        devices = db.get_all_devices(use_scope=True, db_path=resolved_db)
        recent_logs = db.get_network_logs(page=1, per_page=15, use_scope=True, db_path=resolved_db)["logs"]
        return jsonify(
            {
                "monitoring_scope": db.get_monitoring_scope(resolved_db),
                "analytics": analytics,
                "devices": devices,
                "recent_logs": recent_logs,
                "simulator": simulator.get_status(),
                "real_monitor": real_mon.get_status(),
            }
        )

    @app.route("/api/alerts", methods=["GET"])
    def api_list_alerts():
        alerts = db.get_security_alerts(
            status=request.args.get("status", ""),
            severity=request.args.get("severity", ""),
            device_id=request.args.get("device_id", ""),
            search=request.args.get("search", ""),
            use_scope=True,
            db_path=resolved_db,
        )
        return jsonify({"alerts": alerts, "count": len(alerts), "monitoring_scope": db.get_monitoring_scope(resolved_db)})

    @app.route("/api/alerts/<int:alert_id>/resolve", methods=["POST"])
    def api_resolve_alert(alert_id: int):
        resolved = db.resolve_security_alert(alert_id, db_path=resolved_db)
        if not resolved:
            return jsonify({"error": f"Alert #{alert_id} not found."}), 404
        return jsonify({"alert": resolved, "message": f"Alert #{alert_id} marked as resolved."})

    @app.route("/api/alerts/resolve-all", methods=["POST"])
    def api_resolve_all_alerts():
        count = db.resolve_all_alerts(db_path=resolved_db)
        return jsonify({"resolved_count": count, "message": f"Resolved {count} open alert(s)."})

    @app.route("/api/logs", methods=["GET"])
    def api_list_logs():
        try:
            page = int(request.args.get("page", 1))
            per_page = int(request.args.get("per_page", 20))
        except ValueError:
            return jsonify({"error": "Invalid pagination parameters."}), 400

        data = db.get_network_logs(
            search=request.args.get("search", ""),
            device_id=request.args.get("device_id", ""),
            connection_type=request.args.get("connection_type", ""),
            activity_status=request.args.get("activity_status", ""),
            page=page,
            per_page=per_page,
            use_scope=True,
            db_path=resolved_db,
        )
        return jsonify(data)

    # --- Simulator API ---

    @app.route("/api/simulator/status", methods=["GET"])
    def api_simulator_status():
        return jsonify(simulator.get_status())

    @app.route("/api/simulator/start", methods=["POST"])
    def api_simulator_start():
        if db.get_monitoring_scope(resolved_db) == "REAL_ONLY":
            return jsonify({"error": "Scope is set to REAL ONLY. Switch scope to Virtual Only or Hybrid to run simulator."}), 400
        payload = request.get_json(silent=True) or {}
        mode = payload.get("mode")
        interval_sec = payload.get("interval_sec")
        try:
            status = simulator.start(mode=mode, interval_sec=interval_sec)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        return jsonify({"simulator": status, "message": f"Simulator started in {status['mode']} mode."})

    @app.route("/api/simulator/stop", methods=["POST"])
    def api_simulator_stop():
        status = simulator.stop()
        return jsonify({"simulator": status, "message": "Simulator stopped."})

    @app.route("/api/simulator/mode", methods=["POST"])
    def api_simulator_mode():
        payload = request.get_json(silent=True) or {}
        mode = str(payload.get("mode", "")).strip()
        try:
            updated_mode = simulator.set_mode(mode)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        return jsonify({"mode": updated_mode, "simulator": simulator.get_status()})

    @app.route("/api/simulator/step", methods=["POST"])
    def api_simulator_step():
        if db.get_monitoring_scope(resolved_db) == "REAL_ONLY":
            return jsonify({"error": "Scope is set to REAL ONLY. Switch scope to Virtual Only or Hybrid to run simulator."}), 400
        payload = request.get_json(silent=True) or {}
        mode = payload.get("mode")
        device_id = payload.get("device_id")
        if mode and str(mode).upper() not in ("NORMAL", "SUSPICIOUS"):
            return jsonify({"error": "Mode must be NORMAL or SUSPICIOUS."}), 400
        result = simulator.step_once(mode=mode, target_device_id=device_id)
        return jsonify({"result": result, "simulator": simulator.get_status()})

    @app.route("/api/simulator/burst", methods=["POST"])
    def api_simulator_burst():
        payload = request.get_json(silent=True) or {}
        device_id = payload.get("device_id")
        result = simulator.trigger_suspicious_burst(device_id=device_id)
        return jsonify({"result": result, "simulator": simulator.get_status()})

    # --- Real Device Discovery, Probing & Hardware Ingestion API ---

    @app.route("/api/real/status", methods=["GET"])
    def api_real_status():
        return jsonify(real_mon.get_status())

    @app.route("/api/real/discover", methods=["POST"])
    def api_real_discover():
        payload = request.get_json(silent=True) or {}
        ping_sweep = bool(payload.get("ping_sweep", True))
        discovery = real_monitor.discover_lan_devices(ping_sweep=ping_sweep, db_path=resolved_db)
        return jsonify(discovery)

    @app.route("/api/real/auto-discover", methods=["POST"])
    def api_real_auto_discover():
        payload = request.get_json(silent=True) or {}
        ping_sweep = bool(payload.get("ping_sweep", True))
        res = real_monitor.auto_discover_and_register(db_path=resolved_db, ping_sweep=ping_sweep)
        return jsonify(res)

    @app.route("/api/real/probe/<device_id>", methods=["POST"])
    def api_real_probe_device(device_id: str):
        if not db.get_device_by_id(device_id, db_path=resolved_db):
            return jsonify({"error": f"Device '{device_id}' not found."}), 404
        result = real_monitor.probe_real_device(device_id, db_path=resolved_db)
        return jsonify({"result": result, "real_monitor": real_mon.get_status()})

    @app.route("/api/real/monitor/start", methods=["POST"])
    def api_real_monitor_start():
        if db.get_monitoring_scope(resolved_db) == "VIRTUAL_ONLY":
            return jsonify({"error": "Scope is set to VIRTUAL ONLY. Switch scope to Real Only or Hybrid to monitor real devices."}), 400
        payload = request.get_json(silent=True) or {}
        interval_sec = payload.get("interval_sec")
        try:
            status = real_mon.start(interval_sec=interval_sec)
        except (TypeError, ValueError):
            return jsonify({"error": "Invalid interval_sec value."}), 400
        return jsonify({"real_monitor": status, "message": "Real device network monitor started."})

    @app.route("/api/real/monitor/stop", methods=["POST"])
    def api_real_monitor_stop():
        status = real_mon.stop()
        return jsonify({"real_monitor": status, "message": "Real device network monitor stopped."})

    @app.route("/api/real/monitor/step", methods=["POST"])
    def api_real_monitor_step():
        if db.get_monitoring_scope(resolved_db) == "VIRTUAL_ONLY":
            return jsonify({"error": "Scope is set to VIRTUAL ONLY. Switch scope to Real Only or Hybrid to monitor real devices."}), 400
        result = real_mon.step_once()
        return jsonify({"result": result, "real_monitor": real_mon.get_status()})

    @app.route("/api/ingest", methods=["POST"])
    def api_ingest_real_telemetry():
        """Accept live telemetry events from physical IoT hardware (ESP32, RPi, agents)."""
        payload = request.get_json(silent=True) or {}
        device_id = str(payload.get("device_id", "")).strip()
        if not device_id or not DEVICE_ID_RE.match(device_id):
            return jsonify({"error": "device_id must be 3-32 chars (letters, numbers, '-' or '_')."}), 400

        ip_address = str(payload.get("ip_address") or request.remote_addr or "127.0.0.1").strip()
        if not _validate_ip(ip_address):
            return jsonify({"error": "Invalid ip_address."}), 400

        device = db.get_device_by_id(device_id, db_path=resolved_db)
        if not device:
            if not payload.get("auto_register", True):
                return jsonify({"error": f"Device '{device_id}' is not registered."}), 404
            device = db.create_device(
                {
                    "device_id": device_id,
                    "device_name": str(payload.get("device_name") or f"Real Device {device_id}").strip()[:80],
                    "ip_address": ip_address,
                    "device_type": str(payload.get("device_type") or "Environmental Sensor").strip()[:50],
                    "status": "ONLINE",
                    "is_simulated": 0,
                },
                db_path=resolved_db,
            )

        conn_type = str(payload.get("connection_type", "HTTP")).strip().upper()[:16] or "HTTP"
        act_status = str(payload.get("activity_status", "NORMAL")).strip().upper()
        if act_status not in ("NORMAL", "WARNING", "SUSPICIOUS", "FAILED", "ONLINE", "OFFLINE"):
            return jsonify({"error": "Invalid activity_status."}), 400

        desc = str(payload.get("event_description", "Live hardware telemetry received")).strip()[:300]
        if not desc.startswith("[REAL]"):
            desc = f"[REAL] {desc}"

        try:
            packet_count = max(1, int(payload.get("packet_count", 1)))
            bytes_tx = max(0, int(payload.get("bytes_transferred", 256)))
        except (TypeError, ValueError):
            return jsonify({"error": "packet_count and bytes_transferred must be integers."}), 400

        log_id = db.add_network_log(
            device_id=device_id,
            ip_address=ip_address,
            connection_type=conn_type,
            activity_status=act_status,
            event_description=desc,
            packet_count=packet_count,
            bytes_transferred=bytes_tx,
            is_simulated=0,
            db_path=resolved_db,
        )
        analysis = detection.analyze_device(device_id, db_path=resolved_db)
        return jsonify(
            {
                "status": "ingested",
                "log_id": log_id,
                "device_id": device_id,
                "analysis": analysis,
            }
        ), 201

    # --- Settings & Demo Reset API ---

    @app.route("/api/settings", methods=["GET"])
    def api_get_settings():
        return jsonify({"settings": db.get_settings(resolved_db)})

    @app.route("/api/settings", methods=["POST"])
    def api_update_settings():
        payload = request.get_json(silent=True) or {}
        allowed = {}
        try:
            if "freq_threshold_per_min" in payload:
                val = float(payload["freq_threshold_per_min"])
                if not 2 <= val <= 500:
                    return jsonify({"error": "Frequency threshold must be between 2 and 500."}), 400
                allowed["freq_threshold_per_min"] = str(val)
            if "failed_attempts_threshold" in payload:
                val = int(payload["failed_attempts_threshold"])
                if not 2 <= val <= 100:
                    return jsonify({"error": "Failed attempts threshold must be between 2 and 100."}), 400
                allowed["failed_attempts_threshold"] = str(val)
            if "spike_multiplier" in payload:
                val = float(payload["spike_multiplier"])
                if not 1.2 <= val <= 20.0:
                    return jsonify({"error": "Spike multiplier must be between 1.2 and 20.0."}), 400
                allowed["spike_multiplier"] = str(val)
            if "flapping_threshold" in payload:
                val = int(payload["flapping_threshold"])
                if not 2 <= val <= 50:
                    return jsonify({"error": "Flapping threshold must be between 2 and 50."}), 400
                allowed["flapping_threshold"] = str(val)
            if "simulation_interval_sec" in payload:
                val = float(payload["simulation_interval_sec"])
                if not 1 <= val <= 30:
                    return jsonify({"error": "Simulation interval must be between 1 and 30 seconds."}), 400
                allowed["simulation_interval_sec"] = str(val)
                simulator.set_interval(val)
            if "auto_discover_lan" in payload:
                allowed["auto_discover_lan"] = "true" if bool(payload["auto_discover_lan"]) else "false"
        except (TypeError, ValueError):
            return jsonify({"error": "Numeric setting values are invalid."}), 400

        updated = db.update_settings(allowed, db_path=resolved_db)
        return jsonify({"settings": updated, "message": "Settings updated successfully."})

    @app.route("/api/demo/reset", methods=["POST"])
    def api_demo_reset():
        was_running = simulator.get_status()["running"]
        if was_running:
            simulator.stop()
        db.seed_sample_data(resolved_db, force=True)
        return jsonify({"message": "Demo dataset reset to clean baseline.", "simulator": simulator.get_status()})

    # --- Error Handlers ---

    @app.errorhandler(404)
    def handle_404(err):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Endpoint not found."}), 404
        return render_template("404.html", active_page="", message="Page not found."), 404

    @app.errorhandler(500)
    def handle_500(err):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Internal server error."}), 500
        return render_template("404.html", active_page="", message="An unexpected server error occurred."), 500

    return app


app = create_app()

if __name__ == "__main__":
    if db.get_monitoring_scope() in ("REAL_ONLY", "ALL"):
        app.extensions["real_monitor"].start()
    host = os.environ.get("HOST", "0.0.0.0")
    port = int(os.environ.get("PORT", 5000))
    app.run(host=host, port=port, debug=False, use_reloader=False, threaded=True)
