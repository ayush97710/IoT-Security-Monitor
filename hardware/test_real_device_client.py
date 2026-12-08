"""Sample real Python client (Raspberry Pi / Laptop / Hardware bridge) sending telemetry to /api/ingest."""

from __future__ import annotations

import json
import sys
import urllib.request

SERVER_URL = "http://127.0.0.1:5000/api/ingest"


def send_event(status: str = "NORMAL", description: str = "Real RFID badge scan UID A1B2C3D4") -> None:
    payload = {
        "device_id": "RPI-RFID-01",
        "device_name": "Lab Entry RFID Reader",
        "device_type": "RFID Reader",
        "connection_type": "HTTP",
        "activity_status": status,
        "event_description": description,
        "packet_count": 4 if status == "NORMAL" else 20,
        "bytes_transferred": 280 if status == "NORMAL" else 8500,
    }
    req = urllib.request.Request(
        SERVER_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        print(resp.status, resp.read().decode("utf-8"))


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else "normal"
    if mode == "attack":
        for i in range(5):
            send_event("FAILED", f"Unauthorized RFID card swipe #{i + 1}")
    else:
        send_event()
