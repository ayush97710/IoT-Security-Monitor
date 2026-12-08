"""Optional USB Serial -> HTTP /api/ingest bridge for NodeMCU/ESP32 connected directly over USB cable.

Usage:
    pip install pyserial
    python hardware/usb_serial_bridge.py COM3
"""

from __future__ import annotations

import json
import sys
import urllib.request

try:
    import serial  # type: ignore
except ImportError:
    print("pyserial is not installed. Run: .\\.venv\\Scripts\\pip.exe install pyserial")
    sys.exit(1)

SERVER_URL = "http://127.0.0.1:5000/api/ingest"


def post_event(status: str, description: str, packets: int, bytes_tx: int) -> None:
    payload = {
        "device_id": "USB-RFID-01",
        "device_name": "USB NodeMCU RFID Reader",
        "ip_address": "127.0.0.1",
        "device_type": "RFID Reader",
        "connection_type": "SERIAL-USB",
        "activity_status": status,
        "event_description": description,
        "packet_count": packets,
        "bytes_transferred": bytes_tx,
    }
    req = urllib.request.Request(
        SERVER_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        print(f"[API {resp.status}] {status}: {description}")


def main() -> None:
    port = sys.argv[1] if len(sys.argv) > 1 else "COM3"
    print(f"Listening on USB Serial {port} at 115200 baud...")
    with serial.Serial(port, 115200, timeout=1) as ser:
        while True:
            raw = ser.readline().decode("utf-8", errors="ignore").strip()
            if not raw:
                continue
            print(f"[SERIAL] {raw}")
            if raw.startswith("EVENT|"):
                parts = raw.split("|", 4)
                if len(parts) == 5:
                    _, status, desc, pkts, btx = parts
                    try:
                        post_event(status, desc, int(pkts), int(btx))
                    except Exception as exc:
                        print(f"[ERROR] Failed to forward event: {exc}")


if __name__ == "__main__":
    main()
