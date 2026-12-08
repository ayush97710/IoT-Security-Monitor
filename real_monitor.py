"""Real-world LAN discovery, active host/port probing, and socket monitoring for physical IoT devices."""

from __future__ import annotations

import ipaddress
import platform
import re
import socket
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

import database as db
import detection

IOT_COMMON_PORTS: dict[int, str] = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    80: "HTTP",
    443: "HTTPS",
    554: "RTSP",
    1883: "MQTT",
    5683: "CoAP",
    8080: "HTTP-Alt",
    8883: "MQTTS",
}

INSECURE_PORTS: set[int] = {21, 23}

ARP_LINE_RE = re.compile(
    r"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F:-]{11,17})\s+(\w+)",
    re.MULTILINE,
)
PING_RTT_RE = re.compile(r"time[=<]\s*([\d.]+)\s*ms", re.IGNORECASE)


_LOCAL_IP_CACHE: tuple[float, str] | None = None


def get_local_ip(force_refresh: bool = False) -> str:
    """Detect the primary local LAN IPv4 address of this machine (cached for 30s)."""
    global _LOCAL_IP_CACHE
    now = time.monotonic()
    if not force_refresh and _LOCAL_IP_CACHE and (now - _LOCAL_IP_CACHE[0]) < 30.0:
        return _LOCAL_IP_CACHE[1]

    detected = "127.0.0.1"
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(0.25)
            sock.connect(("8.8.8.8", 80))
            ip = sock.getsockname()[0]
            if ip and not ip.startswith("127."):
                detected = ip
    except OSError:
        pass

    if detected == "127.0.0.1" and platform.system().lower() == "windows":
        try:
            proc = subprocess.run(["ipconfig"], capture_output=True, text=True, timeout=1.5, check=False)
            for match in re.finditer(r"IPv4 Address[.\s]*:\s*(\d{1,3}(?:\.\d{1,3}){3})", proc.stdout or ""):
                ip = match.group(1)
                if not ip.startswith("127.") and not ip.startswith("169.254."):
                    detected = ip
                    break
        except (subprocess.SubprocessError, OSError):
            pass

    _LOCAL_IP_CACHE = (now, detected)
    return detected


def ping_host(ip: str, timeout_ms: int = 700) -> tuple[bool, float | None]:
    """Send a single ICMP ping to check if a real host is reachable."""
    system = platform.system().lower()
    if system == "windows":
        cmd = ["ping", "-n", "1", "-w", str(timeout_ms), ip]
    else:
        wait_sec = max(1, int(round(timeout_ms / 1000.0)))
        cmd = ["ping", "-c", "1", "-W", str(wait_sec), ip]

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=max(2.0, timeout_ms / 1000.0 + 1.5),
            check=False,
        )
        out = (proc.stdout or "") + "\n" + (proc.stderr or "")
        reachable = proc.returncode == 0 and ("ttl=" in out.lower() or "bytes=" in out.lower())
        match = PING_RTT_RE.search(out)
        rtt = float(match.group(1)) if match else (1.0 if reachable else None)
        return reachable, rtt
    except (subprocess.SubprocessError, OSError):
        return False, None


def _check_tcp_port(ip: str, port: int, timeout: float = 0.3) -> bool:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            return sock.connect_ex((ip, port)) == 0
    except OSError:
        return False


def scan_open_ports(ip: str, ports: list[int] | None = None, timeout: float = 0.3) -> list[dict[str, Any]]:
    """Probe common IoT TCP ports on a real IP address."""
    target_ports = ports or list(IOT_COMMON_PORTS.keys())
    open_ports: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=min(12, len(target_ports))) as pool:
        futures = {pool.submit(_check_tcp_port, ip, p, timeout): p for p in target_ports}
        for fut in as_completed(futures):
            port = futures[fut]
            try:
                if fut.result():
                    open_ports.append(
                        {
                            "port": port,
                            "service": IOT_COMMON_PORTS.get(port, f"TCP-{port}"),
                            "insecure": port in INSECURE_PORTS,
                        }
                    )
            except Exception:
                pass
    open_ports.sort(key=lambda item: item["port"])
    return open_ports


def get_netstat_connections_for_ip(ip: str) -> dict[str, int]:
    """Inspect active TCP socket states involving the given IP via netstat."""
    counts = {"ESTABLISHED": 0, "SYN_SENT": 0, "TIME_WAIT": 0, "CLOSE_WAIT": 0, "TOTAL": 0}
    cmd = ["netstat", "-n", "-p", "TCP"] if platform.system().lower() == "windows" else ["netstat", "-nt"]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=3.0, check=False)
        for line in proc.stdout.splitlines():
            if ip not in line:
                continue
            parts = line.split()
            if len(parts) < 4:
                continue
            state = parts[-1].upper()
            counts["TOTAL"] += 1
            if state in counts:
                counts[state] += 1
    except (subprocess.SubprocessError, OSError):
        pass
    return counts


def _resolve_hostname(ip: str) -> str:
    try:
        old_timeout = socket.getdefaulttimeout()
        socket.setdefaulttimeout(0.4)
        try:
            host, _, _ = socket.gethostbyaddr(ip)
            return host
        finally:
            socket.setdefaulttimeout(old_timeout)
    except OSError:
        return ""


def _is_valid_lan_host(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if addr.is_multicast or addr.is_loopback or addr.is_unspecified:
        return False
    last_octet = int(ip.split(".")[-1])
    if last_octet in (0, 255):
        return False
    return True


def discover_lan_devices(ping_sweep: bool = True, db_path: str | None = None) -> dict[str, Any]:
    """Discover real devices on the local Wi-Fi/LAN using subnet ping sweep + ARP table."""
    local_ip = get_local_ip()
    subnet_str = ""

    if ping_sweep and local_ip != "127.0.0.1":
        try:
            net = ipaddress.ip_network(f"{local_ip}/24", strict=False)
            subnet_str = str(net)
            hosts = [str(h) for h in net.hosts() if str(h) != local_ip]
            # Fast concurrent ping to populate OS ARP table for active LAN devices
            with ThreadPoolExecutor(max_workers=64) as pool:
                list(pool.map(lambda h: ping_host(h, timeout_ms=450), hosts))
        except Exception:
            pass

    discovered: dict[str, dict[str, Any]] = {}
    try:
        proc = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=4.0, check=False)
        for match in ARP_LINE_RE.finditer(proc.stdout or ""):
            ip, mac, arp_type = match.groups()
            if arp_type.lower() == "static" or not _is_valid_lan_host(ip):
                continue
            mac_norm = mac.replace("-", ":").upper()
            if mac_norm in ("FF:FF:FF:FF:FF:FF", "00:00:00:00:00:00"):
                continue
            discovered[ip] = {
                "ip_address": ip,
                "mac_address": mac_norm,
                "arp_type": arp_type,
                "hostname": "",
                "suggested_type": "Network Router" if ip.endswith(".1") else "Environmental Sensor",
            }
    except (subprocess.SubprocessError, OSError):
        pass

    # Resolve hostnames concurrently
    with ThreadPoolExecutor(max_workers=16) as pool:
        future_map = {pool.submit(_resolve_hostname, ip): ip for ip in discovered}
        for fut in as_completed(future_map):
            ip = future_map[fut]
            try:
                discovered[ip]["hostname"] = fut.result()
            except Exception:
                pass

    existing_ips = {d["ip_address"]: d["device_id"] for d in db.get_all_devices(db_path=db_path)}
    items = []
    for ip in sorted(discovered.keys(), key=lambda x: tuple(int(p) for p in x.split("."))):
        item = discovered[ip]
        item["already_registered"] = ip in existing_ips
        item["registered_device_id"] = existing_ips.get(ip)
        items.append(item)

    return {
        "local_ip": local_ip,
        "subnet": subnet_str,
        "devices": items,
        "count": len(items),
    }


def auto_discover_and_register(db_path: str | None = None, ping_sweep: bool = True) -> dict[str, Any]:
    """Discover active Wi-Fi/LAN hosts and auto-register any new real devices."""
    discovery = discover_lan_devices(ping_sweep=ping_sweep, db_path=db_path)
    added: list[dict[str, Any]] = []
    for item in discovery.get("devices", []):
        if item.get("already_registered"):
            continue
        ip = item["ip_address"]
        dev_id = f"REAL-{ip.replace('.', '-')}"
        if db.get_device_by_id(dev_id, db_path=db_path):
            continue
        hostname = item.get("hostname") or ""
        name = hostname or f"Real LAN Device {ip}"
        if hostname.upper().startswith("ESP"):
            dtype = "ESP32 / Microcontroller"
        elif ip.endswith(".1"):
            dtype = "Network Router"
        else:
            dtype = "Wi-Fi / LAN Device"

        created = db.create_device(
            {
                "device_id": dev_id,
                "device_name": name,
                "ip_address": ip,
                "device_type": dtype,
                "status": "ONLINE",
                "is_simulated": 0,
            },
            db_path=db_path,
        )
        db.add_network_log(
            device_id=dev_id,
            ip_address=ip,
            connection_type="ARP",
            activity_status="ONLINE",
            event_description=f"[REAL] Auto-discovered new device on local Wi-Fi/LAN (MAC: {item.get('mac_address', 'unknown')})",
            packet_count=1,
            bytes_transferred=128,
            is_simulated=0,
            db_path=db_path,
        )
        added.append(created)
    return {"discovered_total": discovery.get("count", 0), "added_count": len(added), "added": added}


def probe_real_device(device_id: str, db_path: str | None = None) -> dict[str, Any]:
    """Probe a real registered device via ICMP ping, TCP port scan, and netstat, then run detection."""
    device = db.get_device_by_id(device_id, db_path=db_path)
    if not device:
        return {"error": f"Device '{device_id}' not found."}

    ip = device["ip_address"]
    reachable, rtt = ping_host(ip, timeout_ms=900)
    if not reachable:
        reachable, rtt = ping_host(ip, timeout_ms=1100)
    open_ports = scan_open_ports(ip) if reachable else []
    sock_stats = get_netstat_connections_for_ip(ip)

    now_ts = db.utc_now_iso()
    logs_written = 0

    if not reachable:
        if device["status"] != "OFFLINE":
            db.add_network_log(
                device_id=device_id,
                ip_address=ip,
                connection_type="ICMP",
                activity_status="OFFLINE",
                event_description=f"[REAL] Host {ip} did not respond to ICMP ping check.",
                packet_count=1,
                bytes_transferred=0,
                is_simulated=0,
                timestamp=now_ts,
                db_path=db_path,
            )
            logs_written += 1
    else:
        port_summary = ", ".join(f"{p['port']}/{p['service']}" for p in open_ports) or "none detected"
        primary_proto = open_ports[0]["service"].upper() if open_ports else "ICMP"
        if primary_proto == "HTTP-ALT":
            primary_proto = "HTTP"

        # If previously OFFLINE, record explicit ONLINE recovery transition
        if device["status"] == "OFFLINE":
            db.add_network_log(
                device_id=device_id,
                ip_address=ip,
                connection_type="ICMP",
                activity_status="ONLINE",
                event_description=f"[REAL] Host {ip} came online (RTT {rtt:.1f}ms)." if rtt else f"[REAL] Host {ip} came online.",
                packet_count=2,
                bytes_transferred=128,
                is_simulated=0,
                timestamp=now_ts,
                db_path=db_path,
            )
            logs_written += 1

        rtt_label = f"{rtt:.1f}ms" if rtt is not None else "ok"
        pkt_est = max(1, sock_stats["ESTABLISHED"] + 1)
        bytes_est = max(64, pkt_est * 180)
        db.add_network_log(
            device_id=device_id,
            ip_address=ip,
            connection_type=primary_proto,
            activity_status="NORMAL",
            event_description=(
                f"[REAL] Live probe ok (RTT {rtt_label}) | Open ports: {port_summary} | "
                f"Active TCP sockets: {sock_stats['ESTABLISHED']}"
            ),
            packet_count=pkt_est,
            bytes_transferred=bytes_est,
            is_simulated=0,
            timestamp=now_ts,
            db_path=db_path,
        )
        logs_written += 1

        # Flag insecure open ports (e.g. Telnet 23, FTP 21)
        insecure_open = [p for p in open_ports if p["insecure"]]
        if insecure_open:
            port_list = ", ".join(f"{p['port']} ({p['service']})" for p in insecure_open)
            db.add_network_log(
                device_id=device_id,
                ip_address=ip,
                connection_type="TCP",
                activity_status="SUSPICIOUS",
                event_description=f"[REAL] Insecure unencrypted port(s) exposed on {ip}: {port_list}",
                packet_count=len(insecure_open) * 4,
                bytes_transferred=512,
                is_simulated=0,
                timestamp=now_ts,
                db_path=db_path,
            )
            db.create_security_alert(
                device_id=device_id,
                device_name=device["device_name"],
                alert_type="INSECURE_PORT_EXPOSED",
                severity="HIGH",
                description=f"[REAL] Unencrypted service port(s) {port_list} open on real device {ip}.",
                is_simulated=0,
                created_at=now_ts,
                db_path=db_path,
            )
            logs_written += 1

        # Detect suspicious half-open SYN_SENT retry bursts in Windows socket table
        if sock_stats["SYN_SENT"] >= 3:
            db.add_network_log(
                device_id=device_id,
                ip_address=ip,
                connection_type="TCP",
                activity_status="FAILED",
                event_description=(
                    f"[REAL] {sock_stats['SYN_SENT']} half-open SYN_SENT TCP connection attempts involving {ip}."
                ),
                packet_count=sock_stats["SYN_SENT"] * 3,
                bytes_transferred=sock_stats["SYN_SENT"] * 240,
                is_simulated=0,
                timestamp=now_ts,
                db_path=db_path,
            )
            logs_written += 1

    analysis = detection.analyze_device(device_id, db_path=db_path)
    return {
        "device_id": device_id,
        "ip_address": ip,
        "reachable": reachable,
        "rtt_ms": rtt,
        "open_ports": open_ports,
        "socket_stats": sock_stats,
        "logs_written": logs_written,
        "analysis": analysis,
    }


class RealNetworkMonitor:
    """Background monitor that periodically probes registered real (non-simulated) devices."""

    def __init__(self, db_path: str | None = None) -> None:
        self.db_path = db_path
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._running = False
        self._interval_sec = 15.0
        self._cycles_completed = 0
        self._last_cycle_at: str | None = None

    def get_status(self) -> dict[str, Any]:
        with self._lock:
            devices = db.get_all_devices(db_path=self.db_path)
            real_devices = [d for d in devices if not d.get("is_simulated", 1)]
            return {
                "running": self._running,
                "interval_sec": self._interval_sec,
                "cycles_completed": self._cycles_completed,
                "last_cycle_at": self._last_cycle_at,
                "real_device_count": len(real_devices),
                "online_real_devices": sum(1 for d in real_devices if d["status"] == "ONLINE"),
                "local_ip": get_local_ip(),
            }

    def start(self, interval_sec: float | None = None) -> dict[str, Any]:
        with self._lock:
            if interval_sec is not None:
                self._interval_sec = max(3.0, min(60.0, float(interval_sec)))
            if self._running and self._thread and self._thread.is_alive():
                return self.get_status_unlocked()
            self._stop_event.clear()
            self._running = True
            self._thread = threading.Thread(target=self._run_loop, name="RealNetworkMonitorThread", daemon=True)
            self._thread.start()
            return self.get_status_unlocked()

    def stop(self) -> dict[str, Any]:
        thread_to_join: threading.Thread | None = None
        with self._lock:
            self._running = False
            self._stop_event.set()
            thread_to_join = self._thread
        if thread_to_join and thread_to_join.is_alive() and thread_to_join is not threading.current_thread():
            thread_to_join.join(timeout=2.5)
        return self.get_status()

    def get_status_unlocked(self) -> dict[str, Any]:
        devices = db.get_all_devices(db_path=self.db_path)
        real_devices = [d for d in devices if not d.get("is_simulated", 1)]
        return {
            "running": self._running,
            "interval_sec": self._interval_sec,
            "cycles_completed": self._cycles_completed,
            "last_cycle_at": self._last_cycle_at,
            "real_device_count": len(real_devices),
            "online_real_devices": sum(1 for d in real_devices if d["status"] == "ONLINE"),
            "local_ip": get_local_ip(),
        }

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                self.step_once()
            except Exception:
                pass
            with self._lock:
                wait_sec = self._interval_sec
            self._stop_event.wait(wait_sec)

    def step_once(self) -> dict[str, Any]:
        auto_added = 0
        cfg = db.get_settings(self.db_path)
        if cfg.get("auto_discover_lan", "true").lower() == "true" and (self._cycles_completed % 3 == 0):
            try:
                disc_res = auto_discover_and_register(db_path=self.db_path, ping_sweep=True)
                auto_added = disc_res.get("added_count", 0)
            except Exception:
                pass

        devices = [d for d in db.get_all_devices(db_path=self.db_path) if not d.get("is_simulated", 1)]
        results = []
        for dev in devices:
            if self._stop_event.is_set():
                break
            results.append(probe_real_device(dev["device_id"], db_path=self.db_path))

        now_ts = db.local_now_iso()
        with self._lock:
            self._cycles_completed += 1
            self._last_cycle_at = now_ts

        return {
            "auto_added": auto_added,
            "probed_devices": len(results),
            "results": results,
            "timestamp": now_ts,
        }
