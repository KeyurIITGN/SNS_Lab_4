"""
network_sensor.py — Network-level sensor.

Operates on flow-level metadata only (src_ip, dst_ip, port, protocol,
timestamp). No deep packet inspection. Publishes Event(source="network")
objects to the EventBus.

The sensor has an _enabled flag to simulate sensor failure (§6 threat model).
"""

import socket
import threading
import time
from schema import Event, Label
from event_bus import EventBus


class NetworkSensor:
    def __init__(self, bus: EventBus, listen_port: int = 19999):
        self.bus         = bus
        self.listen_port = listen_port
        self._enabled    = True
        self._lock       = threading.Lock()

    # ── Sensor control (for sensor-failure scenario) ──────────────────────────

    def disable(self):
        with self._lock:
            self._enabled = False

    def enable(self):
        with self._lock:
            self._enabled = True

    @property
    def is_enabled(self) -> bool:
        with self._lock:
            return self._enabled

    # ── Core emit ─────────────────────────────────────────────────────────────

    def emit(self, event_type: str, src_ip: str, port: int,
             label: Label = "benign", **metadata):
        """
        Publish one network event. Silently dropped if sensor is disabled.
        'label' is ground-truth — set by the simulator, never by real traffic.
        """
        if not self.is_enabled:
            return
        e = Event(
            source     = "network",
            event_type = event_type,
            src_ip     = src_ip,
            dst_ip     = "127.0.0.1",
            port       = port,
            label      = label,
            metadata   = metadata,
        )
        self.bus.publish(e)

    # ── Convenience emitters (used by AttackSimulator) ────────────────────────

    def port_connect(self, src_ip: str, port: int, label: Label = "benign"):
        self.emit("port_connect", src_ip=src_ip, port=port, label=label)

    def connection_flood(self, src_ip: str, port: int, count: int,
                         delay: float = 0.0, label: Label = "malicious"):
        for _ in range(count):
            self.emit("port_connect", src_ip=src_ip, port=port, label=label)
            if delay:
                time.sleep(delay)

    # ── Optional: real socket listener ───────────────────────────────────────
    # Uncomment and call start_listener() if you want to capture actual traffic
    # on localhost in addition to synthetic events.

    def start_listener(self) -> threading.Thread:
        t = threading.Thread(target=self._listen_loop, daemon=True,
                             name="NetworkSensor-listener")
        t.start()
        return t

    def _listen_loop(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            srv.bind(("127.0.0.1", self.listen_port))
            srv.listen(64)
            srv.settimeout(1.0)
            while self.is_enabled:
                try:
                    conn, addr = srv.accept()
                    self.emit("port_connect", src_ip=addr[0],
                              port=self.listen_port, label="benign")
                    conn.close()
                except socket.timeout:
                    continue
        except OSError as e:
            print(f"[NetworkSensor] listen failed: {e}")
        finally:
            srv.close()
