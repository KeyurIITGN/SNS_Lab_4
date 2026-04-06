"""
host_sensor.py — Host-level sensor.

Generates synthetic host log events (failed logins, successful logins,
process creations, privilege escalation, etc.). Publishes Event(source="host")
objects to the EventBus.

In a real deployment you'd tail /var/log/auth.log or use auditd. Here we
generate synthetic events from the AttackSimulator.
"""

import time
import threading
from schema import Event, Label
from event_bus import EventBus


class HostSensor:
    def __init__(self, bus: EventBus):
        self.bus      = bus
        self._enabled = True
        self._lock    = threading.Lock()

    # ── Sensor control ────────────────────────────────────────────────────────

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

    def emit(self, event_type: str, username: str = "", process: str = "",
             src_ip: str = "", label: Label = "benign", **metadata):
        if not self.is_enabled:
            return
        e = Event(
            source     = "host",
            event_type = event_type,
            username   = username,
            process    = process,
            src_ip     = src_ip,
            label      = label,
            metadata   = metadata,
        )
        self.bus.publish(e)

    # ── Typed convenience emitters ────────────────────────────────────────────

    def failed_login(self, username: str, src_ip: str, label: Label = "benign"):
        self.emit("failed_login", username=username, src_ip=src_ip, label=label)

    def successful_login(self, username: str, src_ip: str, label: Label = "benign"):
        self.emit("successful_login", username=username, src_ip=src_ip, label=label)

    def suspicious_process(self, process: str, username: str,
                           src_ip: str = "",
                           label: Label = "malicious"):
        self.emit("suspicious_process", process=process, username=username,
                  src_ip=src_ip, label=label)

    def privilege_escalation(self, username: str, src_ip: str = "",
                             label: Label = "malicious"):
        self.emit("privilege_escalation", username=username, src_ip=src_ip,
                  label=label)

    def repeated_failed_logins(self, username: str, src_ip: str, count: int,
                                delay: float = 0.0, label: Label = "malicious"):
        """Emit 'count' failed login events — convenience for brute-force."""
        for _ in range(count):
            self.failed_login(username, src_ip, label=label)
            if delay:
                time.sleep(delay)
