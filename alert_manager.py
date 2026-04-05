"""
alert_manager.py — Alert deduplication, cooldown, severity gating, and storage.

Responsibilities:
  • Prevent alert flooding via per-(rule, entity) cooldown
  • Track alert latency (event creation → alert handling)
  • Store all alerts for post-experiment metric computation
  • Pretty-print alerts to stdout with colour-coded severity
"""

import time
import threading
from collections import defaultdict
from schema import Alert


# Cooldown period per (rule, description_prefix) in seconds
COOLDOWN_SECONDS = {
    "critical": 10.0,
    "high":     20.0,
    "medium":   30.0,
    "low":      60.0,
    "info":    120.0,
}

SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]

# ANSI colour codes for terminal output
_COLOURS = {
    "info":     "\033[37m",     # white
    "low":      "\033[32m",     # green
    "medium":   "\033[33m",     # yellow
    "high":     "\033[31m",     # red
    "critical": "\033[1;35m",   # bold magenta
}
_RESET = "\033[0m"


class AlertManager:
    def __init__(self, verbose: bool = True):
        self.verbose = verbose

        # All alerts ever handled (used for metrics)
        self.all_alerts: list[Alert] = []
        self._lock = threading.Lock()

        # Cooldown tracking: key -> last_alert_timestamp
        self._last_alert: dict[str, float] = defaultdict(float)

        # Per-severity counts (for quick summary)
        self.counts: dict[str, int] = defaultdict(int)

    # ── Main entry point ──────────────────────────────────────────────────────

    def handle(self, alert: Alert):
        """
        Called by CorrelationEngine for every candidate alert.
        Applies cooldown, stamps latency, stores, and optionally prints.
        """
        # ── Cooldown deduplication ────────────────────────────────────────────
        cooldown = COOLDOWN_SECONDS.get(alert.severity, 30.0)
        dedup_key = f"{alert.rule_name}:{alert.description[:40]}"
        now = time.time()

        with self._lock:
            last = self._last_alert[dedup_key]
            if now - last < cooldown:
                return  # suppressed
            self._last_alert[dedup_key] = now

        # ── Latency stamp ─────────────────────────────────────────────────────
        # Alert.timestamp was set at creation inside CorrelationEngine.
        # Latency = time from alert creation to here (handler).
        alert.latency_ms = (now - alert.timestamp) * 1000.0

        # ── Store ─────────────────────────────────────────────────────────────
        with self._lock:
            self.all_alerts.append(alert)
            self.counts[alert.severity] += 1

        # ── Output ────────────────────────────────────────────────────────────
        if self.verbose:
            self._print(alert)

    def _print(self, alert: Alert):
        colour = _COLOURS.get(alert.severity, "")
        ts     = time.strftime("%H:%M:%S", time.localtime(alert.timestamp))
        print(
            f"{colour}[{alert.severity.upper():8s}] "
            f"{ts} | {alert.rule_name:35s} | "
            f"score={alert.score:6.1f} | "
            f"src={','.join(alert.sources)} | "
            f"{alert.description}"
            f"{_RESET}"
        )

    # ── Utilities ─────────────────────────────────────────────────────────────

    def summary(self) -> str:
        lines = ["── Alert summary ──────────────────────────────"]
        total = sum(self.counts.values())
        for sev in SEVERITY_ORDER:
            c = self.counts.get(sev, 0)
            lines.append(f"  {sev:8s}: {c:4d}")
        lines.append(f"  {'TOTAL':8s}: {total:4d}")
        return "\n".join(lines)

    def reset(self):
        with self._lock:
            self.all_alerts.clear()
            self._last_alert.clear()
            self.counts.clear()

    def alerts_for_experiment(self, start_ts: float, end_ts: float) -> list[Alert]:
        """Return alerts that fired within [start_ts, end_ts]."""
        with self._lock:
            return [a for a in self.all_alerts
                    if start_ts <= a.timestamp <= end_ts]
