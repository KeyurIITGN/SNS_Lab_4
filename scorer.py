"""
scorer.py — Unified weighted evidence scorer.

Implements score(u, t) = Σ w(e) from §7 of the spec.

Each rule in CorrelationEngine calls scorer.add_evidence() with a weight.
The scorer maintains a rolling sum per (entity_key, time_window) and exposes
the current score for threshold checks.

This is the single source of truth for "how suspicious is entity X right now?"
The CorrelationEngine reads it; the AlertManager never touches it directly.
"""

import time
from collections import defaultdict
from dataclasses import dataclass, field


# ── Evidence weights (tunable) ────────────────────────────────────────────────
# These are the w(e) values in the spec formula.
WEIGHTS = {
    "failed_login":           1.5,
    "root_login_attempt":     4.0,
    "port_connect":           0.5,
    "distinct_port":          1.0,   # per unique port accessed
    "suspicious_process":     5.0,
    "privilege_escalation":   8.0,
    "after_hours_login":      3.0,
    "anomaly_connection":     2.0,   # per z-score unit above threshold
    "successful_after_brute": 6.0,   # multi-step signal
}

# Score thresholds → severity
THRESHOLDS = {
    "critical": 20.0,
    "high":     12.0,
    "medium":    6.0,
    "low":       2.0,
    # below 2.0 → "info"
}


@dataclass
class WeightedEntry:
    weight:    float
    timestamp: float
    rule:      str


class EntityScorer:
    """
    Maintains a sliding-window weighted score for a single entity
    (an IP address or username string).
    """
    def __init__(self, window_seconds: float = 120.0):
        self.window  = window_seconds
        self._entries: list[WeightedEntry] = []

    def add(self, rule: str, weight: float, timestamp: float = None):
        ts = timestamp or time.time()
        self._entries.append(WeightedEntry(weight=weight, timestamp=ts, rule=rule))
        self._prune(ts)

    def score(self) -> float:
        self._prune(time.time())
        return sum(e.weight for e in self._entries)

    def contributing_rules(self) -> list[str]:
        self._prune(time.time())
        return [e.rule for e in self._entries]

    def _prune(self, now: float):
        cutoff = now - self.window
        self._entries = [e for e in self._entries if e.timestamp >= cutoff]


class Scorer:
    """
    Global scorer: manages one EntityScorer per entity key.
    Used by CorrelationEngine to aggregate cross-rule evidence.
    """
    def __init__(self, window_seconds: float = 120.0):
        self.window   = window_seconds
        self._scorers: dict[str, EntityScorer] = defaultdict(
            lambda: EntityScorer(window_seconds)
        )

    def add_evidence(self, entity: str, rule: str,
                     weight: float = None, timestamp: float = None):
        """
        Add weighted evidence for 'entity' (ip or username).
        Weight defaults to WEIGHTS[rule] if not overridden.
        """
        w = weight if weight is not None else WEIGHTS.get(rule, 1.0)
        self._scorers[entity].add(rule=rule, weight=w, timestamp=timestamp)

    def get_score(self, entity: str) -> float:
        return self._scorers[entity].score()

    def get_severity(self, entity: str) -> str:
        s = self.get_score(entity)
        if s >= THRESHOLDS["critical"]: return "critical"
        if s >= THRESHOLDS["high"]:     return "high"
        if s >= THRESHOLDS["medium"]:   return "medium"
        if s >= THRESHOLDS["low"]:      return "low"
        return "info"

    def get_rules(self, entity: str) -> list[str]:
        return self._scorers[entity].contributing_rules()

    def reset(self, entity: str = None):
        """Reset one entity's score, or all if entity is None."""
        if entity:
            self._scorers.pop(entity, None)
        else:
            self._scorers.clear()
