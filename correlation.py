"""
correlation.py — Correlation engine.

Implements:
  • SlidingWindowCounter  — per-key event counter over a rolling time window
  • AnomalyDetector       — z-score anomaly detection (§7 formula)
  • MultiStepTracker      — deterministic state machine for multi-step attacks
  • CorrelationEngine     — wires everything together; houses all rule detectors

Rule inventory (6 non-trivial rules + 1 anomaly module as required by §4):
  1. _rule_brute_force            — many failed logins from one IP
  2. _rule_port_scan_fast         — high distinct-port count in short window
  3. _rule_port_scan_slow         — moderate distinct-port count in long window
  4. _rule_root_login_attempt     — any root/admin credential attempt
  5. _rule_after_hours_login      — successful login between 00:00–06:00
  6. _rule_privilege_escalation   — privilege_escalation event from host sensor
  7. _rule_multistep_compromise   — multi-step: brute_force → success → suspicious_process
  [A] _rule_anomalous_conn_rate   — z-score anomaly on per-IP connection rate

§3 enforcement is centralised in _emit_alert():
  Critical requires len(sources) >= 2  OR  a confirmed multi-step pattern.
"""

import time
import threading
from collections import defaultdict, deque
from typing import Callable, Optional

from schema import Event, Alert, SeverityLevel
from scorer import Scorer, WEIGHTS


# ══════════════════════════════════════════════════════════════════════════════
# Primitives
# ══════════════════════════════════════════════════════════════════════════════

class SlidingWindowCounter:
    """
    Track how many times key k has been seen within the last `window` seconds.
    Thread-safe via per-instance lock.
    """
    def __init__(self, window_seconds: float):
        self.window = window_seconds
        self._events: dict[str, deque] = defaultdict(deque)
        self._lock = threading.Lock()

    def add(self, key: str, timestamp: float = None):
        ts = timestamp or time.time()
        with self._lock:
            self._events[key].append(ts)
            self._prune(key, ts)

    def count(self, key: str) -> int:
        with self._lock:
            self._prune(key, time.time())
            return len(self._events[key])

    def _prune(self, key: str, now: float):
        dq = self._events[key]
        cutoff = now - self.window
        while dq and dq[0] < cutoff:
            dq.popleft()

    def reset(self):
        with self._lock:
            self._events.clear()


class DistinctPortTracker:
    """
    Track the set of distinct ports accessed by each IP within a rolling window.
    Uses (bucket_start // window) so old ports naturally expire when the window
    rolls over. For more precision, maintain a deque of (port, ts) pairs.
    """
    def __init__(self, window_seconds: float):
        self.window = window_seconds
        # ip -> deque of (port, timestamp)
        self._data: dict[str, deque] = defaultdict(deque)
        self._lock = threading.Lock()

    def add(self, ip: str, port: int, timestamp: float = None):
        ts = timestamp or time.time()
        with self._lock:
            self._data[ip].append((port, ts))
            self._prune(ip, ts)

    def distinct_count(self, ip: str) -> int:
        with self._lock:
            self._prune(ip, time.time())
            return len({p for p, _ in self._data[ip]})

    def _prune(self, ip: str, now: float):
        dq = self._data[ip]
        cutoff = now - self.window
        while dq and dq[0][1] < cutoff:
            dq.popleft()

    def reset(self):
        with self._lock:
            self._data.clear()


class AnomalyDetector:
    """
    Lightweight z-score anomaly detector per feature key.
    Formula from §7: z_f = (f_t - μ_f) / (σ_f + ε)

    Maintains a rolling sample window. Returns 0.0 until min_samples
    have been collected (avoids spurious alerts during warm-up).
    """
    def __init__(self, window: int = 100, threshold: float = 3.0,
                 epsilon: float = 1e-6, min_samples: int = 10):
        self.window      = window
        self.threshold   = threshold
        self.epsilon     = epsilon
        self.min_samples = min_samples
        self._samples: dict[str, deque] = defaultdict(lambda: deque(maxlen=window))
        self._lock = threading.Lock()

    def update_and_score(self, feature: str, value: float) -> float:
        """
        Add `value` to the rolling history for `feature`.
        Returns z-score if anomalous (>= threshold), else 0.0.
        """
        with self._lock:
            samples = self._samples[feature]
            samples.append(value)
            n = len(samples)
            if n < self.min_samples:
                return 0.0
            mu    = sum(samples) / n
            sigma = (sum((x - mu) ** 2 for x in samples) / n) ** 0.5
            z     = abs(value - mu) / (sigma + self.epsilon)
            return z if z >= self.threshold else 0.0

    def reset(self):
        with self._lock:
            self._samples.clear()


# ══════════════════════════════════════════════════════════════════════════════
# Multi-step attack state machine (§3 — deterministic pattern detection)
# ══════════════════════════════════════════════════════════════════════════════

class MultiStepTracker:
    """
    Tracks the progression of a multi-step attack per entity (IP or username).

    Pattern: brute_force_triggered → successful_login → suspicious_process
    → emit Critical (regardless of source count, per §3 "OR multi-step pattern")

    States per entity:
      0 — no activity
      1 — brute force detected (>= threshold failed logins)
      2 — successful login after brute force (compromise suspected)
      3 — suspicious process after compromise (confirmed attack chain)

    Each state has a TTL; stale states are reset on next access.
    """
    TTL = 300.0   # seconds — how long a partial chain is remembered

    def __init__(self):
        # entity -> (state: int, timestamp: float)
        self._states: dict[str, tuple] = {}
        self._lock = threading.Lock()

    def get_state(self, entity: str) -> int:
        with self._lock:
            if entity not in self._states:
                return 0
            state, ts = self._states[entity]
            if time.time() - ts > self.TTL:
                del self._states[entity]
                return 0
            return state

    def advance(self, entity: str, to_state: int) -> bool:
        """
        Advance entity to `to_state` if it's a valid forward transition.
        Returns True if the transition happened.
        """
        with self._lock:
            current = 0
            if entity in self._states:
                current, ts = self._states[entity]
                if time.time() - ts > self.TTL:
                    current = 0
            # Only allow forward transitions
            if to_state == current + 1:
                self._states[entity] = (to_state, time.time())
                return True
            # Allow re-triggering state 1 (repeated brute force)
            if to_state == 1 and current == 0:
                self._states[entity] = (1, time.time())
                return True
            return False

    def reset(self, entity: str = None):
        with self._lock:
            if entity:
                self._states.pop(entity, None)
            else:
                self._states.clear()


# ══════════════════════════════════════════════════════════════════════════════
# Correlation Engine
# ══════════════════════════════════════════════════════════════════════════════

# Time window for cross-source evidence correlation (§4 "sliding time-window")
CORR_WINDOW      = 60.0    # seconds — for fast attacks
SLOW_SCAN_WINDOW = 300.0   # seconds — for slow port scans

# Brute-force thresholds
BF_LOW      =  5
BF_MEDIUM   = 10
BF_HIGH     = 20

# Port scan thresholds (distinct ports)
FAST_SCAN_THRESHOLD = 15   # distinct ports within CORR_WINDOW
SLOW_SCAN_THRESHOLD = 10   # distinct ports within SLOW_SCAN_WINDOW


class CorrelationEngine:
    def __init__(self, alert_callback: Callable[[Alert], None], scorer: Scorer):
        self.alert_callback = alert_callback
        self.scorer         = scorer

        # ── Sliding window counters ───────────────────────────────────────────
        self._bf_counter   = SlidingWindowCounter(CORR_WINDOW)   # failed logins
        self._conn_counter = SlidingWindowCounter(CORR_WINDOW)   # connections/IP

        # ── Distinct port trackers ────────────────────────────────────────────
        self._fast_ports = DistinctPortTracker(CORR_WINDOW)
        self._slow_ports = DistinctPortTracker(SLOW_SCAN_WINDOW)

        # ── Anomaly detector ─────────────────────────────────────────────────
        self._anomaly = AnomalyDetector(window=100, threshold=3.0)

        # ── Multi-step tracker ───────────────────────────────────────────────
        self._multistep = MultiStepTracker()

        # ── Cross-source evidence: entity -> {source -> [timestamps]} ─────────
        self._cross_evidence: dict[str, dict] = defaultdict(
            lambda: defaultdict(list)
        )
        self._ce_lock = threading.Lock()

        # ── Dedup: track which entities already have high-severity alerts ──────
        # Used to avoid re-checking multi-step transitions for settled entities
        self._alerted_critical: set = set()

    # ── Public entry point ────────────────────────────────────────────────────

    def ingest(self, event: Event):
        """Called by EventBus for every published event."""
        self._update_cross_evidence(event)
        self._run_all_rules(event)

    def reset(self):
        """Clear all state between experiments."""
        self._bf_counter.reset()
        self._conn_counter.reset()
        self._fast_ports.reset()
        self._slow_ports.reset()
        self._anomaly.reset()
        self._multistep.reset()
        self._alerted_critical.clear()
        with self._ce_lock:
            self._cross_evidence.clear()
        self.scorer.reset()

    # ── Cross-source evidence tracking ───────────────────────────────────────

    def _update_cross_evidence(self, event: Event):
        key = event.src_ip or event.username
        if not key:
            return
        now = time.time()
        with self._ce_lock:
            self._cross_evidence[key][event.source].append(event.timestamp)
            # Prune stale entries
            for src in list(self._cross_evidence[key]):
                self._cross_evidence[key][src] = [
                    t for t in self._cross_evidence[key][src]
                    if now - t < CORR_WINDOW
                ]

    def _sources_corroborated(self, entity: str) -> bool:
        """True if ≥2 independent sensors have evidence within CORR_WINDOW."""
        with self._ce_lock:
            ev = self._cross_evidence.get(entity, {})
            active = [s for s, ts in ev.items() if len(ts) > 0]
            return len(active) >= 2

    def _active_sources(self, entity: str) -> list:
        with self._ce_lock:
            ev = self._cross_evidence.get(entity, {})
            return [s for s, ts in ev.items() if len(ts) > 0]

    # ── Alert emission (§3 enforcement) ──────────────────────────────────────

    def _emit_alert(self, rule: str, severity: SeverityLevel, score: float,
                    entity: str, description: str,
                    event_ids: list = None,
                    multistep: bool = False):
        """
        Central alert emitter.

        §3 rule enforced here:
          Critical requires EITHER:
            (a) sources_corroborated(entity) — evidence from ≥2 sensors, OR
            (b) multistep=True              — confirmed multi-step pattern
          If neither holds, severity is capped at 'high'.
        """
        sources = self._active_sources(entity)
        if not sources:
            # Fall back to whatever source the entity implies
            sources = ["network"] if "." in entity else ["host"]

        if severity == "critical":
            if not multistep and not self._sources_corroborated(entity):
                severity = "high"

        alert = Alert(
            rule_name           = rule,
            severity            = severity,
            score               = score,
            sources             = list(set(sources)),
            description         = description,
            contributing_events = event_ids or [],
        )
        self.alert_callback(alert)

    # ══════════════════════════════════════════════════════════════════════════
    # Rule dispatcher
    # ══════════════════════════════════════════════════════════════════════════

    def _run_all_rules(self, event: Event):
        self._rule_brute_force(event)
        self._rule_port_scan_fast(event)
        self._rule_port_scan_slow(event)
        self._rule_root_login_attempt(event)
        self._rule_after_hours_login(event)
        self._rule_privilege_escalation(event)
        self._rule_multistep_compromise(event)
        self._rule_anomalous_conn_rate(event)   # anomaly module

    # ══════════════════════════════════════════════════════════════════════════
    # Rule 1: Brute-force login
    # ══════════════════════════════════════════════════════════════════════════

    def _rule_brute_force(self, event: Event):
        """
        Detect many failed logins from the same source IP within CORR_WINDOW.
        Escalates severity based on count; upgrades to Critical if network
        sensor also recorded connection attempts from the same IP.
        """
        if event.event_type != "failed_login":
            return

        key = f"bf:{event.src_ip}"
        self._bf_counter.add(key, event.timestamp)
        count = self._bf_counter.count(key)

        # Add weighted evidence to scorer
        self.scorer.add_evidence(event.src_ip, "failed_login",
                                 weight=WEIGHTS["failed_login"],
                                 timestamp=event.timestamp)

        # Advance multi-step state machine
        if count >= BF_LOW:
            self._multistep.advance(event.src_ip, 1)

        # Determine severity by count
        if count >= BF_HIGH:
            severity = "high"
        elif count >= BF_MEDIUM:
            severity = "medium"
        elif count >= BF_LOW:
            severity = "low"
        else:
            return

        # Use unified scorer to potentially upgrade severity
        score_sev = self.scorer.get_severity(event.src_ip)
        score_val = self.scorer.get_score(event.src_ip)

        # Upgrade to critical if corroborated by network sensor
        final_sev = "critical" if self._sources_corroborated(event.src_ip) else severity

        self._emit_alert(
            rule        = "brute_force",
            severity    = final_sev,
            score       = score_val,
            entity      = event.src_ip,
            description = (f"{count} failed logins from {event.src_ip} "
                           f"in {CORR_WINDOW:.0f}s window"),
            event_ids   = [event.event_id],
        )

    # ══════════════════════════════════════════════════════════════════════════
    # Rule 2: Fast port scan
    # ══════════════════════════════════════════════════════════════════════════

    def _rule_port_scan_fast(self, event: Event):
        """
        Detect rapid access to many DISTINCT ports from one IP within
        CORR_WINDOW. Tracks distinct ports (not connection count) to avoid
        false positives from repeated connections to the same port.
        """
        if event.event_type != "port_connect":
            return
        if not event.src_ip or not event.port:
            return

        self._fast_ports.add(event.src_ip, event.port, event.timestamp)
        distinct = self._fast_ports.distinct_count(event.src_ip)

        # Add weighted evidence per new distinct port
        self.scorer.add_evidence(event.src_ip, "distinct_port",
                                 weight=WEIGHTS["distinct_port"],
                                 timestamp=event.timestamp)

        if distinct < FAST_SCAN_THRESHOLD:
            return

        score_val = self.scorer.get_score(event.src_ip)
        final_sev = "critical" if self._sources_corroborated(event.src_ip) else "high"

        self._emit_alert(
            rule        = "port_scan_fast",
            severity    = final_sev,
            score       = score_val,
            entity      = event.src_ip,
            description = (f"Fast port scan: {distinct} distinct ports from "
                           f"{event.src_ip} in {CORR_WINDOW:.0f}s"),
            event_ids   = [event.event_id],
        )

    # ══════════════════════════════════════════════════════════════════════════
    # Rule 3: Slow port scan
    # ══════════════════════════════════════════════════════════════════════════

    def _rule_port_scan_slow(self, event: Event):
        """
        Detect slow port scans that evade short-window detectors by using a
        longer SLOW_SCAN_WINDOW (300s) with a lower distinct-port threshold.

        This catches attackers who scan at e.g. 1 port per 10–30 seconds.

        TODO for student: tune SLOW_SCAN_THRESHOLD and SLOW_SCAN_WINDOW
        by running the slow_port_scan scenario and observing detection latency.
        Consider adding a minimum inter-event gap check to confirm "slowness".
        """
        if event.event_type != "port_connect":
            return
        if not event.src_ip or not event.port:
            return

        self._slow_ports.add(event.src_ip, event.port, event.timestamp)
        distinct = self._slow_ports.distinct_count(event.src_ip)

        if distinct < SLOW_SCAN_THRESHOLD:
            return

        # Slow scan is inherently single-source (network only) unless host
        # sensor also sees activity from the same IP.
        final_sev = "critical" if self._sources_corroborated(event.src_ip) else "medium"

        self._emit_alert(
            rule        = "port_scan_slow",
            severity    = final_sev,
            score       = float(distinct),
            entity      = event.src_ip,
            description = (f"Slow port scan: {distinct} distinct ports from "
                           f"{event.src_ip} in {SLOW_SCAN_WINDOW:.0f}s"),
            event_ids   = [event.event_id],
        )

    # ══════════════════════════════════════════════════════════════════════════
    # Rule 4: Root / admin login attempt
    # ══════════════════════════════════════════════════════════════════════════

    def _rule_root_login_attempt(self, event: Event):
        """
        Any failed login attempt targeting privileged accounts (root, admin,
        administrator, sudo) is inherently high-risk regardless of count.
        Immediately scored and reported at High; Critical if corroborated.
        """
        PRIVILEGED = {"root", "admin", "administrator", "sudo", "wheel"}
        if event.event_type != "failed_login":
            return
        if event.username.lower() not in PRIVILEGED:
            return

        self.scorer.add_evidence(
            event.username or event.src_ip, "root_login_attempt",
            weight=WEIGHTS["root_login_attempt"], timestamp=event.timestamp
        )
        entity    = event.src_ip or event.username
        score_val = self.scorer.get_score(entity)
        final_sev = "critical" if self._sources_corroborated(entity) else "high"

        self._emit_alert(
            rule        = "root_login_attempt",
            severity    = final_sev,
            score       = score_val,
            entity      = entity,
            description = (f"Privileged account '{event.username}' targeted "
                           f"from {event.src_ip}"),
            event_ids   = [event.event_id],
        )

    # ══════════════════════════════════════════════════════════════════════════
    # Rule 5: After-hours successful login
    # ══════════════════════════════════════════════════════════════════════════

    def _rule_after_hours_login(self, event: Event):
        """
        A successful login between 00:00 and 06:00 local time is suspicious.
        Scored as Medium; Critical if the same IP also has network anomalies.

        TODO for student: make the after-hours window configurable (pass in
        as constructor argument). Also consider adding day-of-week logic —
        weekend logins outside business hours are even more suspicious.
        """
        if event.event_type != "successful_login":
            return

        hour = time.localtime(event.timestamp).tm_hour
        if not (0 <= hour < 6):
            return

        entity = event.src_ip or event.username
        self.scorer.add_evidence(entity, "after_hours_login",
                                 weight=WEIGHTS["after_hours_login"],
                                 timestamp=event.timestamp)
        score_val = self.scorer.get_score(entity)
        final_sev = "critical" if self._sources_corroborated(entity) else "medium"

        self._emit_alert(
            rule        = "after_hours_login",
            severity    = final_sev,
            score       = score_val,
            entity      = entity,
            description = (f"Successful login at {hour:02d}:00 by "
                           f"'{event.username}' from {event.src_ip}"),
            event_ids   = [event.event_id],
        )

    # ══════════════════════════════════════════════════════════════════════════
    # Rule 6: Privilege escalation
    # ══════════════════════════════════════════════════════════════════════════

    def _rule_privilege_escalation(self, event: Event):
        """
        A privilege_escalation event from the host sensor is immediately
        High severity. If the same IP also triggered network anomalies, or
        if the multi-step tracker shows prior brute force, escalate to Critical.

        This rule directly interacts with the multi-step tracker: a privilege
        escalation after a successful login advances the chain to state 2.
        """
        if event.event_type != "privilege_escalation":
            return

        entity = event.src_ip or event.username
        self.scorer.add_evidence(entity, "privilege_escalation",
                                 weight=WEIGHTS["privilege_escalation"],
                                 timestamp=event.timestamp)

        # Advance multi-step: priv-esc counts as post-login compromise
        ms_state = self._multistep.get_state(entity)
        if ms_state >= 1:
            self._multistep.advance(entity, 2)

        score_val  = self.scorer.get_score(entity)
        corroborated = self._sources_corroborated(entity)
        ms_active  = self._multistep.get_state(entity) >= 2

        final_sev = "critical" if (corroborated or ms_active) else "high"

        self._emit_alert(
            rule        = "privilege_escalation",
            severity    = final_sev,
            score       = score_val,
            entity      = entity,
            description = (f"Privilege escalation by '{event.username}' "
                           f"from {event.src_ip}"),
            event_ids   = [event.event_id],
            multistep   = ms_active,
        )

    # ══════════════════════════════════════════════════════════════════════════
    # Rule 7: Multi-step compromise (deterministic chain — §3)
    # ══════════════════════════════════════════════════════════════════════════

    def _rule_multistep_compromise(self, event: Event):
        """
        Tracks the three-stage kill-chain:
          Stage 1: brute_force detected         (handled in _rule_brute_force)
          Stage 2: successful_login after stage 1
          Stage 3: suspicious_process after stage 2  →  emit Critical

        This is the "multi-step pattern" path from §3 that allows Critical
        even with a single sensor (multistep=True bypasses source count check).

        State transitions:
          0 → 1: triggered by _rule_brute_force when count >= BF_LOW
          1 → 2: successful_login from same IP
          2 → 3: suspicious_process from same IP → CRITICAL emitted here
        """
        entity = event.src_ip or event.username
        if not entity:
            return

        ms_state = self._multistep.get_state(entity)

        if event.event_type == "successful_login" and ms_state == 1:
            # Brute force previously detected; now a login succeeded → compromise
            self._multistep.advance(entity, 2)
            self.scorer.add_evidence(entity, "successful_after_brute",
                                     weight=WEIGHTS["successful_after_brute"],
                                     timestamp=event.timestamp)
            score_val = self.scorer.get_score(entity)
            self._emit_alert(
                rule        = "multistep_compromise_stage2",
                severity    = "high",
                score       = score_val,
                entity      = entity,
                description = (f"Successful login from {entity} after brute force "
                               f"— possible compromise"),
                event_ids   = [event.event_id],
            )

        elif event.event_type == "suspicious_process" and ms_state == 2:
            # Login succeeded after brute force; now suspicious process → full chain
            self._multistep.advance(entity, 3)
            self.scorer.add_evidence(entity, "suspicious_process",
                                     weight=WEIGHTS["suspicious_process"],
                                     timestamp=event.timestamp)
            score_val = self.scorer.get_score(entity)
            self._emit_alert(
                rule        = "multistep_compromise_critical",
                severity    = "critical",       # §3: multi-step bypass
                score       = score_val,
                entity      = entity,
                description = (f"MULTI-STEP ATTACK CONFIRMED: brute force → "
                               f"login → suspicious process '{event.process}' "
                               f"from {entity}"),
                event_ids   = [event.event_id],
                multistep   = True,             # bypasses source-count check
            )

    # ══════════════════════════════════════════════════════════════════════════
    # Anomaly module [A]: Z-score connection rate anomaly (§4, §7)
    # ══════════════════════════════════════════════════════════════════════════

    def _rule_anomalous_conn_rate(self, event: Event):
        """
        Statistical anomaly detection on per-IP connection rate.
        Uses the rolling z-score formula from §7:
            z_f = (f_t - μ_f) / (σ_f + ε)

        Emits Medium alert when z >= threshold (3.0 by default).
        Does not emit Critical on its own (single-source anomaly).

        TODO for student: extend this to also track login attempt rate and
        distinct-user rate per IP as separate features. The AnomalyDetector
        supports arbitrary feature keys — just call update_and_score() with
        a new key like "login_rate:{ip}".
        """
        if event.event_type != "port_connect" or not event.src_ip:
            return

        key = f"net:{event.src_ip}"
        self._conn_counter.add(key, event.timestamp)
        rate = self._conn_counter.count(key)   # connections/CORR_WINDOW

        z = self._anomaly.update_and_score(f"conn_rate:{event.src_ip}", float(rate))
        if z == 0.0:
            return

        self.scorer.add_evidence(event.src_ip, "anomaly_connection",
                                 weight=WEIGHTS["anomaly_connection"] * z,
                                 timestamp=event.timestamp)
        score_val = self.scorer.get_score(event.src_ip)
        final_sev = "critical" if self._sources_corroborated(event.src_ip) else "medium"

        self._emit_alert(
            rule        = "anomalous_conn_rate",
            severity    = final_sev,
            score       = score_val,
            entity      = event.src_ip,
            description = (f"Anomalous connection rate from {event.src_ip}: "
                           f"rate={rate}, z={z:.2f}"),
            event_ids   = [event.event_id],
        )
