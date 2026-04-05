"""
metrics.py — IDS evaluation metrics (§9).

Computes:
  • Precision, Recall, F1-score
  • False Positive Rate (FPR), False Negative Rate (FNR)
  • Alert generation latency (mean, p50, p95, p99)
  • CPU and memory usage (via psutil)

Ground-truth methodology:
  The AttackSimulator labels every event it emits as "benign" or "malicious".
  An experiment's ground truth is: any time window that had at least one
  malicious event is a positive interval; benign-only windows are negatives.

  For per-alert classification:
    TP: alert fired AND the contributing event window had malicious events
    FP: alert fired BUT all events in that window were benign
    FN: malicious events existed BUT no alert was raised above severity threshold
    TN: no malicious events AND no alert raised

  We use a simple event-level approach: for each malicious src_ip in the
  ground truth, check if any alert was raised with that ip in its description.
"""

import time
import statistics
from dataclasses import dataclass, field
from typing import Optional
from schema import Alert, Event

try:
    import psutil
    _PSUTIL = True
except ImportError:
    _PSUTIL = False
    print("[metrics] psutil not found — install with: pip install psutil")


@dataclass
class ExperimentResult:
    name: str
    start_ts:   float
    end_ts:     float
    alerts:     list = field(default_factory=list)    # list[Alert]
    events:     list = field(default_factory=list)    # list[Event]

    # Computed metrics
    tp: int = 0
    fp: int = 0
    fn: int = 0
    tn: int = 0

    precision:  Optional[float] = None
    recall:     Optional[float] = None
    f1:         Optional[float] = None
    fpr:        Optional[float] = None
    fnr:        Optional[float] = None

    latency_mean_ms: Optional[float] = None
    latency_p50_ms:  Optional[float] = None
    latency_p95_ms:  Optional[float] = None
    latency_p99_ms:  Optional[float] = None

    cpu_pct:    Optional[float] = None
    mem_mb:     Optional[float] = None


class MetricsCollector:
    """
    Wraps an experiment, collects events and alerts, then computes metrics.

    Usage:
        mc = MetricsCollector()
        mc.start_experiment("brute_force")
        # ... run scenario ...
        result = mc.end_experiment(mgr.all_alerts, all_ingested_events)
        print(MetricsCollector.format(result))
    """

    def __init__(self, severity_threshold: str = "low"):
        """
        severity_threshold: minimum severity for an alert to count as a
        detection (alerts below this are treated as not fired).
        """
        self._threshold = severity_threshold
        self._sev_order = ["info", "low", "medium", "high", "critical"]
        self._results: list[ExperimentResult] = []

        # Resource sampling
        self._cpu_samples: list[float] = []
        self._mem_samples: list[float] = []
        self._sampling = False
        self._sample_thread = None

        if _PSUTIL:
            self._proc = psutil.Process()

    # ── Experiment lifecycle ──────────────────────────────────────────────────

    def start_experiment(self, name: str) -> ExperimentResult:
        result = ExperimentResult(name=name, start_ts=time.time(), end_ts=0)
        self._current = result
        self._cpu_samples.clear()
        self._mem_samples.clear()
        self._start_resource_sampling()
        return result

    def end_experiment(self, all_alerts: list, all_events: list) -> ExperimentResult:
        r = self._current
        r.end_ts = time.time()

        # Filter to this experiment's time window
        r.alerts = [a for a in all_alerts
                    if r.start_ts <= a.timestamp <= r.end_ts
                    and self._meets_threshold(a.severity)]
        r.events = [e for e in all_events
                    if r.start_ts <= e.timestamp <= r.end_ts]

        self._stop_resource_sampling()
        self._compute_classification(r)
        self._compute_latency(r)
        self._compute_resources(r)
        self._results.append(r)
        return r

    # ── Classification ────────────────────────────────────────────────────────

    def _compute_classification(self, r: ExperimentResult):
        """
        Entity-level classification:
          - A 'malicious entity' is any src_ip (or username) that emitted
            at least one malicious event during the experiment window.
          - A 'positive detection' is an alert whose description mentions
            the malicious entity's identifier.
        """
        # Collect all malicious entities from ground truth events
        malicious_entities: set = set()
        benign_entities:    set = set()
        for e in r.events:
            key = e.src_ip or e.username
            if not key:
                continue
            if e.label == "malicious":
                malicious_entities.add(key)
            else:
                benign_entities.add(key)
        benign_entities -= malicious_entities  # pure benign only

        # Collect alerted entities
        alerted_entities: set = set()
        for a in r.alerts:
            # Extract entity from description (all descriptions include the IP)
            for entity in malicious_entities | benign_entities:
                if entity in a.description:
                    alerted_entities.add(entity)
                    break

        # TP: malicious entity that was alerted
        tp_set = malicious_entities & alerted_entities
        # FP: benign entity that was alerted
        fp_set = benign_entities & alerted_entities
        # FN: malicious entity that was NOT alerted
        fn_set = malicious_entities - alerted_entities
        # TN: benign entity that was NOT alerted
        tn_set = benign_entities - alerted_entities

        r.tp = len(tp_set)
        r.fp = len(fp_set)
        r.fn = len(fn_set)
        r.tn = len(tn_set)

        # Precision = TP / (TP + FP)
        if r.tp + r.fp > 0:
            r.precision = r.tp / (r.tp + r.fp)

        # Recall = TP / (TP + FN)
        if r.tp + r.fn > 0:
            r.recall = r.tp / (r.tp + r.fn)

        # F1 = 2 * P * R / (P + R)
        if r.precision and r.recall and (r.precision + r.recall) > 0:
            r.f1 = 2 * r.precision * r.recall / (r.precision + r.recall)

        # FPR = FP / (FP + TN)
        if r.fp + r.tn > 0:
            r.fpr = r.fp / (r.fp + r.tn)

        # FNR = FN / (FN + TP)
        if r.fn + r.tp > 0:
            r.fnr = r.fn / (r.fn + r.tp)

    # ── Latency ───────────────────────────────────────────────────────────────

    def _compute_latency(self, r: ExperimentResult):
        """
        Latency = time between Alert.timestamp (set at creation in
        CorrelationEngine) and the moment AlertManager.handle() stamps it.
        AlertManager stores this in Alert.latency_ms.
        """
        latencies = [a.latency_ms for a in r.alerts if a.latency_ms is not None]
        if not latencies:
            return
        r.latency_mean_ms = statistics.mean(latencies)
        r.latency_p50_ms  = statistics.median(latencies)
        sorted_l = sorted(latencies)
        n = len(sorted_l)
        r.latency_p95_ms  = sorted_l[int(0.95 * n) - 1] if n >= 20 else sorted_l[-1]
        r.latency_p99_ms  = sorted_l[int(0.99 * n) - 1] if n >= 100 else sorted_l[-1]

    # ── Resource sampling ─────────────────────────────────────────────────────

    def _start_resource_sampling(self):
        if not _PSUTIL:
            return
        self._sampling = True
        import threading

        def _sample():
            while self._sampling:
                self._cpu_samples.append(self._proc.cpu_percent(interval=0.5))
                self._mem_samples.append(
                    self._proc.memory_info().rss / (1024 * 1024)  # MB
                )

        self._sample_thread = threading.Thread(target=_sample, daemon=True)
        self._sample_thread.start()

    def _stop_resource_sampling(self):
        self._sampling = False

    def _compute_resources(self, r: ExperimentResult):
        if self._cpu_samples:
            r.cpu_pct = statistics.mean(self._cpu_samples)
        if self._mem_samples:
            r.mem_mb = statistics.mean(self._mem_samples)

    # ── Helpers ───────────────────────────────────────────────────────────────

    def _meets_threshold(self, severity: str) -> bool:
        try:
            return (self._sev_order.index(severity) >=
                    self._sev_order.index(self._threshold))
        except ValueError:
            return True

    # ── Reporting ─────────────────────────────────────────────────────────────

    @staticmethod
    def format(r: ExperimentResult) -> str:
        def _pct(v): return f"{v*100:.1f}%" if v is not None else "N/A"
        def _ms(v):  return f"{v:.2f}ms"    if v is not None else "N/A"
        def _f(v):   return f"{v:.1f}"      if v is not None else "N/A"

        return (
            f"\n{'='*56}\n"
            f"  Experiment: {r.name}\n"
            f"  Duration:   {r.end_ts - r.start_ts:.1f}s\n"
            f"  Alerts:     {len(r.alerts)} (above threshold)\n"
            f"{'─'*56}\n"
            f"  TP={r.tp}  FP={r.fp}  FN={r.fn}  TN={r.tn}\n"
            f"  Precision:  {_pct(r.precision)}\n"
            f"  Recall:     {_pct(r.recall)}\n"
            f"  F1-score:   {_pct(r.f1)}\n"
            f"  FPR:        {_pct(r.fpr)}\n"
            f"  FNR:        {_pct(r.fnr)}\n"
            f"{'─'*56}\n"
            f"  Latency mean: {_ms(r.latency_mean_ms)}\n"
            f"  Latency p50:  {_ms(r.latency_p50_ms)}\n"
            f"  Latency p95:  {_ms(r.latency_p95_ms)}\n"
            f"  CPU:    {_f(r.cpu_pct)}%\n"
            f"  Memory: {_f(r.mem_mb)} MB\n"
            f"{'='*56}"
        )

    def all_results_summary(self) -> str:
        return "\n".join(self.format(r) for r in self._results)


# ── Module-level event log ─────────────────────────────────────────────────────
# The CorrelationEngine calls log_event() on every ingested event so metrics
# has access to the full event stream for ground-truth comparison.

_event_log: list = []
_event_lock = __import__("threading").Lock()


def log_event(event):
    with _event_lock:
        _event_log.append(event)


def get_events(since: float = 0.0) -> list:
    with _event_lock:
        return [e for e in _event_log if e.timestamp >= since]


def clear_events():
    with _event_lock:
        _event_log.clear()
