# Multi-Source IDS — CS8.403 Lab Assignment 4

## Overview

A lightweight, multi-source Intrusion Detection System implemented in Python.
Correlates evidence from a **network sensor** and a **host sensor** to detect
attacks with reduced false positives. Critical alerts require corroboration from
both sensors, or a confirmed multi-step attack chain.

## File Structure

```
ids/
├── schema.py           # Shared Event + Alert dataclasses (JSON-serialisable)
├── event_bus.py        # Thread-safe pub/sub queue between components
├── network_sensor.py   # Network flow-level sensor (src_ip, port, protocol)
├── host_sensor.py      # Host log sensor (logins, processes, privilege events)
├── correlation.py      # Rule engine + anomaly detector + multi-step tracker
├── scorer.py           # Unified weighted evidence scorer (score = Σ w(e))
├── alert_manager.py    # Deduplication, cooldown, latency tracking
├── attack_simulator.py # Reproducible attack + benign traffic scenarios
├── metrics.py          # Precision, Recall, F1, FPR, FNR, latency, CPU/mem
├── main.py             # Experiment orchestrator
├── README.md
└── SECURITY.md         # Security design rationale
```

## Requirements

```bash
pip install psutil      # for CPU/memory metrics
```

No other third-party packages required. Uses Python 3.10+ (dataclasses,
`match`-style type hints).

## Running

### Run all experiments
```bash
python main.py
```

### Run a single scenario
```bash
python main.py --scenario brute_force
python main.py --scenario port_scan_fast
python main.py --scenario port_scan_slow
python main.py --scenario noise
python main.py --scenario replay
python main.py --scenario sensor_failure
python main.py --scenario multistep
```

### Suppress per-alert output (metrics only)
```bash
python main.py --quiet
```

## Experiment Workflow (§5)

Each experiment follows this sequence automatically:

1. **Reset** — all component state cleared (sliding windows, scorer, event log)
2. **Baseline** — benign traffic run first to warm up anomaly detector
3. **Attack** — specific scenario executed with reproducible random seed
4. **Drain** — 1–3s wait for EventBus queue to empty
5. **Metrics** — Precision/Recall/F1/FPR/FNR + latency + resource usage printed

## Detection Rules (§4 — at least 6 non-trivial)

| Rule | Detector | Trigger |
|------|----------|---------|
| `brute_force` | Rule 1 | ≥5 failed logins from one IP in 60s |
| `port_scan_fast` | Rule 2 | ≥15 distinct ports from one IP in 60s |
| `port_scan_slow` | Rule 3 | ≥10 distinct ports from one IP in 300s |
| `root_login_attempt` | Rule 4 | Any login attempt to root/admin |
| `after_hours_login` | Rule 5 | Successful login between 00:00–06:00 |
| `privilege_escalation` | Rule 6 | privilege_escalation event from host |
| `multistep_compromise` | Rule 7 | brute_force → login → suspicious_process chain |
| `anomalous_conn_rate` | Anomaly | Z-score ≥ 3.0 on per-IP connection rate |

## Critical Alert Policy (§3)

A `Critical` alert is only raised when:
- Evidence from **both** network and host sensors exists within 60s, **OR**
- The multi-step kill-chain is confirmed (brute force → login → suspicious process)

Single-sensor alerts are capped at `High` regardless of score.

## Metrics Output Example

```
════════════════════════════════════════════════════════
  Experiment: brute_force
  Duration:   1.6s
  Alerts:     4 (above threshold)
────────────────────────────────────────────────────────
  TP=1  FP=0  FN=0  TN=1
  Precision:  100.0%
  Recall:     100.0%
  F1-score:   100.0%
  FPR:        0.0%
  FNR:        0.0%
────────────────────────────────────────────────────────
  Latency mean: 0.12ms
  Latency p50:  0.09ms
  Latency p95:  0.31ms
  CPU:    1.4%
  Memory: 18.2 MB
════════════════════════════════════════════════════════
```

## Extending the System

**Adding a new rule:**
1. Add a method `_rule_yourname(self, event: Event)` to `CorrelationEngine`
2. Call it from `_run_all_rules()`
3. Use `self.scorer.add_evidence()` to update the weighted score
4. Call `self._emit_alert()` — it enforces §3 automatically

**Adding a new attack scenario:**
1. Add a method to `AttackSimulator` with `self._seed("yourname")` at the top
2. Label all malicious events with `label="malicious"`
3. Add it to the `experiments` dict in `main.py`

**Tuning detection thresholds:**
- Sliding window duration: `CORR_WINDOW`, `SLOW_SCAN_WINDOW` in `correlation.py`
- Rule thresholds: `BF_LOW/MEDIUM/HIGH`, `FAST_SCAN_THRESHOLD`, etc.
- Scorer weights: `WEIGHTS` dict in `scorer.py`
- Anomaly z-score threshold: `AnomalyDetector(threshold=...)` constructor
