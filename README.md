# Multi-Source IDS — CS8.403 Lab Assignment 4

A lightweight **Multi-Source Intrusion Detection System** that correlates evidence from
a **network sensor** and a **host sensor** to detect attacks with minimal false positives.
Critical alerts require corroboration from both sensors, or a confirmed multi-step kill-chain.

---

## Table of Contents

1. [File Structure](#file-structure)
2. [Requirements & Setup](#requirements--setup)
3. [Quick Start](#quick-start)
4. [Running Experiments](#running-experiments)
5. [Detection Rules](#detection-rules)
6. [Metrics Output](#metrics-output)
7. [Advanced Configuration](#advanced-configuration)
8. [Extending the System](#extending-the-system)

---

## File Structure

```
SNS_Lab_4/
├── schema.py            # Unified Event + Alert dataclasses (JSON-serialisable)
├── event_bus.py         # Thread-safe publish/subscribe queue between components
├── network_sensor.py    # Network flow sensor (src_ip, port, protocol, timestamp)
├── host_sensor.py       # Host log sensor (logins, processes, privilege events)
├── scorer.py            # Weighted evidence scorer: score = Σ w(e)
├── correlation.py       # Rule engine + AnomalyDetector + MultiStepTracker
├── alert_manager.py     # Deduplication, cooldown, latency tracking
├── attack_simulator.py  # 8 reproducible attack + benign traffic scenarios
├── metrics.py           # Precision / Recall / F1 / FPR / FNR / latency / CPU+mem
├── main.py              # Experiment orchestrator (wires all components)
├── README.md            # This file
├── SECURITY.md          # Security design rationale
└── venv/                # Python virtual environment (created during setup)
```

---

## Requirements & Setup

### Step 1 — Create a virtual environment

**Windows (PowerShell):**
```powershell
cd "a:\SNS\SNS Assignment\Ass4\SNS_Lab_4"
python -m venv venv
.\venv\Scripts\Activate.ps1
```

**Linux / macOS:**
```bash
cd SNS_Lab_4/
python3 -m venv venv
source venv/bin/activate
```

### Step 2 — Install dependencies

```bash
pip install psutil scapy
```

- `psutil` — required for CPU/memory metrics in the output table
- `scapy` — optional (only needed if you extend the network sensor to capture real packets)

### Step 3 — Verify installation

```powershell
.\venv\Scripts\python.exe -c "import psutil; print('psutil OK:', psutil.__version__)"
```

Expected output:
```
psutil OK: 7.2.2
```

---

## Quick Start

> **Note for Windows PowerShell:** Set `$env:PYTHONUTF8=1` before running to avoid
> Unicode errors from the box-drawing characters in the output.

```powershell
$env:PYTHONUTF8=1
.\venv\Scripts\python.exe main.py
```

This runs **all 8 experiments** in sequence:
`benign → brute_force → port_scan_fast → port_scan_slow → noise → replay → sensor_failure → multistep`

Each experiment resets all state, warms up the anomaly detector, then executes the scenario.

---

## Running Experiments

### Run all scenarios

```powershell
$env:PYTHONUTF8=1
.\venv\Scripts\python.exe main.py
```

### Run a single scenario

```powershell
.\venv\Scripts\python.exe main.py --scenario brute_force
.\venv\Scripts\python.exe main.py --scenario port_scan_fast
.\venv\Scripts\python.exe main.py --scenario port_scan_slow
.\venv\Scripts\python.exe main.py --scenario noise
.\venv\Scripts\python.exe main.py --scenario replay
.\venv\Scripts\python.exe main.py --scenario sensor_failure
.\venv\Scripts\python.exe main.py --scenario multistep
.\venv\Scripts\python.exe main.py --scenario benign
```

### Suppress per-alert output (metrics only)

```powershell
.\venv\Scripts\python.exe main.py --quiet
.\venv\Scripts\python.exe main.py --scenario brute_force --quiet
```

---

## Scenario Reference

### Scenario 0 — Benign baseline
```powershell
.\venv\Scripts\python.exe main.py --scenario benign
```
Normal web/SSH connections and successful logins. **Expected:** zero alerts (validates zero false positives).

---

### Scenario 1 — Brute-force login
```powershell
.\venv\Scripts\python.exe main.py --scenario brute_force
```
30 rapid failed SSH login attempts targeting `root` from `10.0.0.1`, with simultaneous network connections.

**Expected alerts (in order):**
```
[HIGH    ] root_login_attempt   — first failed login to 'root'
[CRITICAL] brute_force          — at ≥5 failed logins, both sensors active → Critical
[CRITICAL] brute_force          — escalating at each count...
```
Both `host` and `network` sensors fire → `src=host,network` → CRITICAL allowed.

---

### Scenario 2a — Fast port scan
```powershell
.\venv\Scripts\python.exe main.py --scenario port_scan_fast
```
Rapid sweep of 149 ports from `10.0.0.2`.

**Expected alerts:**
```
[HIGH    ] port_scan_fast       — after 15 distinct ports hit (single network sensor → max HIGH)
```

---

### Scenario 2b — Slow port scan
```powershell
.\venv\Scripts\python.exe main.py --scenario port_scan_slow
```
One port every ~3 seconds from `10.0.0.3` (evades short-window detectors). Uses 300s window.

> ⏱️ This scenario takes ~36 seconds to complete.

**Expected:**
```
[MEDIUM  ] port_scan_slow       — after 10 distinct ports in the 300s window
```

---

### Scenario 3 — Noise injection
```powershell
.\venv\Scripts\python.exe main.py --scenario noise
```
Heavy benign noise from `192.168.1.200` hides real malicious events from `10.0.0.4`.

**Expected:**
- `192.168.1.200` → **zero alerts** (noise is benign, no false positives)
- `10.0.0.4` → `brute_force` Low/Medium (signal detected through noise)

---

### Scenario 4 — Replay attack
```powershell
.\venv\Scripts\python.exe main.py --scenario replay
```
Phase 1: `10.0.0.5` blends in with benign web traffic (ports 80/443/8080).  
Phase 2: Same IP escalates to brute-force root login.

**Expected:**
```
Phase 1 — NO alerts (benign traffic correctly ignored)
Phase 2 — [CRITICAL] root_login_attempt + brute_force
```

---

### Scenario 5 — Sensor failure
```powershell
.\venv\Scripts\python.exe main.py --scenario sensor_failure
```
Network sensor is disabled. Brute-force runs with host sensor only.

**Expected:**
```
[LOW/MEDIUM/HIGH] brute_force   — src=host only, NO Critical (§3 enforced)
```
**Zero CRITICAL alerts** — max severity is HIGH. This validates §3: single-sensor events cannot reach Critical.

---

### Scenario 6 — Full multi-step kill-chain
```powershell
.\venv\Scripts\python.exe main.py --scenario multistep
```
Full three-stage attack from `10.0.0.7`:
1. Brute-force (22 attempts) → MultiStepTracker state 1
2. Successful login → state 2
3. Suspicious process `/bin/bash -i` → state 3

**Expected alerts (in order):**
```
[HIGH    ] root_login_attempt
[CRITICAL] brute_force                       ← both sensors
[HIGH    ] multistep_compromise_stage2       ← login after brute force
[CRITICAL] multistep_compromise_critical     ← §3 multi-step bypass
```

---

## Detection Rules

| # | Rule name | Trigger | Severity |
|---|---|---|---|
| 1 | `brute_force` | ≥5 failed logins/IP in 60s | Low→Critical (by count + corroboration) |
| 2 | `port_scan_fast` | ≥15 distinct ports/IP in 60s | High (Critical if corroborated) |
| 3 | `port_scan_slow` | ≥10 distinct ports/IP in 300s | Medium (Critical if corroborated) |
| 4 | `root_login_attempt` | Any login attempt to root/admin | High (Critical if corroborated) |
| 5 | `after_hours_login` | Login during after-hours window or weekend | Low–High (configurable) |
| 6 | `privilege_escalation` | `privilege_escalation` host event | High (Critical if multi-step) |
| 7 | `multistep_compromise` | brute_force → login → suspicious_process | High → CRITICAL |
| 8 | `replay_transition` | Per-IP connection rate spikes after benign baseline | Medium (Critical if corroborated) |
| A | `anomalous_conn_rate` | Z-score ≥ 3.0 on connection rate | Medium |
| B | `anomalous_login_rate` | Z-score ≥ 3.0 on failed-login rate | Medium |
| C | `anomalous_distinct_user_rate` | Z-score ≥ 3.0 on unique usernames per IP | Medium |

### Critical Alert Policy (§3)
A `Critical` alert is raised **only** when:
- Evidence from **both** network and host sensors exists within 60s, **OR**
- The full multi-step kill-chain is confirmed (brute_force → login → suspicious_process)

**Single-sensor alerts are capped at `High`** regardless of score or count.

---

## Metrics Output

Each experiment prints a structured table:

```
========================================================
  Experiment: brute_force
  Duration:   2.5s
  Alerts:     27 (above threshold)
────────────────────────────────────────────────────────
  TP=1  FP=0  FN=0  TN=0
  Precision:  100.0%
  Recall:     100.0%
  F1-score:   100.0%
  FPR:        N/A
  FNR:        0.0%
────────────────────────────────────────────────────────
  Latency mean: 0.03ms
  Latency p50:  0.03ms
  Latency p95:  0.05ms
  CPU:    0.8%
  Memory: 22.4 MB
========================================================
── Alert summary ──────────────────────────────
  info    :    0
  low     :    0
  medium  :    0
  high    :    1
  critical:   26
  TOTAL   :   27
```

| Metric | Description |
|---|---|
| TP/FP/FN/TN | Entity-level: was the malicious IP (or benign IP) correctly classified? |
| Precision | TP / (TP + FP) — of all alerted entities, how many were actually malicious |
| Recall | TP / (TP + FN) — of all malicious entities, how many were detected |
| Latency | Time from alert creation in CorrelationEngine to AlertManager handling |
| CPU / Memory | Sampled every 0.5s via psutil during the experiment window |

---

## Advanced Configuration

### Custom after-hours window

Edit `build_system()` in `main.py`:

```python
engine = CorrelationEngine(
    alert_callback=mgr.handle,
    scorer=scorer,
    after_hours_start=22,   # 22:00 (inclusive)
    after_hours_end=7,      # 07:00 (exclusive, wraps midnight)
)
```

- Weekend logins (Sat/Sun) are always flagged at at least `Low`
- After-hours + weekend = `High` base severity
- All levels upgrade to `Critical` if both sensors corroborate

### Tune detection thresholds

In `correlation.py`:
```python
CORR_WINDOW       = 60.0    # seconds — correlation window for fast attacks
SLOW_SCAN_WINDOW  = 300.0   # seconds — slow port scan window
BF_LOW            = 5       # brute-force: Low threshold
BF_MEDIUM         = 10      # brute-force: Medium threshold
BF_HIGH           = 20      # brute-force: High threshold
FAST_SCAN_THRESHOLD = 15    # distinct ports for fast scan
SLOW_SCAN_THRESHOLD = 10    # distinct ports for slow scan
```

In `scorer.py`:
```python
WEIGHTS = {
    "failed_login":        1.5,
    "root_login_attempt":  4.0,
    "suspicious_process":  5.0,
    "privilege_escalation": 8.0,
    ...
}
THRESHOLDS = {"critical": 20.0, "high": 12.0, "medium": 6.0, "low": 2.0}
```

---

## Extending the System

### Add a new detection rule
1. Add `_rule_yourname(self, event: Event)` to `CorrelationEngine` in `correlation.py`
2. Call it from `_run_all_rules()`
3. Use `self.scorer.add_evidence(entity, "rule_key", weight=W)` to accumulate score
4. Call `self._emit_alert(...)` — `§3` is enforced automatically inside

### Add a new attack scenario
1. Add a method to `AttackSimulator` in `attack_simulator.py`
2. Call `self._seed("yourname")` at the top for reproducibility
3. Label all malicious events with `label="malicious"`
4. Register it in the `experiments` dict in `main.py`

### Add a new anomaly feature
The `AnomalyDetector` supports arbitrary string keys:
```python
# In _rule_anomalous_conn_rate or a new rule:
z = self._anomaly.update_and_score("your_feature:{ip}", value)
if z > 0.0:
    # emit alert...
```
