# SECURITY.md — IDS Security Design

## 1. Threat Model

This IDS is designed to detect a **limited-capability adversary** operating
on a single machine or small network. The adversary can:

- Perform brute-force login attempts (fast and slow)
- Conduct port scans (fast sweep or slow evasion)
- Inject noise to mask malicious activity
- Replay benign traffic patterns before escalating
- Temporarily disable one sensor

The adversary **cannot**:
- Compromise the IDS host itself
- Inject false events into the EventBus
- Modify the Alert schema or scoring weights

---

## 2. Core Security Requirement: Multi-Source Correlation

The most important design decision is the **multi-source Critical alert rule**
(§3 of the specification).

**Rule:** A `Critical` alert is raised only if:
- Evidence from **≥ 2 independent sensors** (network + host) exists within
  the correlation window (60 seconds), **OR**
- A **deterministic multi-step attack chain** is confirmed
  (brute_force → login → suspicious_process)

**Why this matters:**  
An attacker who can disable or spoof a single sensor should not be able to
trigger maximum-severity alerts. By requiring corroboration, the IDS:
- Reduces false positives from isolated anomalies
- Forces attackers to evade *both* sensors simultaneously, which is harder
- Degrades gracefully under sensor failure (alerts downgrade to High, not silenced)

**Implementation:**  
`_emit_alert()` in `correlation.py` enforces this. The `_sources_corroborated()`
method checks `_cross_evidence`, a per-entity dict mapping source → recent timestamps.
The multi-step bypass sets `multistep=True` in the call to `_emit_alert()`.

---

## 3. Alert Scoring

Scoring follows the formula from §7: **score(u, t) = Σ w(e)**

Weights are defined in `scorer.py:WEIGHTS`:

| Evidence type              | Weight |
|----------------------------|--------|
| failed_login               | 1.5    |
| root_login_attempt         | 4.0    |
| port_connect (distinct)    | 1.0    |
| suspicious_process         | 5.0    |
| privilege_escalation       | 8.0    |
| after_hours_login          | 3.0    |
| anomaly_connection (×z)    | 2.0×z  |
| successful_after_brute     | 6.0    |

Severity thresholds: Critical ≥ 20, High ≥ 12, Medium ≥ 6, Low ≥ 2.

Scores decay naturally because `EntityScorer` uses a sliding window (120s).
An attacker who pauses their attack will see their score drop before resuming.

---

## 4. Anomaly Detection

The z-score anomaly detector (`AnomalyDetector` in `correlation.py`) implements:

```
z_f = (f_t - μ_f) / (σ_f + ε)
```

- **Feature:** per-IP connection rate (connections per 60s window)
- **Baseline:** rolling 100-sample history per IP
- **Threshold:** z ≥ 3.0 triggers an anomaly alert
- **Warm-up:** first 10 samples are ignored to avoid startup false positives
- **ε = 1e-6** prevents division by zero on constant-rate traffic

The anomaly module complements rule-based detectors: it catches novel attack
patterns not covered by the explicit rules (e.g., a new type of scan).

---

## 5. Multi-Step Attack Detection

`MultiStepTracker` maintains per-entity state:

```
State 0: no activity
State 1: brute force threshold crossed  (→ triggered by _rule_brute_force)
State 2: successful login after state 1 (→ triggered by _rule_multistep_compromise)
State 3: suspicious process after state 2 (→ Critical alert emitted)
```

Each state has a **300-second TTL**. If the attack chain stalls, the state
resets and the attacker must start from scratch. This prevents attackers from
pre-staging stage 1 activity far in advance to lower detection latency later.

---

## 6. Deduplication and Cooldown

`AlertManager` applies per-(rule, entity) cooldowns to prevent alert flooding:

| Severity | Cooldown |
|----------|----------|
| critical | 10s      |
| high     | 20s      |
| medium   | 30s      |
| low      | 60s      |
| info     | 120s     |

Higher-severity alerts have shorter cooldowns — a Critical attack in progress
should keep alerting frequently. Lower-severity (informational) events are
aggressively suppressed.

---

## 7. Sensor Failure Robustness

Each sensor (`NetworkSensor`, `HostSensor`) has an `_enabled` flag.
When disabled:
- `emit()` returns immediately with no event published
- The `_sources_corroborated()` check naturally returns False
  (only one source has evidence)
- All Critical alerts are downgraded to High by `_emit_alert()`

The IDS continues operating in degraded mode. Alerts are still raised;
they simply cannot reach Critical severity. This is the intended behaviour
under the threat model.

---

## 8. Design Limitations

- **No authentication** between components (assumes trusted localhost)
- **No persistent storage** — state is lost on process restart
- **No encryption** on the EventBus queue (in-process only; no risk)
- **Anomaly detector warm-up** — needs ~10 events per IP before scoring;
  first-time attackers may get one free pass before detection starts
- **Cooldown can be exploited** — an attacker who knows the cooldown values
  can time bursts to avoid re-alerting. Randomising cooldown values would
  mitigate this.
