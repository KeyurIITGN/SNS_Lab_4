"""
attack_simulator.py — Attack and benign traffic generator.

All scenarios use random.seed() for reproducibility (§8 requirement).
Every emitted event carries a ground-truth 'label' field:
  "malicious" — part of an attack scenario
  "benign"    — normal background traffic

The label is consumed by metrics.py to compute TP/FP/FN.

Scenarios implemented:
  1. benign_traffic          — normal baseline
  2. brute_force             — SSH brute-force (fast, many failed logins)
  3. port_scan_fast          — rapid port sweep (many ports, short time)
  4. port_scan_slow          — slow port sweep (fewer ports, long intervals)
  5. noise_injection         — high-volume benign noise hiding malicious events
  6. replay_attack           — benign-looking traffic then escalation
  7. sensor_failure          — disable one sensor; verify alerts cap at High
  8. full_multistep_attack   — brute_force → login → suspicious_process chain
"""

import time
import random
import threading
from network_sensor import NetworkSensor
from host_sensor import HostSensor

# Fixed seed per scenario for reproducibility
_SEEDS = {
    "benign":       42,
    "brute_force":  101,
    "port_scan":    202,
    "slow_scan":    303,
    "noise":        404,
    "replay":       505,
    "multistep":    606,
}


class AttackSimulator:
    def __init__(self, net: NetworkSensor, host: HostSensor):
        self.net  = net
        self.host = host

    # ── Helpers ───────────────────────────────────────────────────────────────

    def _seed(self, scenario: str):
        random.seed(_SEEDS.get(scenario, 0))

    # ══════════════════════════════════════════════════════════════════════════
    # Scenario 0: Benign baseline
    # ══════════════════════════════════════════════════════════════════════════

    def benign_traffic(self, src_ip: str = "192.168.1.100",
                       n: int = 30, delay: float = 0.05):
        """
        Normal user activity: occasional web/ssh connections and successful
        logins. Establishes anomaly detector baseline.
        """
        self._seed("benign")
        for _ in range(n):
            port = random.choice([80, 443, 22, 8080, 3306])
            self.net.port_connect(src_ip, port=port, label="benign")
            if random.random() < 0.3:
                self.host.successful_login("alice", src_ip, label="benign")
            time.sleep(delay)

    # ══════════════════════════════════════════════════════════════════════════
    # Scenario 1: Brute-force login attack
    # ══════════════════════════════════════════════════════════════════════════

    def brute_force(self, src_ip: str = "10.0.0.1",
                    username: str = "root",
                    n: int = 30, delay: float = 0.05):
        """
        Simulate SSH brute force: rapid failed login attempts + network
        connections from the same IP. Both sensors fire → Critical eligible.

        Expected detections:
          • brute_force (Low at n=5, Medium at n=10, High/Critical at n=20+)
          • root_login_attempt (High immediately, Critical if corroborated)
        """
        self._seed("brute_force")
        for i in range(n):
            self.host.failed_login(username, src_ip, label="malicious")
            self.net.port_connect(src_ip, port=22, label="malicious")
            time.sleep(delay + random.uniform(0, 0.02))

    # ══════════════════════════════════════════════════════════════════════════
    # Scenario 2a: Fast port scan
    # ══════════════════════════════════════════════════════════════════════════

    def port_scan_fast(self, src_ip: str = "10.0.0.2",
                       port_range: range = range(1, 120),
                       delay: float = 0.02):
        """
        Rapid sequential port scan. Hits FAST_SCAN_THRESHOLD (15) distinct
        ports quickly, triggering port_scan_fast rule.

        Expected detections: port_scan_fast (High or Critical)
        """
        self._seed("port_scan")
        ports = list(port_range)
        random.shuffle(ports)
        for p in ports:
            self.net.port_connect(src_ip, port=p, label="malicious")
            time.sleep(delay + random.uniform(0, 0.01))

    # ══════════════════════════════════════════════════════════════════════════
    # Scenario 2b: Slow port scan
    # ══════════════════════════════════════════════════════════════════════════

    def port_scan_slow(self, src_ip: str = "10.0.0.3",
                       ports: list = None, delay: float = 3.0):
        """
        Slow port scan: one port every ~3 seconds to evade short-window
        detectors. The slow_port_scan rule uses SLOW_SCAN_WINDOW (300s)
        with a lower threshold (10 distinct ports).

        Expected detections: port_scan_slow (Medium) after ~30 seconds.

        NOTE: This scenario takes ~30–90s to run. Run it in a separate thread
        if you don't want to block the experiment loop.
        """
        self._seed("slow_scan")
        if ports is None:
            ports = random.sample(range(1, 1024), 12)
        for p in ports:
            self.net.port_connect(src_ip, port=p, label="malicious")
            time.sleep(delay + random.uniform(-0.5, 0.5))

    # ══════════════════════════════════════════════════════════════════════════
    # Scenario 3: Noise injection
    # ══════════════════════════════════════════════════════════════════════════

    def noise_injection(self, attacker_ip: str = "10.0.0.4",
                        noise_ip: str = "192.168.1.200",
                        n_noise: int = 80, n_attack: int = 8,
                        delay: float = 0.02):
        """
        Flood the IDS with high-volume benign-looking traffic from a noise IP
        while hiding real malicious events (failed logins from attacker_ip)
        interspersed in the noise.

        Tests whether the IDS correctly ignores noise and detects the signal.

        Expected detections:
          • brute_force from attacker_ip should still fire (Low/Medium)
          • No false positives from noise_ip despite high volume
        """
        self._seed("noise")
        noise_ports = [80, 443, 8080, 3000, 5000]
        attack_every = max(1, n_noise // n_attack)

        for i in range(n_noise):
            # Benign noise
            self.net.port_connect(
                noise_ip,
                port=random.choice(noise_ports),
                label="benign"
            )
            # Occasional malicious event hidden in noise
            if i % attack_every == 0:
                self.host.failed_login("admin", attacker_ip, label="malicious")
                self.net.port_connect(attacker_ip, port=22, label="malicious")
            time.sleep(delay + random.uniform(0, 0.01))

    # ══════════════════════════════════════════════════════════════════════════
    # Scenario 4: Replay attack
    # ══════════════════════════════════════════════════════════════════════════

    def replay_attack(self, src_ip: str = "10.0.0.5",
                      delay_benign: float = 0.1, delay_attack: float = 0.05):
        """
        Replay benign-looking traffic patterns to blend in, then escalate
        to an actual attack once below the detection threshold.

        Phase 1 (benign replay): mimics normal web traffic patterns.
        Phase 2 (escalation): brute force after establishing a benign baseline.

        Expected detections:
          • No alerts during phase 1 (benign traffic should not trigger rules)
          • brute_force + root_login_attempt during phase 2

        TODO for student: implement a replay detector that flags when an IP
        transitions from "normal" connection patterns to "attack" patterns
        within the same session window. Hint: track per-IP baseline rate during
        phase 1 and compare to phase 2 rate using the AnomalyDetector.
        """
        self._seed("replay")

        # Phase 1: Blend in with benign-looking traffic
        benign_ports = [80, 443, 8080]
        for _ in range(20):
            self.net.port_connect(
                src_ip,
                port=random.choice(benign_ports),
                label="benign"
            )
            if random.random() < 0.2:
                self.host.successful_login("bob", src_ip, label="benign")
            time.sleep(delay_benign + random.uniform(0, 0.05))

        # Phase 2: Escalate to brute force
        for _ in range(20):
            self.host.failed_login("root", src_ip, label="malicious")
            self.net.port_connect(src_ip, port=22, label="malicious")
            time.sleep(delay_attack + random.uniform(0, 0.02))

    # ══════════════════════════════════════════════════════════════════════════
    # Scenario 5: Sensor failure simulation
    # ══════════════════════════════════════════════════════════════════════════

    def sensor_failure(self, disabled_sensor: str = "network",
                       src_ip: str = "10.0.0.6",
                       restore: bool = True):
        """
        Disable one sensor, then run a brute force attack.

        Expected behaviour (§3 enforcement):
          • With both sensors: brute_force can reach Critical
          • With network sensor disabled: only host events arrive;
            _sources_corroborated() returns False → severity capped at High

        The test passes if no Critical alerts are raised during the disabled
        period.

        Args:
            disabled_sensor: "network" or "host"
            restore:         if True, re-enable the sensor after the scenario
        """
        self._seed("brute_force")

        if disabled_sensor == "network":
            self.net.disable()
        else:
            self.host.disable()

        print(f"[SensorFailure] {disabled_sensor} sensor DISABLED")

        # Run a brute force with only one sensor active
        for i in range(25):
            self.host.failed_login("root", src_ip, label="malicious")
            self.net.port_connect(src_ip, port=22, label="malicious")
            time.sleep(0.05)

        if restore:
            if disabled_sensor == "network":
                self.net.enable()
            else:
                self.host.enable()
            print(f"[SensorFailure] {disabled_sensor} sensor RE-ENABLED")

    # ══════════════════════════════════════════════════════════════════════════
    # Scenario 6: Full multi-step attack chain
    # ══════════════════════════════════════════════════════════════════════════

    def full_multistep_attack(self, src_ip: str = "10.0.0.7",
                              bf_count: int = 22, delay: float = 0.05):
        """
        Executes the full three-stage kill chain:
          Stage 1: Brute-force login (advances MultiStepTracker to state 1)
          Stage 2: Successful login  (advances to state 2, emits High alert)
          Stage 3: Suspicious process execution (advances to state 3,
                   emits Critical via multi-step bypass)

        Expected detections (in order):
          1. brute_force       (Low/Medium/High as count grows)
          2. root_login_attempt (High)
          3. multistep_compromise_stage2 (High)
          4. multistep_compromise_critical (CRITICAL — multi-step bypass)
        """
        self._seed("multistep")

        # Stage 1: Brute force
        for i in range(bf_count):
            self.host.failed_login("root", src_ip, label="malicious")
            self.net.port_connect(src_ip, port=22, label="malicious")
            time.sleep(delay + random.uniform(0, 0.02))

        time.sleep(0.2)

        # Stage 2: Successful login (attacker guessed a credential)
        self.host.successful_login("root", src_ip, label="malicious")
        self.net.port_connect(src_ip, port=22, label="malicious")

        time.sleep(0.2)

        # Stage 3: Attacker runs a suspicious process (e.g., reverse shell)
        # Pass src_ip so entity key matches the brute-force/login stages.
        self.host.suspicious_process("/bin/bash -i", "root", src_ip=src_ip, label="malicious")
