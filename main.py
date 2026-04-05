"""
main.py — IDS orchestrator and experiment runner.

Wires all components together and runs each attack scenario as an isolated
experiment. State is reset between experiments to prevent bleed.

Component startup order:
  1. EventBus.start()          — dispatch thread live
  2. EventBus.subscribe()      — correlation engine hooked in
  3. Sensors ready             — emit() calls enqueue events
  4. Run scenarios             — one at a time, with reset between
  5. Report metrics            — printed after each experiment

Usage:
  python main.py               — runs all experiments
  python main.py --scenario brute_force   — run one scenario

Requires: psutil (pip install psutil)
"""

import time
import argparse
import threading

from event_bus       import EventBus
from network_sensor  import NetworkSensor
from host_sensor     import HostSensor
from correlation     import CorrelationEngine
from scorer          import Scorer
from alert_manager   import AlertManager
from attack_simulator import AttackSimulator
from metrics         import MetricsCollector, log_event, get_events, clear_events


# ── Component wiring ──────────────────────────────────────────────────────────

def build_system(verbose: bool = True):
    bus     = EventBus()
    net     = NetworkSensor(bus)
    host    = HostSensor(bus)
    mgr     = AlertManager(verbose=verbose)
    scorer  = Scorer(window_seconds=120.0)
    engine  = CorrelationEngine(alert_callback=mgr.handle, scorer=scorer)

    # Wire ingestion: bus → correlation engine AND event log (for metrics)
    def on_event(event):
        log_event(event)
        engine.ingest(event)

    bus.subscribe(on_event)
    bus.start()

    sim = AttackSimulator(net, host)
    mc  = MetricsCollector(severity_threshold="low")

    return bus, net, host, mgr, engine, scorer, sim, mc


def reset_all(bus, mgr, engine, scorer):
    """Reset all stateful components between experiments."""
    bus.reset()
    mgr.reset()
    engine.reset()
    scorer.reset()
    clear_events()
    time.sleep(0.1)   # allow bus queue to fully drain


# ══════════════════════════════════════════════════════════════════════════════
# Experiments
# ══════════════════════════════════════════════════════════════════════════════

def run_experiment(name: str, fn, mc: MetricsCollector,
                   mgr: AlertManager, bus, engine, scorer,
                   wait: float = 1.0):
    """
    Run a single isolated experiment:
      1. Reset all state
      2. Start metric collection
      3. Execute scenario function fn()
      4. Wait for event bus to drain
      5. End metric collection + report
    """
    reset_all(bus, mgr, engine, scorer)
    print(f"\n{'━'*60}")
    print(f"  Experiment: {name}")
    print(f"{'━'*60}")

    result = mc.start_experiment(name)
    start_ts = result.start_ts

    fn()

    time.sleep(wait)   # wait for queued events to be dispatched

    result = mc.end_experiment(mgr.all_alerts, get_events(since=start_ts))
    print(MetricsCollector.format(result))
    print(mgr.summary())
    return result


# ══════════════════════════════════════════════════════════════════════════════
# Main
# ══════════════════════════════════════════════════════════════════════════════

def main():
    parser = argparse.ArgumentParser(description="Multi-source IDS")
    parser.add_argument("--scenario", default="all",
                        choices=["all", "benign", "brute_force", "port_scan_fast",
                                 "port_scan_slow", "noise", "replay",
                                 "sensor_failure", "multistep"],
                        help="Which experiment to run")
    parser.add_argument("--quiet", action="store_true",
                        help="Suppress per-alert output")
    args = parser.parse_args()

    bus, net, host, mgr, engine, scorer, sim, mc = build_system(
        verbose=not args.quiet
    )

    experiments = {
        "benign": lambda: sim.benign_traffic(n=40, delay=0.03),

        "brute_force": lambda: sim.brute_force(n=30, delay=0.04),

        "port_scan_fast": lambda: sim.port_scan_fast(
            port_range=range(1, 150), delay=0.02
        ),

        "port_scan_slow": lambda: sim.port_scan_slow(delay=2.0),

        "noise": lambda: sim.noise_injection(n_noise=80, n_attack=10),

        "replay": lambda: sim.replay_attack(),

        "sensor_failure": lambda: sim.sensor_failure(
            disabled_sensor="network", restore=True
        ),

        "multistep": lambda: sim.full_multistep_attack(bf_count=22),
    }

    to_run = list(experiments.keys()) if args.scenario == "all" else [args.scenario]

    # Run benign first in all cases to warm up the anomaly detector baseline
    if "benign" not in to_run:
        print("\n[Setup] Warming up anomaly detector baseline...")
        reset_all(bus, mgr, engine, scorer)
        sim.benign_traffic(n=40, delay=0.02)
        time.sleep(0.5)
        reset_all(bus, mgr, engine, scorer)

    for name in to_run:
        fn = experiments.get(name)
        if fn is None:
            continue
        # Slow scan needs a longer drain wait
        wait = 3.0 if name == "port_scan_slow" else 1.0
        run_experiment(name, fn, mc, mgr, bus, engine, scorer, wait=wait)

    print(f"\n{'━'*60}")
    print("  All experiments complete")
    print(f"{'━'*60}")

    bus.stop()


if __name__ == "__main__":
    main()
