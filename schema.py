"""
schema.py — Unified JSON event schema.
Define once, import everywhere. Never bypass this.
"""

import time
import uuid
from dataclasses import dataclass, field, asdict
from typing import Literal, Optional

# ── Type aliases ──────────────────────────────────────────────────────────────
SourceType    = Literal["network", "host"]
SeverityLevel = Literal["info", "low", "medium", "high", "critical"]

# Ground-truth label for metrics (set by the simulator only)
Label = Literal["benign", "malicious"]


@dataclass
class Event:
    """
    Canonical event format shared by all sensors and the correlation engine.
    Every field not relevant to a given event_type can be left as its default.
    """
    source:     SourceType
    event_type: str           # e.g. "failed_login", "port_connect", "suspicious_process"
    timestamp:  float         = field(default_factory=time.time)
    event_id:   str           = field(default_factory=lambda: str(uuid.uuid4()))

    # Network fields
    src_ip:  str = ""
    dst_ip:  str = "127.0.0.1"
    port:    int = 0
    protocol: str = "tcp"

    # Host fields
    username: str = ""
    process:  str = ""

    # Ground-truth label — set ONLY by AttackSimulator
    label: Label = "benign"

    # Free-form extras (keep flat; no nested dicts inside dicts)
    metadata: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Alert:
    """
    Output of the correlation + alert pipeline.
    'sources' lists every SourceType that contributed evidence.
    A Critical alert MUST have len(sources) >= 2  (enforced in CorrelationEngine).
    """
    rule_name:   str
    severity:    SeverityLevel
    score:       float
    sources:     list          # list[SourceType] — which sensors contributed
    description: str           = ""
    timestamp:   float         = field(default_factory=time.time)
    alert_id:    str           = field(default_factory=lambda: str(uuid.uuid4()))
    contributing_events: list  = field(default_factory=list)   # list[event_id str]

    # Latency tracking: set by AlertManager when the alert is handled
    latency_ms: Optional[float] = None

    def to_dict(self) -> dict:
        return asdict(self)
