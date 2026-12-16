"""
Lightweight process-local metrics counters.

The backend exposes a Prometheus-text /metrics endpoint without depending
on the prometheus-client library — for thesis scale a handful of
in-memory counters and gauges with no aggregation layer is sufficient,
and avoiding the dependency keeps the install footprint small.

Counters are reset on process restart. That is acceptable for a
single-instance deployment; the rationale for using Redis-backed
counters would only kick in across multiple backend replicas, which
the pilot does not have.
"""
from __future__ import annotations

import threading
import time
from collections import defaultdict


_lock = threading.Lock()
_started_at = time.time()

# Counters: monotonically increasing integers. Labelled counters are
# stored as { (metric_name, label_tuple): int } where label_tuple is a
# tuple of (key, value) pairs sorted by key for stability.
_counters: dict[tuple, int] = defaultdict(int)

# Gauges: instantaneous float values keyed the same way as counters.
_gauges: dict[tuple, float] = defaultdict(float)


def _label_tuple(labels: dict[str, str] | None) -> tuple[tuple[str, str], ...]:
    if not labels:
        return ()
    return tuple(sorted(labels.items()))


def incr(name: str, by: int = 1, labels: dict[str, str] | None = None) -> None:
    with _lock:
        _counters[(name, _label_tuple(labels))] += by


def set_gauge(name: str, value: float, labels: dict[str, str] | None = None) -> None:
    with _lock:
        _gauges[(name, _label_tuple(labels))] = float(value)


def uptime_seconds() -> float:
    return time.time() - _started_at


def render_prometheus() -> str:
    """Render the registered counters and gauges in Prometheus exposition
    text format. The format is intentionally minimal — no HELP or TYPE
    rich descriptions beyond what the scraping side actually needs."""
    lines: list[str] = []
    seen_help: set[str] = set()

    def _emit(metric_kind: str, name: str, label_t: tuple, value):
        if name not in seen_help:
            lines.append(f"# TYPE {name} {metric_kind}")
            seen_help.add(name)
        if label_t:
            label_str = ",".join(f'{k}="{_escape(v)}"' for k, v in label_t)
            lines.append(f"{name}{{{label_str}}} {value}")
        else:
            lines.append(f"{name} {value}")

    with _lock:
        for (name, label_t), v in sorted(_counters.items()):
            _emit("counter", name, label_t, v)
        for (name, label_t), v in sorted(_gauges.items()):
            _emit("gauge", name, label_t, v)

    # Always emit process uptime — useful for liveness alerts.
    if ("fortisec_backend_uptime_seconds",) not in seen_help:
        lines.append("# TYPE fortisec_backend_uptime_seconds gauge")
        lines.append(f"fortisec_backend_uptime_seconds {uptime_seconds():.0f}")

    return "\n".join(lines) + "\n"


def _escape(s: str) -> str:
    # Prometheus label-value escape: backslash, double-quote, newline.
    return s.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
