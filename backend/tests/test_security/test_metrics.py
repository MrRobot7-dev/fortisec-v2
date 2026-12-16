"""Tests for the lightweight process-local metrics module (Phase 6)."""

import pytest

from app.observability import metrics


@pytest.fixture(autouse=True)
def _reset_metrics():
    """Each test runs against a clean counter/gauge state."""
    with metrics._lock:
        metrics._counters.clear()
        metrics._gauges.clear()
    yield


def test_counter_increments_and_renders():
    metrics.incr("fortisec_test_counter")
    metrics.incr("fortisec_test_counter", by=4)
    out = metrics.render_prometheus()
    assert "# TYPE fortisec_test_counter counter" in out
    assert "fortisec_test_counter 5" in out


def test_labelled_counter_emits_label_strings():
    metrics.incr("fortisec_rule_fires_total", labels={"rule": "AMSI Bypass"})
    out = metrics.render_prometheus()
    assert 'fortisec_rule_fires_total{rule="AMSI Bypass"} 1' in out


def test_gauge_overwrites():
    metrics.set_gauge("fortisec_queue_depth", 12.0)
    metrics.set_gauge("fortisec_queue_depth", 3.0)
    out = metrics.render_prometheus()
    assert "fortisec_queue_depth 3.0" in out
    assert "fortisec_queue_depth 12.0" not in out


def test_label_value_with_quotes_is_escaped():
    metrics.incr("fortisec_test_q", labels={"rule": 'has "quotes"'})
    out = metrics.render_prometheus()
    assert 'rule="has \\"quotes\\""' in out


def test_uptime_gauge_always_present():
    out = metrics.render_prometheus()
    assert "fortisec_backend_uptime_seconds" in out


def test_prometheus_format_ends_with_newline():
    metrics.incr("fortisec_x")
    out = metrics.render_prometheus()
    assert out.endswith("\n")
