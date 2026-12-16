"""Digest renderer + recipient parsing tests.

We do NOT test the SMTP path here — that needs a network and a real
server. The renderer and recipient parser are the parts most likely
to silently break, so those are unit-tested.
"""

import datetime
from types import SimpleNamespace

from app.services import digest


def test_parse_recipients_json_list():
    assert digest._parse_recipients('["a@x.com", "b@y.com"]') == ["a@x.com", "b@y.com"]


def test_parse_recipients_comma_separated_fallback():
    assert digest._parse_recipients("a@x.com, b@y.com") == ["a@x.com", "b@y.com"]


def test_parse_recipients_empty():
    assert digest._parse_recipients("") == []
    assert digest._parse_recipients(None) == []  # type: ignore[arg-type]


def _fake_incident(severity, rule_name="some_rule", score=80.0):
    return SimpleNamespace(
        severity=severity,
        rule_name=rule_name,
        risk_score=score,
        agent_id="agent-001",
        last_seen=datetime.datetime(2026, 5, 13, 14, 32, 0),
    )


def test_render_digest_handles_empty():
    html, text = digest._render_digest([])
    assert "Critical: 0" in text
    assert "High:     0" in text
    assert "<h2>FortiSec EDR" in html


def test_render_digest_groups_by_severity():
    incidents = [
        _fake_incident("Critical", "ransomware_precursor", score=95),
        _fake_incident("High",     "brute_force_logon",   score=72),
        _fake_incident("Critical", "amsi_bypass",         score=90),
    ]
    html, text = digest._render_digest(incidents)
    assert "Critical: 2" in text
    assert "High:     1" in text
    assert "ransomware_precursor" in text
    assert "amsi_bypass" in html
    assert "brute_force_logon" in html
