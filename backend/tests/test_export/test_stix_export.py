"""Tests for STIX 2.1 export converters."""

import datetime
import json
import uuid

import pytest
import stix2

from app.services import stix_export


# --- Stub ORM rows --------------------------------------------------------


class FakeIOC:
    def __init__(self, ioc_type, value, severity="High", source="manual",
                 description=None):
        self.id = uuid.uuid4()
        self.ioc_type = ioc_type
        self.value = value
        self.severity = severity
        self.source = source
        self.description = description
        now = datetime.datetime.utcnow()
        self.first_seen = now
        self.last_seen = now
        self.expires_at = None


class FakeIncident:
    def __init__(
        self,
        rule_name: str = "Encoded PowerShell Execution",
        severity: str = "High",
        mitre_tactic: str | None = "Execution",
        mitre_technique: str | None = "T1059.001",
        event_count: int = 3,
    ):
        self.id = uuid.uuid4()
        self.agent_id = uuid.uuid4()
        self.rule_name = rule_name
        self.severity = severity
        self.status = "Open"
        self.mitre_tactic = mitre_tactic
        self.mitre_technique = mitre_technique
        self.event_count = event_count
        self.first_seen = datetime.datetime.utcnow()
        self.last_seen = self.first_seen
        self.incident_metadata = {
            "process_name": "powershell.exe",
            "command_line": "powershell -enc SQB...",
            "user": "STUDENT01\\alice",
        }


class FakeAttackChain:
    def __init__(self):
        self.id = uuid.uuid4()
        self.agent_id = uuid.uuid4()
        self.rule_name = "brute_force_success_chain"
        self.chain_name = "Brute Force → Successful Logon"
        self.description = "12 failed logons followed by RDP success"
        self.severity = "Critical"
        self.status = "Open"
        self.mitre_tactics = ["Credential Access", "Lateral Movement"]
        self.mitre_techniques = ["T1110.001", "T1021.001"]
        now = datetime.datetime.utcnow()
        self.first_seen = now
        self.last_seen = now


# --- IOC → Indicator ------------------------------------------------------


def test_ioc_to_indicator_sha256():
    row = FakeIOC("sha256", "A" * 64, severity="Critical", description="known APT")
    ind = stix_export.ioc_to_indicator(row)
    assert ind is not None
    assert ind.type == "indicator"
    assert ind.pattern == f"[file:hashes.'SHA-256' = '{'a' * 64}']"
    assert ind.confidence == 90  # Critical mapping
    assert ind.created_by_ref == stix_export.FORTISEC_IDENTITY_ID


def test_ioc_to_indicator_ip():
    row = FakeIOC("ip", "1.2.3.4", severity="High")
    ind = stix_export.ioc_to_indicator(row)
    assert ind.pattern == "[ipv4-addr:value = '1.2.3.4']"


def test_ioc_to_indicator_domain():
    row = FakeIOC("domain", "evil.example.com", severity="High")
    ind = stix_export.ioc_to_indicator(row)
    assert ind.pattern == "[domain-name:value = 'evil.example.com']"


def test_ioc_to_indicator_unsupported_type_returns_none():
    row = FakeIOC("yara", "rule x {}", severity="High")
    assert stix_export.ioc_to_indicator(row) is None


def test_iocs_to_bundle_includes_identity():
    rows = [
        FakeIOC("sha256", "B" * 64),
        FakeIOC("ip", "9.9.9.9"),
    ]
    bundle = stix_export.iocs_to_bundle(rows)
    assert bundle.type == "bundle"

    types = [o.type for o in bundle.objects]
    assert "identity" in types
    assert types.count("indicator") == 2


# --- Incident → STIX objects ----------------------------------------------


def test_incident_to_objects_emits_indicator_and_attack_pattern():
    inc = FakeIncident()
    objects = stix_export.incident_to_objects(inc)
    types = [o.type for o in objects]
    assert "indicator" in types
    assert "attack-pattern" in types
    assert "relationship" in types

    indicator = next(o for o in objects if o.type == "indicator")
    assert "powershell.exe" in (indicator.description or "")
    assert indicator.confidence == 75  # High mapping


def test_incident_without_mitre_emits_only_indicator():
    inc = FakeIncident(mitre_tactic=None, mitre_technique=None)
    objects = stix_export.incident_to_objects(inc)
    types = [o.type for o in objects]
    assert types == ["indicator"]


def test_incidents_to_bundle_roundtrips_via_json():
    """The bundle must serialise to valid STIX-2.1-shape JSON."""
    inc = FakeIncident()
    bundle = stix_export.incidents_to_bundle([inc])

    raw = bundle.serialize()
    parsed = json.loads(raw)
    assert parsed["type"] == "bundle"
    # spec_version is not a required field in 2.1 but stix2 emits it.
    assert any(obj["type"] == "indicator" for obj in parsed["objects"])


# --- AttackChain → Campaign bundle ----------------------------------------


def test_chain_to_bundle_emits_campaign_and_constituent_indicators():
    chain = FakeAttackChain()
    incidents = [FakeIncident(), FakeIncident(rule_name="RDP Login Detected",
                                             mitre_technique="T1021.001",
                                             mitre_tactic="Lateral Movement")]
    bundle = stix_export.chain_to_bundle(chain, incidents)

    types = [o.type for o in bundle.objects]
    assert "campaign" in types
    assert types.count("indicator") == 2
    assert "identity" in types
    # Should have at least one `uses` relationship from campaign → indicator.
    rels = [o for o in bundle.objects if o.type == "relationship"]
    assert any(r.relationship_type == "uses" for r in rels)


def test_attack_pattern_uuid_is_deterministic():
    """Two exports of the same technique should produce the same AP id."""
    inc_a = FakeIncident(mitre_technique="T1059.001")
    inc_b = FakeIncident(mitre_technique="T1059.001")

    ap_a = [o for o in stix_export.incident_to_objects(inc_a) if o.type == "attack-pattern"][0]
    ap_b = [o for o in stix_export.incident_to_objects(inc_b) if o.type == "attack-pattern"][0]
    assert ap_a.id == ap_b.id
