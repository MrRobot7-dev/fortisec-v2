"""
Abstract interface for correlation (multi-incident) rules.

The single-event detection engine (`app.detection.rules`) operates on
one event at a time. This subsystem operates on a sequence of
incidents that have already been created on a given agent within a
correlation window, and emits an AttackChain when the sequence matches
a recognisable kill-chain pattern.

Plugin contract (mirrors `DetectionRule` for consistency):

    1. Create a .py file in app/detection/correlation/rules/
    2. Define a class that inherits from CorrelationRule
    3. Implement: name, description, chain_name, evaluate()
    4. Restart the backend — the registry auto-discovers it
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Sequence

from app.db.models import Incident


@dataclass
class ChainResult:
    """Returned by a CorrelationRule when its pattern matches."""

    rule_name: str                          # internal key (file/class)
    chain_name: str                          # display name shown in UI
    severity: str                            # Critical | High | Medium | Low
    risk_score: float                        # 0.0 – 100.0
    description: str
    mitre_tactics: list[str] = field(default_factory=list)
    mitre_techniques: list[str] = field(default_factory=list)
    # IDs of the incidents that, together, justify this chain.
    contributing_incident_ids: list = field(default_factory=list)
    # Optional per-incident role tag (same order as contributing_incident_ids):
    #   e.g. ["trigger", "precursor", "consequence"]
    contributing_roles: list[str] = field(default_factory=list)
    metadata: dict = field(default_factory=dict)


@dataclass
class CorrelationContext:
    """Dependency-injection bag for correlation rules. Mirrors
    `DetectionContext` so the two engines stay symmetric."""

    db_session: object       # AsyncSession
    redis_client: object     # aioredis.Redis
    agent_id: str
    settings: object         # app.config.Settings


class CorrelationRule(ABC):
    """Base class for all correlation (multi-incident) rules."""

    @property
    @abstractmethod
    def name(self) -> str:
        """Stable internal identifier, also used as dedup key. Snake-case."""

    @property
    @abstractmethod
    def description(self) -> str:
        """One-sentence summary shown in the UI rule list."""

    @property
    def enabled(self) -> bool:
        """Override to disable without deleting the file."""
        return True

    @abstractmethod
    async def evaluate(
        self,
        incidents: Sequence[Incident],
        context: CorrelationContext,
    ) -> ChainResult | None:
        """Inspect ``incidents`` (chronologically ordered, single agent,
        within the correlation window) and return a ChainResult if the
        pattern matches, otherwise None."""
