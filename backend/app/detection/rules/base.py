# Abstract interface that ALL detection rules implement.
# This is the plugin contract. To add a new detection:
#   1. Create a new .py file in detection/rules/
#   2. Define a class that inherits from DetectionRule
#   3. Implement name, description, event_types, evaluate()
#   4. Restart the server — it auto-discovers
# No imports to change, no registration calls, no config edits.

from abc import ABC, abstractmethod
from dataclasses import dataclass, field

@dataclass
class DetectionResult:
    """Returned by a rule when it fires."""
    rule_name: str
    severity: str                      # Critical | High | Medium | Low
    risk_score: float                  # 0.0 - 100.0
    description: str
    mitre_tactic: str | None = None
    mitre_technique: str | None = None
    metadata: dict = field(default_factory=dict)


@dataclass
class DetectionContext:
    """
    Passed to every rule — provides access to external resources
    without rules importing them directly.

    This is what makes rules testable in isolation:
    in tests, you pass mock objects for db_session and redis_client.
    In production, you pass the real ones.
    """
    db_session: object     # AsyncSession
    redis_client: object   # aioredis.Redis
    agent_id: str
    settings: object       # app.config.Settings


class DetectionRule(ABC):
    """Base class for all detection rules."""

    @property
    @abstractmethod
    def name(self) -> str:
        """Human-readable rule name shown in incidents."""

    @property
    @abstractmethod
    def description(self) -> str:
        """What this rule detects."""

    @property
    def enabled(self) -> bool:
        """Override to disable a rule without deleting the file."""
        return True

    @property
    def event_types(self) -> list[str]:
        """Which event types this rule cares about.
        Empty list = run on all event types.
        Non-empty = skip events that don't match (pre-filter)."""
        return []

    @abstractmethod
    async def evaluate(
        self, event: dict, context: DetectionContext
    ) -> DetectionResult | None:
        """
        Evaluate a single event.

        Returns:
            DetectionResult if the rule fires
            None if the event is benign for this rule
        """