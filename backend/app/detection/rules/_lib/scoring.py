"""Scoring helpers ensuring consistent risk-score and severity behavior
across all detection rules.

The 95.0 ceiling intentionally leaves headroom above the Critical band
for explicit composite "killshot" rules (e.g. IMPACT-01) to score above
any individual rule.
"""
from __future__ import annotations

CRITICAL_THRESHOLD = 85.0
HIGH_THRESHOLD = 65.0
MEDIUM_THRESHOLD = 45.0
SCORE_CEILING = 95.0


def clamp(score: float, ceiling: float = SCORE_CEILING) -> float:
    """Clamp ``score`` to the closed interval ``[0.0, ceiling]``.

    Default ceiling is :data:`SCORE_CEILING` (95.0). Rules pass a smaller
    ceiling if they want to cap an entire rule below Critical.
    """
    if score < 0.0:
        return 0.0
    if score > ceiling:
        return ceiling
    return score


def severity_from_score(score: float) -> str:
    """Map a 0–100 risk score to a severity label.

    Bands:
        score ≥ 85 → "Critical"
        score ≥ 65 → "High"
        score ≥ 45 → "Medium"
        otherwise   → "Low"
    """
    if score >= CRITICAL_THRESHOLD:
        return "Critical"
    if score >= HIGH_THRESHOLD:
        return "High"
    if score >= MEDIUM_THRESHOLD:
        return "Medium"
    return "Low"
