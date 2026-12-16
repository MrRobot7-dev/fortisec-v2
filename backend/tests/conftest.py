"""
Shared test fixtures for FortiSec v2 tests.

All detection rule tests use mock DB and Redis — no external services needed.
"""

import pytest
from unittest.mock import AsyncMock, MagicMock
from app.detection.rules.base import DetectionContext
from app.config import get_settings


@pytest.fixture
def settings():
    return get_settings()


@pytest.fixture
def detection_context(settings):
    """Provides a DetectionContext with mocked DB and Redis."""
    return DetectionContext(
        db_session=AsyncMock(),
        redis_client=AsyncMock(),
        agent_id="test-agent-001",
        settings=settings,
    )
