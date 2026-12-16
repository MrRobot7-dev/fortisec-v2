"""
Agent API key authentication.

Flow:
  1. Agent calls POST /api/v1/agents/register with hostname/IP/OS
  2. Server generates a random key (fsec_xxxx), hashes it with SHA-256
  3. Raw key is returned to the agent ONCE — server stores only the hash
  4. Agent puts the raw key in agent.yaml and sends it as X-Agent-Key header
  5. Server hashes the incoming key and looks up the agent by hash

Why SHA-256 and not bcrypt for API keys:
  bcrypt is intentionally slow (100ms+) — fine for login, but we check
  the API key on EVERY event ingestion request. SHA-256 is instant and
  sufficient because API keys are high-entropy random strings, not
  human-chosen passwords vulnerable to dictionary attacks.
"""

import secrets
import hashlib


def generate_api_key() -> tuple[str, str]:
    """Generate a new API key.

    Returns:
        (raw_key, hashed_key)
        raw_key:    given to the agent once at registration (e.g. fsec_abc123...)
        hashed_key: stored in the agents table (SHA-256 hex digest)
    """
    raw = "fsec_" + secrets.token_urlsafe(32)
    hashed = hashlib.sha256(raw.encode()).hexdigest()
    return raw, hashed


def hash_api_key(raw_key: str) -> str:
    """Hash a raw API key for database lookup."""
    return hashlib.sha256(raw_key.encode()).hexdigest()