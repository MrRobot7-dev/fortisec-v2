"""Tests for JWT auth and API key auth."""

import pytest
from app.auth.jwt import (
    hash_password,
    verify_password,
    create_access_token,
    create_refresh_token,
    decode_token,
)
from app.auth.api_keys import generate_api_key, hash_api_key


# ── Password hashing ────────────────────────────────────

class TestPasswordHashing:

    def test_hash_and_verify(self):
        hashed = hash_password("test_password")
        assert verify_password("test_password", hashed) is True

    def test_wrong_password_fails(self):
        hashed = hash_password("correct")
        assert verify_password("wrong", hashed) is False

    def test_different_hashes_each_time(self):
        h1 = hash_password("same")
        h2 = hash_password("same")
        assert h1 != h2  # bcrypt uses random salt


# ── JWT tokens ──────────────────────────────────────────

class TestJWT:

    def test_create_and_decode_access_token(self):
        token = create_access_token("user@test.com", "admin")
        payload = decode_token(token)
        assert payload is not None
        assert payload["sub"] == "user@test.com"
        assert payload["role"] == "admin"
        assert payload["type"] == "access"

    def test_create_and_decode_refresh_token(self):
        token = create_refresh_token("user@test.com")
        payload = decode_token(token)
        assert payload is not None
        assert payload["sub"] == "user@test.com"
        assert payload["type"] == "refresh"

    def test_invalid_token_returns_none(self):
        assert decode_token("garbage.token.here") is None

    def test_empty_token_returns_none(self):
        assert decode_token("") is None

    def test_token_contains_expiry(self):
        token = create_access_token("user@test.com", "analyst")
        payload = decode_token(token)
        assert "exp" in payload


# ── API keys ────────────────────────────────────────────

class TestAPIKeys:

    def test_generate_returns_tuple(self):
        raw, hashed = generate_api_key()
        assert raw.startswith("fsec_")
        assert len(hashed) == 64  # SHA-256 hex digest

    def test_hash_is_deterministic(self):
        raw, _ = generate_api_key()
        h1 = hash_api_key(raw)
        h2 = hash_api_key(raw)
        assert h1 == h2

    def test_hash_matches_generated(self):
        raw, hashed = generate_api_key()
        assert hash_api_key(raw) == hashed

    def test_different_keys_different_hashes(self):
        _, h1 = generate_api_key()
        _, h2 = generate_api_key()
        assert h1 != h2
