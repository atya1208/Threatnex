from __future__ import annotations

import hashlib
import hmac
import secrets

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

# OWASP-aligned Argon2id parameters suitable for an 8 GB RAM local workbench.
_PASSWORD_HASHER = PasswordHasher(
    time_cost=3,
    memory_cost=65536,  # 64 MiB
    parallelism=1,
    hash_len=32,
    salt_len=16,
    type=Type.ID,
)


def hash_password(plain_password: str) -> str:
    """Hash a plaintext password using Argon2id. Never logs or returns plaintext."""
    if not isinstance(plain_password, str) or not plain_password:
        raise ValueError("Password must be a non-empty string.")
    return _PASSWORD_HASHER.hash(plain_password)


def verify_password(plain_password: str, password_hash: str) -> bool:
    """Verify a plaintext password against an Argon2id hash (fail-closed)."""
    if not plain_password or not password_hash:
        return False
    try:
        return bool(_PASSWORD_HASHER.verify(password_hash, plain_password))
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def needs_rehash(password_hash: str) -> bool:
    """Return True if an existing Argon2id hash should be upgraded to current parameters."""
    try:
        return bool(_PASSWORD_HASHER.check_needs_rehash(password_hash))
    except InvalidHashError:
        return True


def generate_csrf_token(num_bytes: int = 32) -> str:
    """Generate a cryptographically secure URL-safe CSRF token."""
    if num_bytes < 16:
        raise ValueError("CSRF token must use at least 16 random bytes.")
    return secrets.token_urlsafe(num_bytes)


def verify_csrf_token(expected_token: str, provided_token: str) -> bool:
    """Compare CSRF tokens in constant time (fail-closed on empty/mismatched values)."""
    if not expected_token or not provided_token:
        return False
    return hmac.compare_digest(
        expected_token.encode("utf-8"),
        provided_token.encode("utf-8"),
    )


def generate_session_token(num_bytes: int = 32) -> str:
    """Generate an opaque high-entropy session token (store only its SHA-256 hash in DB)."""
    if num_bytes < 32:
        raise ValueError("Session token must use at least 32 random bytes.")
    return secrets.token_urlsafe(num_bytes)


def hash_token_sha256(token: str) -> str:
    """Return hex SHA-256 digest of a bearer/session token for safe database storage."""
    if not isinstance(token, str) or not token:
        raise ValueError("Token must be a non-empty string.")
    return hashlib.sha256(token.encode("utf-8")).hexdigest()
