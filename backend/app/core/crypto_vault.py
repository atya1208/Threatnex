from __future__ import annotations

import base64
import hashlib
import logging
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

logger = logging.getLogger("threatnex.crypto_vault")

CIPHERTEXT_PREFIX = "enc:v1:"
_NONCE_BYTES = 12
_DEV_FALLBACK_SEED = "threatnex-local-dev-ephemeral-master-key-do-not-use-in-prod"
_warned_dev_key = False


def _derive_master_key(master_key: str | None = None) -> bytes:
    """Return a 32-byte AES-256 key derived via SHA-256 from THREATNEX_MASTER_KEY."""
    global _warned_dev_key
    raw = master_key if master_key is not None else os.getenv("THREATNEX_MASTER_KEY", "")
    if not raw.strip():
        if not _warned_dev_key:
            logger.warning(
                "THREATNEX_MASTER_KEY is unset; using dev fallback key. "
                "Set THREATNEX_MASTER_KEY in production."
            )
            _warned_dev_key = True
        raw = _DEV_FALLBACK_SEED
    return hashlib.sha256(raw.encode("utf-8")).digest()


def encrypt_secret(plaintext: str, *, master_key: str | None = None) -> str:
    """Encrypt a plaintext secret with AES-256-GCM and return an 'enc:v1:' token."""
    if not plaintext:
        return ""
    if plaintext.startswith(CIPHERTEXT_PREFIX):
        return plaintext
    key = _derive_master_key(master_key)
    nonce = os.urandom(_NONCE_BYTES)
    aesgcm = AESGCM(key)
    ct = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), None)
    blob = base64.urlsafe_b64encode(nonce + ct).decode("ascii")
    return f"{CIPHERTEXT_PREFIX}{blob}"


def decrypt_secret(ciphertext: str, *, master_key: str | None = None) -> str:
    """Decrypt an 'enc:v1:' AES-256-GCM token; passes through legacy plaintext unchanged."""
    if not ciphertext:
        return ""
    if not ciphertext.startswith(CIPHERTEXT_PREFIX):
        return ciphertext
    encoded = ciphertext[len(CIPHERTEXT_PREFIX) :]
    try:
        raw = base64.urlsafe_b64decode(encoded.encode("ascii"))
    except Exception as exc:
        raise ValueError("Invalid encrypted secret encoding.") from exc
    if len(raw) <= _NONCE_BYTES:
        raise ValueError("Invalid encrypted secret payload length.")
    nonce = raw[:_NONCE_BYTES]
    ct = raw[_NONCE_BYTES:]
    key = _derive_master_key(master_key)
    aesgcm = AESGCM(key)
    try:
        plaintext = aesgcm.decrypt(nonce, ct, None)
    except InvalidTag as exc:
        raise ValueError("Secret authentication failed (tampered or wrong key).") from exc
    return plaintext.decode("utf-8")


def mask_secret(secret: str | None, *, visible_tail: int = 4) -> str | None:
    """Return a masked display value such as '****1234' without exposing the raw secret."""
    if not secret:
        return None
    clean = secret.strip()
    if not clean:
        return None
    if len(clean) <= visible_tail:
        return "*" * len(clean)
    return f"****{clean[-visible_tail:]}"
