from __future__ import annotations

import base64
import json
import os
from datetime import UTC, datetime
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

VALID_PLANS: frozenset[str] = frozenset({"owner", "standard", "pro", "enterprise"})
_ACTIVE_TOKEN: str | None = None


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64d(text: str) -> bytes:
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode((text + padding).encode("ascii"))


def generate_ed25519_keypair() -> tuple[str, str]:
    """Generate a base64url-encoded (private_key_b64, public_key_b64) Ed25519 keypair."""
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    priv_raw = priv.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    pub_raw = pub.public_bytes(Encoding.Raw, PublicFormat.Raw)
    return _b64e(priv_raw), _b64e(pub_raw)


def sign_license_payload(payload: dict[str, Any], private_key_b64: str) -> str:
    """Sign a license payload JSON dictionary using an Ed25519 private key."""
    priv = Ed25519PrivateKey.from_private_bytes(_b64d(private_key_b64))
    canonical = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    signature = priv.sign(canonical)
    return f"{_b64e(canonical)}.{_b64e(signature)}"


def verify_license_token(
    token: str,
    public_key_b64: str,
    *,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Verify an Ed25519-signed license token offline and return its validated payload."""
    parts = token.strip().split(".")
    if len(parts) != 2:
        raise ValueError("Invalid license token format.")
    payload_b64, sig_b64 = parts
    try:
        payload_bytes = _b64d(payload_b64)
        signature = _b64d(sig_b64)
        pub = Ed25519PublicKey.from_public_bytes(_b64d(public_key_b64))
    except Exception as exc:
        raise ValueError("Invalid license key or token encoding.") from exc

    try:
        pub.verify(signature, payload_bytes)
    except InvalidSignature as exc:
        raise ValueError("License signature verification failed (tampered token).") from exc

    payload = json.loads(payload_bytes.decode("utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("License payload must be a JSON object.")

    for required in ("client_name", "plan", "max_users", "expires_at", "enabled_modules"):
        if required not in payload:
            raise ValueError(f"License missing required field '{required}'.")

    plan = str(payload["plan"]).lower()
    if plan not in VALID_PLANS:
        raise ValueError(f"Unsupported license plan '{plan}'.")

    expires_raw = str(payload["expires_at"]).replace("Z", "+00:00")
    expires_at = datetime.fromisoformat(expires_raw)
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=UTC)
    ref_now = now or datetime.now(UTC)
    if ref_now > expires_at:
        raise ValueError(f"License expired on {expires_at.date().isoformat()}.")

    return {
        "valid": True,
        "mode": "licensed",
        "client_name": str(payload["client_name"]),
        "plan": plan,
        "max_users": int(payload["max_users"]),
        "expires_at": expires_at.isoformat().replace("+00:00", "Z"),
        "enabled_modules": list(payload["enabled_modules"]),
    }


def set_active_license_token(token: str, public_key_b64: str | None = None) -> dict[str, Any]:
    """Verify and activate a license token in runtime memory."""
    global _ACTIVE_TOKEN
    pub_key = (public_key_b64 or os.getenv("THREATNEX_LICENSE_PUBLIC_KEY", "")).strip()
    if not pub_key:
        raise ValueError("THREATNEX_LICENSE_PUBLIC_KEY is not configured on this server.")
    verified = verify_license_token(token, pub_key)
    _ACTIVE_TOKEN = token.strip()
    return verified


def get_active_license_status() -> dict[str, Any]:
    """Return active license status, defaulting gracefully to OWNER / DEV mode."""
    mode = os.getenv("THREATNEX_LICENSE_MODE", "dev").strip().lower()
    pub_key = os.getenv("THREATNEX_LICENSE_PUBLIC_KEY", "").strip()
    token = (_ACTIVE_TOKEN or os.getenv("THREATNEX_LICENSE_TOKEN", "")).strip()

    if token and pub_key:
        try:
            return verify_license_token(token, pub_key)
        except ValueError as exc:
            return {
                "valid": False,
                "mode": "invalid",
                "client_name": "Unlicensed",
                "plan": "owner",
                "max_users": 0,
                "expires_at": None,
                "enabled_modules": [],
                "error": str(exc),
            }

    if mode == "dev" or not pub_key:
        return {
            "valid": True,
            "mode": "dev",
            "client_name": "THREATNEX Owner / Local Dev",
            "plan": "owner",
            "max_users": 999,
            "expires_at": None,
            "enabled_modules": ["*"],
        }

    return {
        "valid": False,
        "mode": "unlicensed",
        "client_name": "Activation Required",
        "plan": "standard",
        "max_users": 0,
        "expires_at": None,
        "enabled_modules": [],
        "error": "No valid license token activated.",
    }
