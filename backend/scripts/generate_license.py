#!/usr/bin/env python3
"""Offline Ed25519 keypair & client license generator CLI for THREATNEX."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.core.licensing import generate_ed25519_keypair, sign_license_payload


def main() -> None:
    parser = argparse.ArgumentParser(description="THREATNEX offline Ed25519 license generator")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("keygen", help="Generate a new Ed25519 private/public keypair")

    issue = sub.add_parser("issue", help="Issue a signed offline client license token")
    issue.add_argument("--private-key", required=True, help="Base64url Ed25519 private key")
    issue.add_argument("--client", required=True, help="Client organization name")
    issue.add_argument(
        "--plan",
        choices=("owner", "standard", "pro", "enterprise"),
        default="pro",
    )
    issue.add_argument("--max-users", type=int, default=25)
    issue.add_argument(
        "--expires-at", required=True, help="ISO-8601 expiry e.g. 2027-12-31T23:59:59Z"
    )
    issue.add_argument(
        "--modules",
        default="*",
        help="Comma-separated enabled module IDs or '*'",
    )

    args = parser.parse_args()
    if args.cmd == "keygen":
        priv, pub = generate_ed25519_keypair()
        print(f"PRIVATE_KEY={priv}")
        print(f"PUBLIC_KEY={pub}")
    elif args.cmd == "issue":
        modules = [m.strip() for m in args.modules.split(",") if m.strip()]
        payload = {
            "client_name": args.client,
            "plan": args.plan,
            "max_users": args.max_users,
            "expires_at": args.expires_at,
            "enabled_modules": modules,
        }
        token = sign_license_payload(payload, args.private_key)
        print(token)


if __name__ == "__main__":
    main()
