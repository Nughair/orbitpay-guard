#!/usr/bin/env python3
"""Create two throwaway Stellar *testnet* accounts (agent + merchant),
fund them via Friendbot, and write local config. Secrets go only into
.env (mode 600, gitignored) and are never printed."""
import argparse
import json
import os
import sys
import urllib.request
from pathlib import Path

from stellar_sdk import Keypair

HERE = Path(__file__).parent


def fund(public_key: str) -> None:
    url = f"https://friendbot.stellar.org/?addr={public_key}"
    req = urllib.request.Request(url, headers={"User-Agent": "orbitpay-guard/0.1"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        resp.read()


def ensure_fresh(env_path: Path, force: bool) -> None:
    """Never silently overwrite an existing secret/policy setup."""
    if env_path.exists() and not force:
        sys.exit(f"{env_path} already exists; refusing to overwrite "
                 "the existing secret and policy (use --force to redo setup)")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--force", action="store_true",
                        help="overwrite existing .env/policy/accounts")
    args = parser.parse_args()
    ensure_fresh(HERE / ".env", args.force)
    agent = Keypair.random()
    merchant = Keypair.random()
    fund(agent.public_key)
    fund(merchant.public_key)

    env_path = HERE / ".env"
    env_path.write_text(f"ORBITPAY_SECRET={agent.secret}\n")
    os.chmod(env_path, 0o600)

    policy = {
        "allowlist": [merchant.public_key],
        "max_per_tx_xlm": "5",
        "max_daily_xlm": "20",
        "require_memo": True,
        "memo_prefix": "orbitpay:",
    }
    (HERE / "policy.json").write_text(json.dumps(policy, indent=2) + "\n")
    (HERE / "accounts.json").write_text(json.dumps({
        "network": "stellar-testnet",
        "agent_public_key": agent.public_key,
        "merchant_public_key": merchant.public_key,
    }, indent=2) + "\n")
    print("agent   :", agent.public_key)
    print("merchant:", merchant.public_key)
    print("secret written to .env (600), not printed")


if __name__ == "__main__":
    main()
