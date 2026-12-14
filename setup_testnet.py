#!/usr/bin/env python3
"""Create two throwaway Stellar *testnet* accounts (agent + merchant),
fund them via Friendbot, and write local config. Secrets go only into
.env (mode 600, gitignored) and are never printed."""
import json
import os
import urllib.request
from pathlib import Path

from stellar_sdk import Keypair

HERE = Path(__file__).parent


def fund(public_key: str) -> None:
    url = f"https://friendbot.stellar.org/?addr={public_key}"
    req = urllib.request.Request(url, headers={"User-Agent": "orbitpay-guard/0.1"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        resp.read()


def main() -> None:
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
