#!/usr/bin/env python3
"""OrbitPay Guard — a payment firewall for AI agents on Stellar.

An agent that can pay must not be able to overpay. OrbitPay Guard sits
between an agent's payment intent and the Stellar network:

  intent -> policy check (allowlist, caps, memo) -> Horizon preflight
         -> build + sign (testnet) -> submit -> verify receipt
         -> hash-chained audit log

Every decision, allowed or denied, is appended to an audit log where each
record carries the SHA-256 of the previous one, so a tampered or deleted
entry breaks the chain and is detectable offline (`verify-log`).

Secrets are read from the environment / a local .env file and are never
printed, logged, or written into the audit trail.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import urllib.request
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from pathlib import Path

HORIZON_TESTNET = "https://horizon-testnet.stellar.org"
FRIENDBOT = "https://friendbot.stellar.org"
NETWORK_PASSPHRASE_TESTNET = "Test SDF Network ; September 2015"
GENESIS_HASH = "0" * 64


# ---------------------------------------------------------------- policy
@dataclass
class Policy:
    """Spending rules an agent cannot talk its way around."""

    allowlist: set[str] = field(default_factory=set)  # destination accounts
    max_per_tx_xlm: Decimal = Decimal("5")
    max_daily_xlm: Decimal = Decimal("20")
    require_memo: bool = True
    memo_prefix: str = "orbitpay:"

    @classmethod
    def from_file(cls, path: Path) -> "Policy":
        data = json.loads(path.read_text())
        return cls(
            allowlist=set(data.get("allowlist", [])),
            max_per_tx_xlm=Decimal(str(data.get("max_per_tx_xlm", "5"))),
            max_daily_xlm=Decimal(str(data.get("max_daily_xlm", "20"))),
            require_memo=bool(data.get("require_memo", True)),
            memo_prefix=str(data.get("memo_prefix", "orbitpay:")),
        )


@dataclass
class Intent:
    destination: str
    amount_xlm: Decimal
    memo: str = ""
    purpose: str = ""


def check_policy(policy: Policy, intent: Intent, spent_today_xlm: Decimal) -> list[str]:
    """Return a list of denial reasons; empty means the intent may proceed."""
    reasons: list[str] = []
    if intent.destination not in policy.allowlist:
        reasons.append("destination_not_allowlisted")
    if intent.amount_xlm <= 0:
        reasons.append("amount_not_positive")
    if intent.amount_xlm > policy.max_per_tx_xlm:
        reasons.append(
            f"amount {intent.amount_xlm} exceeds per-tx cap {policy.max_per_tx_xlm} XLM"
        )
    if spent_today_xlm + intent.amount_xlm > policy.max_daily_xlm:
        reasons.append(
            f"daily cap exceeded: spent {spent_today_xlm} + {intent.amount_xlm} "
            f"> {policy.max_daily_xlm} XLM"
        )
    if policy.require_memo and not intent.memo.startswith(policy.memo_prefix):
        reasons.append(f"memo must start with '{policy.memo_prefix}'")
    if len(intent.memo.encode()) > 28:  # Stellar memo_text limit
        reasons.append("memo exceeds 28 bytes (Stellar memo_text limit)")
    return reasons


# ---------------------------------------------------------------- audit log
class AuditLog:
    """Append-only JSONL log with a SHA-256 hash chain."""

    def __init__(self, path: Path):
        self.path = path

    def _last_hash(self) -> str:
        if not self.path.exists():
            return GENESIS_HASH
        last = GENESIS_HASH
        for line in self.path.read_text().splitlines():
            if line.strip():
                last = json.loads(line)["hash"]
        return last

    def append(self, record: dict) -> dict:
        prev = self._last_hash()
        body = {"prev": prev, **record}
        digest = hashlib.sha256(
            json.dumps(body, sort_keys=True).encode()
        ).hexdigest()
        entry = {**body, "hash": digest}
        with self.path.open("a") as fh:
            fh.write(json.dumps(entry, sort_keys=True) + "\n")
        return entry

    def spent_today(self, today: str) -> Decimal:
        total = Decimal("0")
        if not self.path.exists():
            return total
        for line in self.path.read_text().splitlines():
            if not line.strip():
                continue
            rec = json.loads(line)
            if rec.get("decision") == "submitted" and rec.get("date") == today:
                total += Decimal(str(rec["amount_xlm"]))
        return total

    def verify(self) -> tuple[bool, str]:
        if not self.path.exists():
            return True, "empty log"
        prev = GENESIS_HASH
        count = 0
        for i, line in enumerate(self.path.read_text().splitlines(), 1):
            if not line.strip():
                continue
            rec = json.loads(line)
            if rec.get("prev") != prev:
                return False, f"line {i}: prev-hash mismatch (entry removed/edited?)"
            body = {k: v for k, v in rec.items() if k != "hash"}
            digest = hashlib.sha256(
                json.dumps(body, sort_keys=True).encode()
            ).hexdigest()
            if digest != rec.get("hash"):
                return False, f"line {i}: hash mismatch (entry tampered)"
            prev = rec["hash"]
            count += 1
        return True, f"{count} entries, chain intact"


# ---------------------------------------------------------------- stellar io
def http_get_json(url: str) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": "orbitpay-guard/0.1"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read())


def preflight(destination: str, horizon: str = HORIZON_TESTNET) -> dict:
    """Check the destination exists on-chain before any money moves."""
    try:
        acct = http_get_json(f"{horizon}/accounts/{destination}")
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return {"exists": False, "reason": "destination account not found on-chain"}
        raise
    balances = {
        b["asset_type"]: b["balance"] for b in acct.get("balances", [])
    }
    return {"exists": True, "balances": balances, "sequence": acct.get("sequence")}


def submit_payment(secret: str, intent: Intent, horizon: str = HORIZON_TESTNET) -> dict:
    """Build, sign and submit a native XLM payment. Returns the receipt."""
    from stellar_sdk import Asset, Keypair, Server, TransactionBuilder

    server = Server(horizon)
    keypair = Keypair.from_secret(secret)
    source = server.load_account(keypair.public_key)
    tx = (
        TransactionBuilder(
            source_account=source,
            network_passphrase=NETWORK_PASSPHRASE_TESTNET,
            base_fee=100,
        )
        .append_payment_op(
            destination=intent.destination,
            asset=Asset.native(),
            amount=str(intent.amount_xlm),
        )
        .add_text_memo(intent.memo)
        .set_timeout(300)
        .build()
    )
    tx.sign(keypair)
    resp = server.submit_transaction(tx)
    return {"hash": resp["hash"], "ledger": resp["ledger"], "successful": resp["successful"]}


def verify_receipt(tx_hash: str, horizon: str = HORIZON_TESTNET) -> dict:
    tx = http_get_json(f"{horizon}/transactions/{tx_hash}")
    return {
        "hash": tx["hash"],
        "successful": tx["successful"],
        "ledger": tx["ledger"],
        "memo": tx.get("memo"),
        "created_at": tx.get("created_at"),
    }


# ---------------------------------------------------------------- cli
def load_secret(env_path: Path) -> str:
    secret = os.environ.get("ORBITPAY_SECRET", "")
    if not secret and env_path.exists():
        for line in env_path.read_text().splitlines():
            if line.startswith("ORBITPAY_SECRET="):
                secret = line.split("=", 1)[1].strip()
    if not secret:
        sys.exit("ORBITPAY_SECRET not set (env or .env); refusing to guess")
    return secret


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--policy", default="policy.json")
    parser.add_argument("--log", default="audit.jsonl")
    parser.add_argument("--env", default=".env")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_pay = sub.add_parser("pay", help="policy-check, preflight, submit, verify")
    p_pay.add_argument("destination")
    p_pay.add_argument("amount_xlm")
    p_pay.add_argument("--memo", default="")
    p_pay.add_argument("--purpose", default="")
    p_pay.add_argument("--dry-run", action="store_true",
                       help="policy + preflight only; never signs or submits")

    sub.add_parser("verify-log", help="check the audit hash chain")
    p_receipt = sub.add_parser("receipt", help="verify a tx hash on Horizon")
    p_receipt.add_argument("tx_hash")

    args = parser.parse_args(argv)
    log = AuditLog(Path(args.log))

    if args.cmd == "verify-log":
        ok, msg = log.verify()
        print(("OK " if ok else "BROKEN ") + msg)
        return 0 if ok else 1

    if args.cmd == "receipt":
        print(json.dumps(verify_receipt(args.tx_hash), indent=2))
        return 0

    # pay
    import datetime

    try:
        amount = Decimal(args.amount_xlm)
    except InvalidOperation:
        sys.exit(f"invalid amount: {args.amount_xlm!r}")
    policy = Policy.from_file(Path(args.policy))
    intent = Intent(args.destination, amount, args.memo, args.purpose)
    today = datetime.date.today().isoformat()
    spent = log.spent_today(today)
    reasons = check_policy(policy, intent, spent)
    base_record = {
        "date": today,
        "destination": intent.destination,
        "amount_xlm": str(intent.amount_xlm),
        "memo": intent.memo,
        "purpose": intent.purpose,
    }
    if reasons:
        log.append({**base_record, "decision": "denied", "reasons": reasons})
        print("DENIED by policy:")
        for r in reasons:
            print(f"  - {r}")
        return 2

    pf = preflight(intent.destination)
    if not pf["exists"]:
        log.append({**base_record, "decision": "denied",
                    "reasons": [pf["reason"]]})
        print(f"DENIED by preflight: {pf['reason']}")
        return 2
    print(f"preflight ok: destination exists, balances={pf['balances']}")

    if args.dry_run:
        log.append({**base_record, "decision": "dry_run_ok"})
        print("DRY RUN ok — policy + preflight passed, nothing submitted")
        return 0

    receipt = submit_payment(load_secret(Path(args.env)), intent)
    verified = verify_receipt(receipt["hash"])
    log.append({**base_record, "decision": "submitted",
                "tx_hash": receipt["hash"], "ledger": receipt["ledger"]})
    print(json.dumps({"submitted": receipt, "verified_on_horizon": verified},
                     indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
