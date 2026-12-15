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
import base64
import hashlib
import json
import os
import re
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from pathlib import Path

HORIZON_TESTNET = "https://horizon-testnet.stellar.org"
FRIENDBOT = "https://friendbot.stellar.org"
NETWORK_PASSPHRASE_TESTNET = "Test SDF Network ; September 2015"
GENESIS_HASH = "0" * 64
# Stellar account ids are 56-char base32 StrKeys starting with G.
DESTINATION_RE = re.compile(r"^G[A-Z2-7]{55}$")
STROOP_DECIMALS = 7  # smallest XLM unit is 0.0000001


def _crc16_xmodem(data: bytes) -> int:
    crc = 0
    for byte in data:
        crc ^= byte << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc


def is_valid_account_id(address: str) -> bool:
    """Full Stellar StrKey check: format, version byte and CRC16 checksum.

    A regex alone accepts typo'd addresses (e.g. G + 55 A's); the checksum
    is what makes an address actually payable, so policy requires it.
    """
    if not DESTINATION_RE.match(address):
        return False
    try:
        raw = base64.b32decode(address)
    except Exception:
        return False
    if len(raw) != 35 or raw[0] != 0x30:  # 0x30 = ed25519 public key version
        return False
    return _crc16_xmodem(raw[:-2]) == int.from_bytes(raw[-2:], "little")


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
        try:
            data = json.loads(path.read_text())
        except (OSError, json.JSONDecodeError) as exc:
            raise ValueError(f"cannot read policy {path}: {exc}") from exc
        try:
            policy = cls(
                allowlist=set(data.get("allowlist", [])),
                max_per_tx_xlm=Decimal(str(data.get("max_per_tx_xlm", "5"))),
                max_daily_xlm=Decimal(str(data.get("max_daily_xlm", "20"))),
                require_memo=bool(data.get("require_memo", True)),
                memo_prefix=str(data.get("memo_prefix", "orbitpay:")),
            )
        except InvalidOperation as exc:
            raise ValueError(f"policy caps must be numbers: {exc}") from exc
        for name, cap in (("max_per_tx_xlm", policy.max_per_tx_xlm),
                          ("max_daily_xlm", policy.max_daily_xlm)):
            if not cap.is_finite() or cap <= 0:
                raise ValueError(f"policy {name} must be a positive number, got {cap}")
        bad = [a for a in policy.allowlist if not is_valid_account_id(a)]
        if bad:
            raise ValueError(f"policy allowlist has invalid Stellar account id(s): {bad}")
        return policy


@dataclass
class Intent:
    destination: str
    amount_xlm: Decimal
    memo: str = ""
    purpose: str = ""


def check_policy(policy: Policy, intent: Intent, spent_today_xlm: Decimal) -> list[str]:
    """Return a list of denial reasons; empty means the intent may proceed."""
    reasons: list[str] = []
    if not is_valid_account_id(intent.destination):
        reasons.append("destination_invalid_format")
    elif intent.destination not in policy.allowlist:
        reasons.append("destination_not_allowlisted")
    if not intent.amount_xlm.is_finite():
        # NaN/Infinity must never reach a comparison or the network.
        reasons.append("amount_not_finite")
        return reasons
    if intent.amount_xlm <= 0:
        reasons.append("amount_not_positive")
    # By value, not by spelling: 1.50000000 is exactly 1.5 XLM and valid;
    # 0.00000001 is below one stroop and can never settle on Stellar.
    if intent.amount_xlm.scaleb(STROOP_DECIMALS) != intent.amount_xlm.scaleb(
            STROOP_DECIMALS).to_integral_value():
        reasons.append("amount_below_one_stroop (max 7 decimal places)")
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
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                return False, f"line {i}: not valid JSON (entry corrupted?)"
            if not isinstance(rec, dict) or "hash" not in rec:
                return False, f"line {i}: missing hash (entry corrupted?)"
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
        raise RuntimeError("ORBITPAY_SECRET not set (env or .env); refusing to guess")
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

    p_check = sub.add_parser(
        "check", help="offline policy check only (no network, no log write)")
    p_check.add_argument("destination")
    p_check.add_argument("amount_xlm")
    p_check.add_argument("--memo", default="")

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
        try:
            print(json.dumps(verify_receipt(args.tx_hash), indent=2))
        except Exception as exc:
            print(f"RECEIPT CHECK FAILED ({type(exc).__name__}: {exc})")
            return 3
        return 0

    # pay / check
    import datetime

    try:
        amount = Decimal(args.amount_xlm)
    except InvalidOperation:
        sys.exit(f"invalid amount: {args.amount_xlm!r}")
    try:
        policy = Policy.from_file(Path(args.policy))
    except ValueError as exc:
        sys.exit(str(exc))
    intent = Intent(args.destination, amount, args.memo,
                    getattr(args, "purpose", ""))
    today = datetime.date.today().isoformat()
    # Fail closed: a broken audit chain means spent-today cannot be
    # trusted, so no payment decision is made on top of it.
    chain_ok, chain_msg = log.verify()
    if not chain_ok:
        print(f"REFUSING: audit log broken ({chain_msg}); "
              "investigate before paying")
        return 3
    spent = log.spent_today(today)
    reasons = check_policy(policy, intent, spent)
    if args.cmd == "check":
        if reasons:
            print("WOULD BE DENIED by policy:")
            for r in reasons:
                print(f"  - {r}")
            return 2
        print(f"WOULD PASS policy (spent today {spent} XLM, "
              f"daily cap {policy.max_daily_xlm} XLM)")
        return 0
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

    try:
        pf = preflight(intent.destination)
    except (urllib.error.URLError, TimeoutError) as exc:
        log.append({**base_record, "decision": "denied",
                    "reasons": [f"preflight_unreachable: {exc}"]})
        print(f"DENIED: Horizon preflight unreachable ({exc}); "
              "nothing signed")
        return 3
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

    try:
        receipt = submit_payment(load_secret(Path(args.env)), intent)
    except Exception as exc:  # SDK/network error: log it, never traceback
        log.append({**base_record, "decision": "submit_failed",
                    "reasons": [f"{type(exc).__name__}: {exc}",
                                "outcome unknown if the network accepted "
                                "the tx; check Horizon before retrying"]})
        print(f"SUBMIT FAILED ({type(exc).__name__}: {exc}); "
              "failure recorded in audit log")
        return 3
    try:
        verified = verify_receipt(receipt["hash"])
    except Exception as exc:
        # The payment already settled; losing its audit record would
        # undercount the daily cap. Log it as submitted, flag the
        # unverified receipt, and surface the operational failure.
        log.append({**base_record, "decision": "submitted",
                    "tx_hash": receipt["hash"], "ledger": receipt["ledger"],
                    "verification_error": f"{type(exc).__name__}: {exc}"})
        print(f"SUBMITTED tx {receipt['hash']} but Horizon verification "
              f"failed ({exc}); recorded in audit log, check before retrying")
        return 3
    log.append({**base_record, "decision": "submitted",
                "tx_hash": receipt["hash"], "ledger": receipt["ledger"]})
    print(json.dumps({"submitted": receipt, "verified_on_horizon": verified},
                     indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
