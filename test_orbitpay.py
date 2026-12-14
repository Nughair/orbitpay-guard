"""Offline tests: policy engine + audit hash chain. No network, no secrets."""
import json
from decimal import Decimal
from pathlib import Path

from orbitpay import AuditLog, Intent, Policy, check_policy

DEST = "G" + "A" * 55
OTHER = "G" + "B" * 55


def policy() -> Policy:
    return Policy(allowlist={DEST}, max_per_tx_xlm=Decimal("5"),
                  max_daily_xlm=Decimal("20"))


def test_allowlisted_small_payment_passes():
    intent = Intent(DEST, Decimal("1.5"), memo="orbitpay:demo")
    assert check_policy(policy(), intent, Decimal("0")) == []


def test_unknown_destination_denied():
    intent = Intent(OTHER, Decimal("1"), memo="orbitpay:demo")
    assert "destination_not_allowlisted" in check_policy(policy(), intent, Decimal("0"))


def test_per_tx_cap_denied():
    intent = Intent(DEST, Decimal("50"), memo="orbitpay:demo")
    reasons = check_policy(policy(), intent, Decimal("0"))
    assert any("per-tx cap" in r for r in reasons)


def test_daily_cap_counts_prior_spend():
    intent = Intent(DEST, Decimal("2"), memo="orbitpay:demo")
    reasons = check_policy(policy(), intent, Decimal("19"))
    assert any("daily cap" in r for r in reasons)


def test_memo_required_and_length_capped():
    no_memo = Intent(DEST, Decimal("1"), memo="hello")
    assert any("memo must start" in r
               for r in check_policy(policy(), no_memo, Decimal("0")))
    long_memo = Intent(DEST, Decimal("1"), memo="orbitpay:" + "x" * 30)
    assert any("28 bytes" in r
               for r in check_policy(policy(), long_memo, Decimal("0")))


def test_audit_chain_detects_tampering(tmp_path: Path):
    log = AuditLog(tmp_path / "audit.jsonl")
    log.append({"date": "2026-12-15", "decision": "submitted",
                "amount_xlm": "1.5", "tx_hash": "abc"})
    log.append({"date": "2026-12-15", "decision": "denied",
                "amount_xlm": "50", "reasons": ["per-tx cap"]})
    ok, msg = log.verify()
    assert ok, msg
    assert log.spent_today("2026-12-15") == Decimal("1.5")

    lines = (tmp_path / "audit.jsonl").read_text().splitlines()
    rec = json.loads(lines[0])
    rec["amount_xlm"] = "999"  # quietly rewrite history
    lines[0] = json.dumps(rec, sort_keys=True)
    (tmp_path / "audit.jsonl").write_text("\n".join(lines) + "\n")
    ok, msg = log.verify()
    assert not ok and "tampered" in msg
