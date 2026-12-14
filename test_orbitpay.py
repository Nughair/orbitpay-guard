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


# ------------------------------------------------------------ hardening
def test_exact_caps_pass():
    intent = Intent(DEST, Decimal("5"), memo="orbitpay:demo")
    assert check_policy(policy(), intent, Decimal("15")) == []


def test_non_finite_and_sub_stroop_amounts_denied():
    for bad in ("NaN", "Infinity", "-Infinity"):
        reasons = check_policy(policy(), Intent(DEST, Decimal(bad),
                                                memo="orbitpay:x"),
                               Decimal("0"))
        assert "amount_not_finite" in reasons
    tiny = Intent(DEST, Decimal("0.00000001"), memo="orbitpay:x")
    assert any("stroop" in r
               for r in check_policy(policy(), tiny, Decimal("0")))
    one_stroop = Intent(DEST, Decimal("0.0000001"), memo="orbitpay:x")
    assert check_policy(policy(), one_stroop, Decimal("0")) == []


def test_zero_negative_and_bad_destination_denied():
    for amt in ("0", "-1"):
        reasons = check_policy(policy(), Intent(DEST, Decimal(amt),
                                                memo="orbitpay:x"),
                               Decimal("0"))
        assert "amount_not_positive" in reasons
    reasons = check_policy(policy(), Intent("not-an-account", Decimal("1"),
                                            memo="orbitpay:x"), Decimal("0"))
    assert "destination_invalid_format" in reasons


def test_memo_exactly_28_bytes_passes():
    intent = Intent(DEST, Decimal("1"), memo="orbitpay:" + "x" * 19)
    assert len(intent.memo.encode()) == 28
    assert check_policy(policy(), intent, Decimal("0")) == []


def test_audit_deletion_and_corruption_detected(tmp_path: Path):
    log = AuditLog(tmp_path / "audit.jsonl")
    for i in range(3):
        log.append({"date": "2026-12-15", "decision": "denied",
                    "amount_xlm": str(i)})
    lines = (tmp_path / "audit.jsonl").read_text().splitlines()
    (tmp_path / "audit.jsonl").write_text("\n".join([lines[0], lines[2]]) + "\n")
    ok, msg = log.verify()
    assert not ok and "prev-hash" in msg
    (tmp_path / "audit.jsonl").write_text(lines[0] + "\nnot json\n")
    ok, msg = log.verify()
    assert not ok and "not valid JSON" in msg


def test_spent_today_counts_only_submitted_same_day(tmp_path: Path):
    log = AuditLog(tmp_path / "audit.jsonl")
    log.append({"date": "2026-12-15", "decision": "submitted",
                "amount_xlm": "2"})
    log.append({"date": "2026-12-15", "decision": "denied",
                "amount_xlm": "50"})
    log.append({"date": "2026-12-15", "decision": "dry_run_ok",
                "amount_xlm": "3"})
    log.append({"date": "2026-12-14", "decision": "submitted",
                "amount_xlm": "7"})
    assert log.spent_today("2026-12-15") == Decimal("2")


def test_policy_file_validation(tmp_path: Path):
    import pytest
    bad = tmp_path / "policy.json"
    bad.write_text(json.dumps({"allowlist": ["nope"],
                               "max_per_tx_xlm": "5",
                               "max_daily_xlm": "20"}))
    with pytest.raises(ValueError, match="invalid Stellar"):
        Policy.from_file(bad)
    bad.write_text(json.dumps({"allowlist": [DEST],
                               "max_per_tx_xlm": "-5",
                               "max_daily_xlm": "20"}))
    with pytest.raises(ValueError, match="positive"):
        Policy.from_file(bad)


def _cli_files(tmp_path: Path):
    (tmp_path / "policy.json").write_text(json.dumps({
        "allowlist": [DEST], "max_per_tx_xlm": "5", "max_daily_xlm": "20",
        "require_memo": True, "memo_prefix": "orbitpay:"}))
    return ["--policy", str(tmp_path / "policy.json"),
            "--log", str(tmp_path / "audit.jsonl")]


def test_cli_check_and_denied_pay_exit_codes(tmp_path: Path):
    from orbitpay import main
    base = _cli_files(tmp_path)
    assert main(base + ["check", DEST, "1", "--memo", "orbitpay:x"]) == 0
    assert main(base + ["check", DEST, "50", "--memo", "orbitpay:x"]) == 2
    assert not (tmp_path / "audit.jsonl").exists()  # check writes nothing
    assert main(base + ["pay", DEST, "50", "--memo", "orbitpay:x"]) == 2
    rec = json.loads((tmp_path / "audit.jsonl").read_text())
    assert rec["decision"] == "denied" and rec["reasons"]


def test_cli_refuses_to_pay_on_broken_audit_chain(tmp_path: Path):
    from orbitpay import main
    base = _cli_files(tmp_path)
    assert main(base + ["pay", DEST, "50", "--memo", "orbitpay:x"]) == 2
    lines = (tmp_path / "audit.jsonl").read_text().splitlines()
    rec = json.loads(lines[0]); rec["amount_xlm"] = "1"
    (tmp_path / "audit.jsonl").write_text(json.dumps(rec) + "\n")
    # Even a policy-denied payment must not be decided on a broken chain.
    assert main(base + ["pay", DEST, "50", "--memo", "orbitpay:x"]) == 3


def test_setup_refuses_to_overwrite_secret(tmp_path: Path):
    import pytest
    from setup_testnet import ensure_fresh
    env = tmp_path / ".env"; env.write_text("x")
    with pytest.raises(SystemExit):
        ensure_fresh(env, force=False)
    ensure_fresh(env, force=True)  # explicit redo is allowed
    ensure_fresh(tmp_path / "missing.env", force=False)
