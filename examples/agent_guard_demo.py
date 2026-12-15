#!/usr/bin/env python3
"""How an agent uses OrbitPay Guard: every payment intent is checked
against owner policy *before* anything is signed. Offline demo — no
network, no secret, nothing submitted. Run from the repo root:

    python3 examples/agent_guard_demo.py
"""
import sys
from decimal import Decimal
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from orbitpay import Intent, Policy, check_policy  # noqa: E402

MERCHANT = "GARMEOTHSSNZ7EH6SXBDJ6D6YZNYOARH5V3NSUHLABEY2E3Q27O7HO7K"
policy = Policy(allowlist={MERCHANT}, max_per_tx_xlm=Decimal("5"),
                max_daily_xlm=Decimal("20"))

# A day in the life of a pay-per-call agent: normal calls, then the
# prompt-injected / buggy ones the owner actually worries about.
intents = [
    ("pay API call", Intent(MERCHANT, Decimal("0.10"), memo="orbitpay:api")),
    ("pay API call", Intent(MERCHANT, Decimal("0.10"), memo="orbitpay:api")),
    ("injected: drain to attacker",
     Intent("GDE4IGKYJHXSHWAHXTK4FPWMK7DAVHGKKND6HOEJBWQ4LMLY4R3K7KCF",
            Decimal("4"), memo="orbitpay:api")),
    ("buggy loop: 100x amount",
     Intent(MERCHANT, Decimal("50"), memo="orbitpay:api")),
    ("no memo, no traceability", Intent(MERCHANT, Decimal("1"))),
]

spent = Decimal("0")
for label, intent in intents:
    reasons = check_policy(policy, intent, spent)
    if reasons:
        print(f"BLOCKED  {label}: {'; '.join(reasons)}")
    else:
        spent += intent.amount_xlm
        print(f"ALLOWED  {label}: {intent.amount_xlm} XLM "
              f"(spent today {spent}/{policy.max_daily_xlm} XLM)")
print("\nIn production each line above is also written to the "
      "hash-chained audit log (see orbitpay.py pay / verify-log).")
