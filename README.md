# OrbitPay Guard

**A payment firewall for AI agents on Stellar.** An agent that can pay must
not be able to overpay. OrbitPay Guard sits between an agent's payment
intent and the Stellar network and enforces spending policy in code —
not in a prompt the agent can talk its way around.

Built for **Stellar Hacks: Full Orbit** (agent payments track theme).
Runs on Stellar **testnet**; no mainnet funds are touched.

## How it works

```
intent ─▶ policy check ─▶ Horizon preflight ─▶ build+sign ─▶ submit
              │                  │                              │
              └─ denied ─────────┴──▶ hash-chained audit log ◀──┘
                                          │
                                   verify receipt on Horizon
```

1. **Policy check** (`policy.json`): destination allowlist, per-transaction
   cap, daily cap (counted from the audit log), mandatory memo prefix,
   Stellar's 28-byte memo limit. Any violation = denied, with reasons.
2. **Preflight**: the destination account must exist on-chain (Horizon
   lookup) before anything is signed.
3. **Submit**: native XLM payment built and signed with the official
   Stellar Python SDK, then verified back from Horizon by tx hash.
4. **Audit log**: every decision — denied, dry-run, submitted — is
   appended to `audit.jsonl`, each record carrying the SHA-256 of the
   previous one. Edit or delete a line and `verify-log` catches it.
   This is the evidence trail a human owner (or an auditor) actually needs
   when an autonomous agent moves money.

Secrets live only in `.env` (mode 600, gitignored), are read at submit
time, and are never printed or written to the log.

## Quick start

```bash
python3 -m venv .venv && .venv/bin/pip install stellar-sdk pytest
.venv/bin/python setup_testnet.py        # 2 testnet accounts + policy.json
MERCHANT=$(python3 -c "import json;print(json.load(open('accounts.json'))['merchant_public_key'])")

# over the cap -> denied by policy, logged, nothing signed
.venv/bin/python orbitpay.py pay "$MERCHANT" 50 --memo "orbitpay:demo"

# policy + preflight only
.venv/bin/python orbitpay.py pay "$MERCHANT" 1.5 --memo "orbitpay:demo" --dry-run

# real testnet payment, verified on Horizon
.venv/bin/python orbitpay.py pay "$MERCHANT" 1.5 --memo "orbitpay:demo" --purpose "pay-per-call demo"

.venv/bin/python orbitpay.py verify-log  # audit hash chain intact?
.venv/bin/python -m pytest -q            # 6 offline tests
```

## Proof it runs (Stellar testnet, 14 Dec 2026)

- Agent account: `GDE4IGKYJHXSHWAHXTK4FPWMK7DAVHGKKND6HOEJBWQ4LMLY4R3K7KCF`
- Merchant account: `GARMEOTHSSNZ7EH6SXBDJ6D6YZNYOARH5V3NSUHLABEY2E3Q27O7HO7K`
- Submitted payment: tx
  `837f6a6c4adfd8b7f8912d64da3754895862f644726f10e40a1433211ee51804`,
  ledger 6249359, memo `orbitpay:demo`, `successful: true` on Horizon
  testnet — verify with
  `python orbitpay.py receipt 837f6a6c4adfd8b7f8912d64da3754895862f644726f10e40a1433211ee51804`
- The same run denied a 50 XLM attempt (per-tx cap 5, daily cap 20) and
  logged all three decisions in a hash-chained `audit.jsonl`.

## Who it's for

Anyone giving an AI agent a wallet: pay-per-call API agents, autonomous
buyers, tipping/escrow bots. The owner sets caps and an allowlist once;
the agent can then pay freely *inside* those rails, and every attempt —
including the ones that were blocked — leaves tamper-evident evidence.

## Honest limitations

- Native XLM only (no issued assets / Soroban contract yet); testnet only.
- Policy is a local file, not an on-chain smart-account rule — the
  natural next step is enforcing the same policy in a Soroban contract
  so even a compromised agent host cannot bypass it.
- Daily cap resets by local calendar date from the audit log.
