# OrbitPay Guard

**A payment firewall for AI agents on Stellar.** An agent that can pay must
not be able to overpay. OrbitPay Guard sits between an agent's payment
intent and the Stellar network and enforces the owner's spending policy in
code — not in a prompt the agent (or a prompt injection) can talk its way
around.

Built for **Stellar Hacks: Full Orbit**. Runs on Stellar **testnet**;
no mainnet funds are touched.

## For judges: verify in 2 minutes (no secret needed)

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt pytest
.venv/bin/python -m pytest -q        # 20 offline tests
.venv/bin/python orbitpay.py verify-log
.venv/bin/python orbitpay.py receipt 837f6a6c4adfd8b7f8912d64da3754895862f644726f10e40a1433211ee51804
python3 examples/agent_guard_demo.py # offline: allowed vs blocked intents
```

Full captured run (denied over-cap attempt, dry-run, live receipt):
[DEMO.md](DEMO.md).

## How to run

One command, no install, no secret, no network — the offline demo of an
agent's intents being allowed/blocked by policy (Python 3.10+ stdlib only):

```bash
python3 examples/agent_guard_demo.py
```

For the full tool: `python3 -m venv .venv && .venv/bin/pip install -r
requirements.txt pytest`, then `.venv/bin/python -m pytest -q` (20 tests).
Environment variables: `ORBITPAY_SECRET` — the agent account's testnet
secret, needed **only** for a real `pay` submit; `setup_testnet.py`
writes it to a local gitignored `.env` (mode 600) instead. Judges need
neither: tests, `check`, `verify-log` and `receipt` run secret-free.

## The problem

Giving an AI agent a wallet today means trusting its prompt, its tools,
and every piece of content it reads. One injection or one buggy loop and
the agent can drain the account to an attacker's address, pay 100× the
intended amount, or spend with no traceable record. Owners need the same
thing corporate cards have: hard limits, an approved-payee list, and an
audit trail — enforced *outside* the agent.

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
   Stellar's 28-byte memo limit, valid account-id checksum (StrKey CRC16), finite amount,
   max 7 decimal places (one stroop). Any violation = denied, with reasons.
2. **Fail-closed audit gate**: before any payment decision, the audit
   chain is verified. A broken chain means spent-today cannot be trusted,
   so the tool refuses to pay at all (exit 3).
3. **Preflight**: the destination account must exist on-chain (Horizon
   lookup) before anything is signed.
4. **Submit**: native XLM payment built and signed with the official
   Stellar Python SDK, then verified back from Horizon by tx hash.
   Submit/network failures are recorded in the audit log too — evidence
   never silently vanishes.
5. **Audit log**: every decision — denied, dry-run, submitted, failed —
   is appended to `audit.jsonl`, each record carrying the SHA-256 of the
   previous one. Edit or delete a line and `verify-log` catches it.

Exit codes: `0` ok · `2` denied by policy/preflight · `3` operational
failure (broken audit chain, Horizon unreachable, submit failed).

Secrets live only in `.env` (mode 600, gitignored), are read at submit
time, and are never printed or written to the log. `setup_testnet.py`
refuses to overwrite an existing `.env` without `--force`.

## Quick start (your own testnet accounts)

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt pytest
.venv/bin/python setup_testnet.py        # 2 testnet accounts + policy.json
MERCHANT=$(python3 -c "import json;print(json.load(open('accounts.json'))['merchant_public_key'])")

# over the cap -> denied by policy, logged, nothing signed
.venv/bin/python orbitpay.py pay "$MERCHANT" 50 --memo "orbitpay:demo"

# offline policy gate for agents (no network, no log write)
.venv/bin/python orbitpay.py check "$MERCHANT" 1.5 --memo "orbitpay:demo"

# policy + preflight only
.venv/bin/python orbitpay.py pay "$MERCHANT" 1.5 --memo "orbitpay:demo" --dry-run

# real testnet payment, verified on Horizon
.venv/bin/python orbitpay.py pay "$MERCHANT" 1.5 --memo "orbitpay:demo" --purpose "pay-per-call demo"

.venv/bin/python orbitpay.py verify-log  # audit hash chain intact?
.venv/bin/python -m pytest -q            # 20 offline tests
```

## Proof it runs (Stellar testnet, 14 Dec 2026)

- Agent account: `GDE4IGKYJHXSHWAHXTK4FPWMK7DAVHGKKND6HOEJBWQ4LMLY4R3K7KCF`
- Merchant account: `GARMEOTHSSNZ7EH6SXBDJ6D6YZNYOARH5V3NSUHLABEY2E3Q27O7HO7K`
- Submitted payment: tx
  `837f6a6c4adfd8b7f8912d64da3754895862f644726f10e40a1433211ee51804`,
  ledger 6249359, memo `orbitpay:demo`, `successful: true` on Horizon
  testnet (merchant balance 10001.5 XLM = Friendbot 10000 + this 1.5).
- The same run denied a 50 XLM attempt (per-tx cap 5, daily cap 20) and
  logged all decisions in the shipped hash-chained `audit.jsonl`.

## Who it's for

Anyone giving an AI agent a wallet: pay-per-call API agents, autonomous
buyers, tipping/escrow bots. The owner sets caps and an allowlist once;
the agent can then pay freely *inside* those rails, and every attempt —
including the ones that were blocked — leaves tamper-evident evidence.

## Repo layout

| File | What |
|---|---|
| `orbitpay.py` | Policy engine, audit log, Horizon I/O, CLI (`pay`/`check`/`verify-log`/`receipt`) |
| `test_orbitpay.py` | 20 offline tests: policy, caps, tamper/deletion detection, CLI exit codes |
| `setup_testnet.py` | Creates + funds throwaway testnet accounts (secret → `.env` only) |
| `examples/agent_guard_demo.py` | Offline agent-integration demo |
| `DEMO.md` | Captured live testnet run |
| `policy.json` / `accounts.json` / `audit.jsonl` | Demo policy, public accounts, evidence log |

## Honest limitations & roadmap

- Native XLM only (no issued assets yet); testnet only.
- Policy is a local file, not an on-chain rule: a fully compromised host
  could bypass it. The natural next step is enforcing the same policy in
  a Soroban smart-account contract so even a compromised agent host
  cannot overpay — the policy model and audit format here are designed to
  carry over unchanged.
- Daily cap resets by local calendar date from the audit log.
- One agent account / one policy file; multi-agent policies are future work.

MIT licensed — see [LICENSE](LICENSE).
