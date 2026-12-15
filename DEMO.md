# OrbitPay Guard — 2-minute demo (real output, Stellar testnet)

Everything below was run live against Stellar testnet Horizon; no output
is mocked. The merchant balance in the preflight line (`10001.5000000`)
is Friendbot's 10,000 testnet XLM plus the 1.5 XLM payment this tool
submitted earlier (tx in the receipt step).

```console
$ python orbitpay.py pay $MERCHANT 50 --memo "orbitpay:demo"   # over cap
DENIED by policy:
  - amount 50 exceeds per-tx cap 5 XLM
  - daily cap exceeded: spent 0 + 50 > 20 XLM
[exit 2]

$ python orbitpay.py check $MERCHANT 1.5 --memo "orbitpay:demo"  # offline
WOULD PASS policy (spent today 0 XLM, daily cap 20 XLM)
[exit 0]

$ python orbitpay.py pay $MERCHANT 1.5 --memo "orbitpay:demo" --dry-run
preflight ok: destination exists, balances={'native': '10001.5000000'}
DRY RUN ok — policy + preflight passed, nothing submitted
[exit 0]

$ python orbitpay.py receipt 837f6a6c4adfd8b7f8912d64da3754895862f644726f10e40a1433211ee51804
{
  "hash": "837f6a6c4adfd8b7f8912d64da3754895862f644726f10e40a1433211ee51804",
  "successful": true,
  "ledger": 6249359,
  "memo": "orbitpay:demo",
  "created_at": "2026-12-14T17:47:28Z"
}
[exit 0]

$ python orbitpay.py verify-log
OK 3 entries, chain intact
[exit 0]
```

What each step proves:

1. **Over-cap intent is denied in code** (exit 2), with reasons, and the
   denial itself is written to the audit log — nothing is signed.
2. **`check`** is the offline policy gate an agent calls before acting.
3. **Dry-run** adds a Horizon preflight (destination exists on-chain)
   without signing or submitting.
4. **`receipt`** verifies the real submitted payment back from Horizon:
   successful, ledger 6249359, memo `orbitpay:demo`.
5. **`verify-log`** proves the SHA-256 hash chain over every decision in
   the shipped `audit.jsonl` (3 entries from the 14 Dec run: the denied
   50 XLM attempt, the dry-run, and the submitted 1.5 XLM payment) has
   not been edited or truncated. Spent-today in `check` is by local calendar date: it
   counts the 1.5 XLM on 14 Dec itself and resets the next day.

Offline agent-integration demo (no network, no secret):

```bash
python3 examples/agent_guard_demo.py
```
