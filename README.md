# Decision Receipt — live demo & open reference core

**NeuraViz AI Challenge 2026–27 · Stage 4 (final) submission · Jinwoo Ok**

A plain-language, tamper-evident receipt for every high-impact AI decision.

- **Live demo (no install):** https://is.gd/decisionreceipt2026 → renders `single.html` from this repo via htmlpreview.github.io
  - full URL: `https://htmlpreview.github.io/?https://raw.githubusercontent.com/wlsdnn1212-eng/decision-receipt-demo/main/single.html`
  - or clone the repo and open `single.html` directly in any browser (fully self-contained, no server)
- **Demo video (64 s):** https://drive.google.com/file/d/1lWB1WlDl4ArcW5CEluS0MMqz5M-3JQn8/view?usp=sharing
- **Report / deck / verification spec:** `docs/` — `Decision_Receipt_Stage4_Final_Report.pdf` (14 pp) · `Decision_Receipt_Stage4_Pitch_Deck.pdf` (12 slides) · `Decision_Receipt_Verification_Spec.pdf` (6 pp) · `Decision_Receipt_Demo_64s.mp4`
- **Reference implementation (MIT):** `reference/` — the same canonical-JSON + SHA-256 rule as the browser demo, in ~550 lines of dependency-free Python.

Everything on the demo page runs in the browser (Web Crypto API). No backend, no sign-up, no tracking.
Every scenario is a **Synthetic Demo Scenario** — generated numbers only. No real bank, hospital,
government body, employer or person is involved.

---

## What you can do on the demo page

1. **Issue a Decision Receipt** — pick an institution type (bank credit · healthcare triage · municipal
   welfare screening · small-business HR shortlist), move the inputs, and get a receipt with
   ranked plain-language factors, thresholds, a counterfactual, human-review status, an appeal
   reference, the policy hash and a SHA-256 receipt hash. Each new receipt is chained to the
   previous one (`chain.prev_hash`).
2. **Tamper Verification Inspector** — edit the receipt JSON. Every keystroke re-computes the
   hash: one changed character flips `VERIFIED ✓` to `TAMPERED ✗`, shows the two hashes with the
   first differing byte highlighted, and lists what changed.
3. **Small-Organization Adoption calculator** — monthly cost for an NGO, clinic, MFI branch,
   municipal ward or small business under self-hosted (MIT, ₹0) or managed tiers; free up to
   10,000 decisions/month (25,000 free receipts + 6 months free); 5-minute onboarding commands
   that really work against this repo.

## Repository layout

```
index.html, styles.css, app.js      the static demo (any static host)
single.html                         self-contained single-file build (inline CSS + JS) for preview / offline use
reference/decision_receipt.py       scenario scorer + receipt builder + canonical JSON + SHA-256
reference/verify_receipt.py         offline verifier (single file, chain, ledger)
bench/benchmark.py                  measured benchmark (latency, size, tamper, chain)
bench/results.json                  the measured numbers used in the report/deck
samples/                            4 sample receipts + a 5-receipt sample chain
docs/                               Stage 4 report, pitch deck, verification spec (PDF)
```

## Verify a receipt yourself

```bash
git clone https://github.com/wlsdnn1212-eng/decision-receipt-demo.git
cd decision-receipt-demo

python reference/verify_receipt.py samples/sample_bank_credit.json
python reference/verify_receipt.py --ledger samples/sample_chain_5.json

# tamper with one character and watch it fail
sed 's/Not approved/Not approvee/' samples/sample_bank_credit.json > /tmp/t.json
python reference/verify_receipt.py /tmp/t.json   # → TAMPERED, exit code 1
```

Issue your own synthetic receipt:

```bash
python reference/decision_receipt.py --scenario bank_credit \
    --income 28000 --repayment 14 --utilisation 72 --employment gig --loan 150000 \
    --out my_receipt.json
python reference/verify_receipt.py my_receipt.json
```

## The hash rule (schema v1.0)

```
canonical_json(obj) = JSON with keys sorted, no whitespace, UTF-8, integers only
hash                = SHA-256( UTF-8( canonical_json(receipt without "hash") ) )
chain.prev_hash     = previous receipt's hash, or "GENESIS" for seq 1
```

The browser (`app.js`, Web Crypto) and Python (`reference/decision_receipt.py`, hashlib) produce
the same bytes, so a receipt issued in one place verifies in the other.

## Measured benchmark (this run)

Run `python bench/benchmark.py --n 20000 --tamper 2000 --out bench/results.json` on your own
machine; the numbers below are from the run recorded in `bench/results.json`.

| Metric | Result |
|---|---|
| Issue latency (build + canonical JSON + SHA-256) | p50 0.070 ms · p95 0.151 ms · p99 0.201 ms |
| Verify latency (canonical JSON + SHA-256 + compare) | p50 0.019 ms · p95 0.022 ms · p99 0.023 ms (~50,000/s) |
| Receipt size (canonical JSON / gzip) | p50 2,827 B / 1,370 B |
| Single-character tamper detection | 2,000 / 2,000 (100%) |
| Outcome tamper detection | 2,000 / 2,000 (100%) |
| Hash chain | 20,000 receipts built in 1.32 s, verified in 0.40 s |

## License

MIT — see `LICENSE`.
