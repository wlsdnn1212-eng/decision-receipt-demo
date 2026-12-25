#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
verify_receipt.py - offline verifier for Decision Receipt v1.0 (MIT).

Usage:
  python reference/verify_receipt.py receipt.json
  python reference/verify_receipt.py a.json b.json c.json        # checks a chain in order
  python reference/verify_receipt.py --ledger ledger.json        # ledger = JSON array of receipts

Exit code 0 when every receipt verifies, 1 otherwise.
"""
from __future__ import annotations

import argparse
import json
import sys
from typing import Any, Dict, List

try:  # works both as a package module and as a bare script
    from decision_receipt import GENESIS, SCHEMA, canonical_json, receipt_hash
except ImportError:  # pragma: no cover
    from .decision_receipt import GENESIS, SCHEMA, canonical_json, receipt_hash


def check_one(receipt: Dict[str, Any], prev: Dict[str, Any] | None = None) -> Dict[str, Any]:
    schema_ok = receipt.get("schema") == SCHEMA
    recorded = receipt.get("hash") if isinstance(receipt.get("hash"), str) else ""
    computed = receipt_hash(receipt)
    hash_ok = bool(recorded) and recorded == computed
    chain = receipt.get("chain") or {}
    seq = chain.get("seq")
    prev_hash = chain.get("prev_hash")
    if prev is None:
        chain_ok = (seq == 1 and prev_hash == GENESIS)
        chain_why = "genesis (seq 1)" if chain_ok else "expected seq 1 + prev_hash GENESIS"
    else:
        pseq = (prev.get("chain") or {}).get("seq")
        # compare with the PREVIOUS receipt's *recomputed* hash: if an earlier receipt was
        # altered, every later link fails as well.
        chain_ok = (seq == (pseq + 1 if isinstance(pseq, int) else None)) and prev_hash == receipt_hash(prev)
        chain_why = "links to previous receipt hash" if chain_ok else "prev_hash or seq does not match the previous receipt"
    return {"schema_ok": schema_ok, "hash_ok": hash_ok, "chain_ok": chain_ok, "chain_why": chain_why,
            "recorded": recorded, "computed": computed, "ok": bool(schema_ok and hash_ok and chain_ok)}


def report(receipt: Dict[str, Any], res: Dict[str, Any], index: int | None = None) -> None:
    rid = receipt.get("receipt_id", "(no receipt_id)")
    head = "[%d] " % index if index is not None else ""
    verdict = "VERIFIED" if res["ok"] else "TAMPERED"
    print("%s%s  %s" % (head, rid, verdict))
    print("   schema          : %s" % ("OK  decision-receipt/1.0" if res["schema_ok"] else "BAD (%r)" % receipt.get("schema")))
    print("   recorded hash   : %s" % (res["recorded"] or "(missing)"))
    print("   recomputed hash : %s" % res["computed"])
    print("   hash match      : %s" % ("OK" if res["hash_ok"] else "MISMATCH - content was altered after issue"))
    print("   chain link      : %s (%s)" % ("OK" if res["chain_ok"] else "BROKEN", res["chain_why"]))
    dec = receipt.get("decision") or {}
    if isinstance(dec, dict) and dec.get("outcome"):
        print("   outcome         : %s - %s" % (dec.get("outcome"), dec.get("label", "")))
    print()


def main(argv: List[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Verify Decision Receipt JSON files offline (SHA-256 + hash chain).")
    ap.add_argument("files", nargs="*", help="receipt JSON files, in chain order")
    ap.add_argument("--ledger", help="a JSON array (or JSONL) of receipts forming a chain")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    args = ap.parse_args(argv)

    receipts: List[Dict[str, Any]] = []
    if args.ledger:
        with open(args.ledger, "r", encoding="utf-8") as fh:
            text = fh.read().strip()
        if text.startswith("["):
            receipts = json.loads(text)
        else:
            receipts = [json.loads(line) for line in text.splitlines() if line.strip()]
    for path in args.files:
        with open(path, "r", encoding="utf-8") as fh:
            receipts.append(json.load(fh))

    if not receipts:
        ap.error("no receipt given (pass files or --ledger)")

    results = []
    prev: Dict[str, Any] | None = None
    for i, rec in enumerate(receipts, start=1):
        res = check_one(rec, prev)
        results.append({"receipt_id": rec.get("receipt_id"), **res})
        prev = rec
    all_ok = all(r["ok"] for r in results)

    if args.json:
        print(json.dumps({"ok": all_ok, "count": len(results), "results": results}, indent=2))
    else:
        for i, (rec, res) in enumerate(zip(receipts, results), start=1):
            report(rec, res, i if len(receipts) > 1 else None)
        print("RESULT: %s  (%d receipt%s checked)" % ("VERIFIED - all hashes and chain links match" if all_ok else "FAILED - at least one receipt is tampered or out of chain",
                                                    len(results), "" if len(results) == 1 else "s"))
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
