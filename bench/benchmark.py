#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
bench/benchmark.py - measured benchmark for the Decision Receipt reference implementation.

Everything printed here is measured on THIS machine at run time; no numbers are
assumed. Run:

    python bench/benchmark.py --n 20000 --tamper 2000 --out bench/results.json

What is measured
  1. Issue latency      - build receipt object + canonical JSON + SHA-256, per receipt.
  2. Verify latency     - canonical JSON + SHA-256 + compare, per receipt.
  3. Receipt size       - canonical UTF-8 bytes, pretty-printed bytes, zlib bytes.
  4. Tamper detection   - flip ONE character in the canonical JSON of a receipt and
                          re-check the hash; also a semantic tamper of decision.outcome.
  5. Hash chain         - build and verify a chain of N receipts; then alter one
                          receipt in the middle and count how many downstream links break.
  6. Memory             - peak resident set size (Linux ru_maxrss).
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import platform
import random
import resource
import statistics
import sys
import time
from typing import Any, Dict, List, Tuple

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "reference"))

from decision_receipt import (  # noqa: E402
    GENESIS, SCENARIO_META, build_receipt, canonical_json, receipt_hash, sha256_hex,
)

SCENARIOS = ["bank_credit", "triage", "welfare", "hr"]


def pct(sorted_vals: List[float], p: float) -> float:
    if not sorted_vals:
        return 0.0
    k = (len(sorted_vals) - 1) * p
    lo, hi = int(k), min(int(k) + 1, len(sorted_vals) - 1)
    frac = k - lo
    return sorted_vals[lo] * (1 - frac) + sorted_vals[hi] * frac


def stats_ms(ns_list: List[int]) -> Dict[str, float]:
    ms = sorted(x / 1e6 for x in ns_list)
    return {
        "n": len(ms),
        "mean_ms": round(statistics.fmean(ms), 4),
        "p50_ms": round(pct(ms, 0.50), 4),
        "p95_ms": round(pct(ms, 0.95), 4),
        "p99_ms": round(pct(ms, 0.99), 4),
        "max_ms": round(ms[-1], 4),
    }


def random_values(rng: random.Random, scenario: str) -> Dict[str, Any]:
    if scenario == "bank_credit":
        return {
            "monthly_income": rng.randrange(5000, 100001, 1000),
            "repayment_months": rng.randint(0, 36),
            "credit_utilisation_pct": rng.randint(0, 100),
            "employment_type": rng.choice(["salaried", "self_employed", "gig"]),
            "loan_amount": rng.randrange(10000, 500001, 5000),
        }
    if scenario == "triage":
        return {
            "spo2": rng.randint(85, 100), "respiratory_rate": rng.randint(10, 40),
            "systolic_bp": rng.randrange(80, 201, 5), "age": rng.randint(18, 90),
            "symptom_severity": rng.randint(1, 10),
        }
    if scenario == "welfare":
        return {
            "age": rng.randint(45, 90), "annual_income": rng.randrange(0, 300001, 5000),
            "land_acres_x10": rng.randrange(0, 101, 5), "bank_linked": rng.choice(["yes", "no"]),
        }
    return {
        "experience_years": rng.randint(0, 15),
        "skills_match_pct": rng.randint(0, 100), "interview_score": rng.randint(0, 100),
    }


def flip_one_char(text: str, rng: random.Random) -> Tuple[str, int]:
    """Flip one alphanumeric character to a different one, leaving JSON valid where possible."""
    n = len(text)
    for _ in range(1000):
        i = rng.randrange(n)
        ch = text[i]
        if ch.isdigit():
            new = str((int(ch) + 1 + rng.randrange(9)) % 10)
        elif ch.isalpha() and ch.isascii():
            base = ord("a") if ch.islower() else ord("A")
            new = chr(base + (ord(ch) - base + 1 + rng.randrange(25)) % 26)
        else:
            continue
        if new != ch:
            return text[:i] + new + text[i + 1:], i
    raise RuntimeError("could not find a character to flip")


def env_info() -> Dict[str, Any]:
    cpu = "unknown"
    try:
        with open("/proc/cpuinfo", "r", encoding="utf-8") as fh:
            for line in fh:
                if line.lower().startswith("model name"):
                    cpu = line.split(":", 1)[1].strip()
                    break
    except OSError:
        pass
    return {
        "platform": platform.platform(),
        "machine": platform.machine(),
        "processor": cpu,
        "cpu_count": os.cpu_count(),
        "python": platform.python_version(),
        "python_implementation": platform.python_implementation(),
        "hashlib_sha256_backend": getattr(hashlib.sha256, "__module__", "hashlib"),
        "openssl": getattr(__import__("ssl"), "OPENSSL_VERSION", "n/a"),
    }


def main(argv: List[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Decision Receipt reference benchmark (measured, not assumed).")
    ap.add_argument("--n", type=int, default=20000, help="number of receipts to issue / verify")
    ap.add_argument("--tamper", type=int, default=2000, help="number of single-character tamper trials")
    ap.add_argument("--seed", type=int, default=20261225)
    ap.add_argument("--out", default=None, help="write results JSON here")
    ap.add_argument("--save-samples", default=None, help="directory to write sample receipts into")
    args = ap.parse_args(argv)

    rng = random.Random(args.seed)
    N = args.n

    print("Generating %d synthetic decision inputs across %d scenarios ..." % (N, len(SCENARIOS)))
    inputs: List[Tuple[str, Dict[str, Any]]] = []
    for i in range(N):
        sc = SCENARIOS[i % len(SCENARIOS)]
        inputs.append((sc, random_values(rng, sc)))

    # ------------------------------------------------------------------
    # 1. Issue latency (single receipt: build + canonical + SHA-256)
    # ------------------------------------------------------------------
    print("Measuring issue latency ...")
    issue_ns: List[int] = []
    canon_texts: List[str] = []
    pretty_sizes: List[int] = []
    canon_sizes: List[int] = []
    gzip_sizes: List[int] = []
    receipts: List[Dict[str, Any]] = []
    sample_indices = set(range(0, N, max(1, N // 200)))  # keep ~200 for size stats

    for i, (sc, vals) in enumerate(inputs):
        rid = "DR-2026-12-25-%08X" % (0xA0000000 + i)
        issued_at = "2026-12-25T07:%02d:%02dZ" % ((i // 60) % 60, i % 60)
        t0 = time.perf_counter_ns()
        rec, _ev = build_receipt(sc, vals, seq=1, prev_hash=GENESIS, receipt_id=rid, issued_at=issued_at)
        # build_receipt already hashes once; measure one more explicit verification of canonical length
        canon = canonical_json({k: v for k, v in rec.items() if k != "hash"})
        t1 = time.perf_counter_ns()
        issue_ns.append(t1 - t0)
        receipts.append(rec)
        canon_texts.append(canon)
        if i in sample_indices:
            canon_sizes.append(len(canon.encode("utf-8")))
            pretty_sizes.append(len(json.dumps(rec, indent=2, ensure_ascii=False).encode("utf-8")))
            gzip_sizes.append(len(gzip.compress(canon.encode("utf-8"), 6)))

    issue_stats = stats_ms(issue_ns)
    issue_stats["throughput_per_s"] = round(N / (sum(issue_ns) / 1e9), 1)

    # ------------------------------------------------------------------
    # 2. Verify latency (canonical + SHA-256 + compare)
    # ------------------------------------------------------------------
    print("Measuring verify latency ...")
    verify_ns: List[int] = []
    verify_ok = 0
    for rec in receipts:
        t0 = time.perf_counter_ns()
        body = {k: v for k, v in rec.items() if k != "hash"}
        h = sha256_hex(canonical_json(body))
        ok = h == rec["hash"]
        t1 = time.perf_counter_ns()
        verify_ns.append(t1 - t0)
        verify_ok += 1 if ok else 0
    verify_stats = stats_ms(verify_ns)
    verify_stats["all_valid_match"] = (verify_ok == N)
    verify_stats["throughput_per_s"] = round(N / (sum(verify_ns) / 1e9), 1)

    # ------------------------------------------------------------------
    # 3. Tamper detection: flip ONE character in canonical JSON
    # ------------------------------------------------------------------
    print("Running %d single-character tamper trials ..." % args.tamper)
    detected = 0
    invalid_json = 0
    trials = min(args.tamper, N)
    for k in range(trials):
        rec = receipts[k]
        canon = canon_texts[k]
        tampered, pos = flip_one_char(canon, rng)
        try:
            obj = json.loads(tampered)
        except json.JSONDecodeError:
            invalid_json += 1
            detected += 1   # invalid JSON cannot verify: also rejected
            continue
        if isinstance(obj, dict) and obj.get("hash") == rec["hash"]:
            # canonical text changed but object equal? impossible for a real character flip
            pass
        computed = receipt_hash(obj)
        if computed != rec["hash"]:
            detected += 1

    # semantic tamper: change decision.outcome / label where possible
    semantic_detected = 0
    semantic_trials = 0
    for k in range(trials):
        rec = json.loads(json.dumps(receipts[k]))
        alt = {"APPROVED": "DECLINED", "DECLINED": "APPROVED", "REFERRED": "APPROVED",
               "PRIORITY_1": "PRIORITY_3", "PRIORITY_2": "PRIORITY_3", "PRIORITY_3": "PRIORITY_1",
               "ELIGIBLE": "NOT_ELIGIBLE", "NOT_ELIGIBLE": "ELIGIBLE", "NEEDS_VERIFICATION": "ELIGIBLE",
               "SHORTLISTED": "NOT_SHORTLISTED", "NOT_SHORTLISTED": "SHORTLISTED", "ON_HOLD": "SHORTLISTED"}
        old = rec["decision"]["outcome"]
        new = alt.get(old, old + "_X")
        if new == old:
            continue
        rec["decision"]["outcome"] = new
        semantic_trials += 1
        if receipt_hash(rec) != rec["hash"]:
            semantic_detected += 1

    tamper = {
        "trials": trials,
        "single_char_detected": detected,
        "single_char_detection_rate": round(detected / trials, 6) if trials else 0,
        "single_char_invalid_json": invalid_json,
        "semantic_trials": semantic_trials,
        "semantic_detected": semantic_detected,
        "semantic_detection_rate": round(semantic_detected / semantic_trials, 6) if semantic_trials else 0,
    }

    # ------------------------------------------------------------------
    # 4. Hash chain: build N, verify N, then tamper the middle receipt
    # ------------------------------------------------------------------
    print("Building and verifying a hash chain of %d receipts ..." % N)
    chain: List[Dict[str, Any]] = []
    prev = GENESIS
    t0 = time.perf_counter_ns()
    for i, (sc, vals) in enumerate(inputs):
        rid = "DR-2026-12-25-%08X" % (0xB0000000 + i)
        rec, _ev = build_receipt(sc, vals, seq=i + 1, prev_hash=prev, receipt_id=rid,
                                 issued_at="2026-12-25T08:%02d:%02dZ" % ((i // 60) % 60, i % 60))
        chain.append(rec)
        prev = rec["hash"]
    chain_build_ns = time.perf_counter_ns() - t0

    t0 = time.perf_counter_ns()
    chain_ok = True
    prev = GENESIS
    for i, rec in enumerate(chain):
        h = receipt_hash(rec)
        if h != rec["hash"] or rec["chain"]["seq"] != i + 1 or rec["chain"]["prev_hash"] != prev:
            chain_ok = False
            break
        prev = rec["hash"]
    chain_verify_ns = time.perf_counter_ns() - t0

    # alter receipt at 50%: how many downstream links break?
    # A verifier recomputes every hash, so the tampered receipt's recomputed hash differs from
    # the prev_hash recorded in the next receipt -> the chain fails from mid onwards.
    mid = N // 2
    tampered_chain = json.loads(json.dumps(chain))
    tampered_chain[mid]["decision"]["outcome"] = "TAMPERED"
    failing = 0
    own_failures = 0
    link_failures = 0
    first_bad = None
    prev_recomputed = GENESIS
    for i, rec in enumerate(tampered_chain):
        own_ok = receipt_hash(rec) == rec["hash"]
        link_ok = rec["chain"]["prev_hash"] == prev_recomputed
        if not own_ok:
            own_failures += 1
        if not link_ok:
            link_failures += 1
        if not own_ok or not link_ok:
            if first_bad is None:
                first_bad = i
            failing += 1
        prev_recomputed = receipt_hash(rec)
    chain_stats = {
        "n": N,
        "build_total_s": round(chain_build_ns / 1e9, 3),
        "build_per_receipt_ms": round(chain_build_ns / 1e6 / N, 4),
        "verify_total_s": round(chain_verify_ns / 1e9, 3),
        "verify_per_receipt_ms": round(chain_verify_ns / 1e6 / N, 4),
        "verify_throughput_per_s": round(N / (chain_verify_ns / 1e9), 1),
        "chain_valid": chain_ok,
        "tamper_mid_index": mid,
        "first_bad_index": first_bad,
        "own_hash_failures_after_one_tamper": own_failures,
        "link_failures_after_one_tamper": link_failures,
        "failing_receipts_after_one_tamper": failing,
    }

    # ------------------------------------------------------------------
    # 5. Size stats
    # ------------------------------------------------------------------
    def size_stats(vals: List[int]) -> Dict[str, float]:
        vals = sorted(vals)
        return {"n": len(vals), "min_bytes": vals[0], "p50_bytes": int(pct(vals, 0.5)),
                "mean_bytes": round(statistics.fmean(vals), 1), "p95_bytes": int(pct(vals, 0.95)),
                "max_bytes": vals[-1]}

    size = {
        "canonical_json": size_stats(canon_sizes),
        "pretty_json": size_stats(pretty_sizes),
        "gzip_canonical": size_stats(gzip_sizes),
    }

    peak_kb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    results: Dict[str, Any] = {
        "measured_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "environment": env_info(),
        "workload": {"n": N, "scenarios": SCENARIOS, "seed": args.seed,
                     "description": "Synthetic random inputs; receipt build includes counterfactual search + canonical JSON + SHA-256."},
        "issue_latency": issue_stats,
        "verify_latency": verify_stats,
        "tamper_detection": tamper,
        "hash_chain": chain_stats,
        "receipt_size_bytes": size,
        "peak_rss_mb": round(peak_kb / 1024, 1),
    }

    if args.out:
        os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(results, fh, indent=2)
        print("wrote", args.out)

    if args.save_samples:
        os.makedirs(args.save_samples, exist_ok=True)
        for sc in SCENARIOS:
            for i, (s, vals) in enumerate(zip([x[0] for x in inputs], [x[1] for x in inputs])):
                if s == sc:
                    rec, _ = build_receipt(sc, vals, seq=1, prev_hash=GENESIS,
                                           receipt_id="DR-2026-12-25-S%03d0000" % (SCENARIOS.index(sc) + 1),
                                           issued_at="2026-12-25T07:20:00Z")
                    with open(os.path.join(args.save_samples, "sample_%s.json" % sc), "w", encoding="utf-8") as fh:
                        json.dump(rec, fh, indent=2)
                    break
        # a 5-receipt sample chain
        prev = GENESIS
        ledger = []
        for i in range(5):
            sc, vals = inputs[i]
            rec, _ = build_receipt(sc, vals, seq=i + 1, prev_hash=prev,
                                   receipt_id="DR-2026-12-25-C%07d" % (i + 1),
                                   issued_at="2026-12-25T07:30:%02dZ" % i)
            ledger.append(rec)
            prev = rec["hash"]
        with open(os.path.join(args.save_samples, "sample_chain_5.json"), "w", encoding="utf-8") as fh:
            json.dump(ledger, fh, indent=2)
        print("wrote sample receipts to", args.save_samples)

    # ------------------------------------------------------------------
    # Console summary
    # ------------------------------------------------------------------
    print()
    print("=== Decision Receipt reference benchmark ===")
    print("CPU:", results["environment"]["processor"], "| cores:", results["environment"]["cpu_count"],
          "| Python:", results["environment"]["python"])
    print("N =", N, " receipts (4 synthetic scenarios)")
    print("Issue   p50 %.3f ms  p95 %.3f ms  p99 %.3f ms  (%s receipts/s)" % (
        issue_stats["p50_ms"], issue_stats["p95_ms"], issue_stats["p99_ms"], issue_stats["throughput_per_s"]))
    print("Verify  p50 %.3f ms  p95 %.3f ms  p99 %.3f ms  (%s receipts/s)" % (
        verify_stats["p50_ms"], verify_stats["p95_ms"], verify_stats["p99_ms"], verify_stats["throughput_per_s"]))
    print("Tamper  single-char detected %d/%d = %.2f%%  (invalid JSON: %d)" % (
        tamper["single_char_detected"], tamper["trials"], 100 * tamper["single_char_detection_rate"], tamper["single_char_invalid_json"]))
    print("Tamper  semantic outcome change detected %d/%d = %.2f%%" % (
        tamper["semantic_detected"], tamper["semantic_trials"], 100 * tamper["semantic_detection_rate"]))
    print("Chain   build %.2f s (%.3f ms/receipt)  verify %.2f s (%s/s)  valid=%s" % (
        chain_stats["build_total_s"], chain_stats["build_per_receipt_ms"], chain_stats["verify_total_s"],
        chain_stats["verify_throughput_per_s"], chain_stats["chain_valid"]))
    print("Chain   one tamper at #%d -> own-hash failures %d, broken next-links %d, failing receipts %d" % (
        mid, chain_stats["own_hash_failures_after_one_tamper"], chain_stats["link_failures_after_one_tamper"],
        chain_stats["failing_receipts_after_one_tamper"]))
    print("Size    canonical p50 %d B (p95 %d, max %d) | pretty p50 %d B | gzip p50 %d B" % (
        size["canonical_json"]["p50_bytes"], size["canonical_json"]["p95_bytes"], size["canonical_json"]["max_bytes"],
        size["pretty_json"]["p50_bytes"], size["gzip_canonical"]["p50_bytes"]))
    print("Peak RSS %.1f MB" % results["peak_rss_mb"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
