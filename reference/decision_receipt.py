#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Decision Receipt - open reference implementation (MIT).

A small, dependency-free reference for the Decision Receipt schema v1.0:
  * canonical JSON (sorted keys, no whitespace, UTF-8)
  * SHA-256 receipt hash: sha256(canonical_json(receipt without "hash"))
  * a hash chain: chain.prev_hash = previous receipt hash (or "GENESIS")
  * four synthetic demo scenarios (bank credit, triage, welfare, HR shortlist)

The same canonicalisation and hash rule is implemented in the browser demo
(app.js). A receipt issued in one place verifies in the other.

All scenarios are synthetic and for demonstration only. No real institution,
person or personal data is involved.

CLI examples
------------
  python reference/decision_receipt.py --scenario bank_credit \
      --income 28000 --repayment 14 --utilisation 72 --employment gig \
      --loan 150000 --out my_receipt.json

  python reference/verify_receipt.py my_receipt.json
"""
from __future__ import annotations

import argparse
import datetime as _dt
import hashlib
import json
import secrets
import sys
from typing import Any, Dict, List, Optional, Tuple

SCHEMA = "decision-receipt/1.0"
GENESIS = "GENESIS"
NOTICE = "Synthetic Demo Scenario"


# ---------------------------------------------------------------------------
# Canonical JSON + hashing (must match app.js / the verification spec)
# ---------------------------------------------------------------------------
def canonical_json(obj: Any) -> str:
    """Deterministic serialisation: keys sorted, no whitespace, UTF-8 kept."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def receipt_hash(receipt: Dict[str, Any]) -> str:
    """SHA-256 over the canonical JSON of the receipt without its hash field."""
    body = {k: v for k, v in receipt.items() if k != "hash"}
    return sha256_hex(canonical_json(body))


def normalise_weights(abs_values: List[int]) -> List[int]:
    """Largest-remainder rounding so weights sum to exactly 10,000 bp."""
    total = sum(abs_values)
    n = len(abs_values)
    if total == 0:
        base = 10000 // n
        w = [base] * n
        rem = 10000 - base * n
        for i in range(n):
            if rem <= 0:
                break
            w[i] += 1
            rem -= 1
        return w
    raw = [(v * 10000) / total for v in abs_values]
    floors = [int(x) for x in raw]
    rem = 10000 - sum(floors)
    order = sorted(range(n), key=lambda i: (-(raw[i] - floors[i]), i))
    for i in order:
        if rem <= 0:
            break
        floors[i] += 1
        rem -= 1
    return floors


def clamp(v: int, lo: int, hi: int) -> int:
    return max(lo, min(hi, v))


# ---------------------------------------------------------------------------
# Policy packs (the policy_hash is sha256(canonical_json(policy)))
# ---------------------------------------------------------------------------
POLICIES: Dict[str, Dict[str, Any]] = {
    "bank_credit": {
        "id": "NBFC-LEND-ELIG",
        "version": "3.2",
        "title": "Microloan eligibility - transparent scorecard",
        "thresholds": {"approve": 62, "decline_below": 48},
        "rules": [
            "Repayment factor: min(36, on_time_months) * 11 / 10 points (max 39). Policy floor: at least 12 on-time months.",
            "Utilisation factor: (100 - utilisation_pct) * 25 / 100 points (max 25). Guideline: 50% or less.",
            "Affordability factor: burden = loan_amount / (monthly_income * 12); (60 - burden%) * 25 / 35, clamped 0..25. Policy limit: 60% of annual income.",
            "Stability factor: salaried 10, self-employed 7, gig 4.",
            "Outcome: APPROVED at >= 62; REFERRED at 48..61; DECLINED below 48. Every adverse or referred outcome requires officer sign-off.",
        ],
    },
    "triage": {
        "id": "TRIAGE-OPD",
        "version": "2.1",
        "title": "OPD / emergency acuity ordering - transparent scorecard",
        "thresholds": {"priority_1": 55, "priority_2": 30},
        "rules": [
            "Hypoxia: (100 - SpO2) * 4 points.",
            "Respiratory rate: max(0, rate - 12) * 2 points.",
            "Blood pressure: (90 - systolic) * 2 if below 90; (systolic - 160) / 2 if above 160.",
            "Age risk: 6 points at 70+, 3 points at 60+.",
            "Symptom severity: (severity - 1) * 3 points on a 1-10 scale.",
            "Outcome: PRIORITY_1 at >= 55; PRIORITY_2 at 30..54; PRIORITY_3 below 30. A clinician confirms every priority.",
        ],
    },
    "welfare": {
        "id": "WELFARE-PENSION",
        "version": "1.4",
        "title": "State old-age pension - published eligibility rules",
        "thresholds": None,
        "rules": [
            "Age: 60 years or older.",
            "Annual household income: INR 60,000 or less.",
            "Land holding: 2.0 acres or less.",
            "Aadhaar-linked bank account: must be active. If missing, outcome is NEEDS_VERIFICATION, never an automatic rejection.",
        ],
    },
    "hr": {
        "id": "HR-SHORTLIST",
        "version": "1.1",
        "title": "Candidate shortlist - structured scoring rubric",
        "thresholds": {"shortlist": 68, "minimum": 55},
        "rules": [
            "Skills match: skills_match_pct * 45 / 100 points (max 45).",
            "Structured interview: interview_score * 31 / 100 points (max 31).",
            "Relevant experience: min(8, years) * 3 points (max 24).",
            "Outcome: SHORTLISTED at >= 68; ON_HOLD at 55..67; NOT_SHORTLISTED below 55. A recruiter reviews every outcome.",
            "Protected or proxy attributes (name, gender, age, caste, religion, marital status, PIN code) are never inputs.",
        ],
    },
}

SCENARIO_META: Dict[str, Dict[str, Any]] = {
    "bank_credit": {
        "name": "Bank credit - microloan eligibility",
        "model_id": "dr-scorecard-v1.0/bank_credit",
        "model_type": "transparent additive scorecard (synthetic demo)",
        "limits": "Synthetic demo. Uses only the five inputs shown; does not use name, gender, caste, religion, address or PIN code.",
        "defaults": {"monthly_income": 28000, "repayment_months": 14, "credit_utilisation_pct": 42,
                      "employment_type": "gig", "loan_amount": 150000},
    },
    "triage": {
        "name": "Healthcare triage - OPD / emergency priority",
        "model_id": "dr-scorecard-v1.0/triage",
        "model_type": "transparent acuity scorecard (synthetic demo)",
        "limits": "Synthetic demo, not medical advice. A clinician confirms every priority before a patient is routed.",
        "defaults": {"spo2": 90, "respiratory_rate": 25, "systolic_bp": 118, "age": 46, "symptom_severity": 7},
    },
    "welfare": {
        "name": "Municipal benefit - state old-age pension screening",
        "model_id": "dr-rules-v1.0/welfare",
        "model_type": "deterministic rule check (synthetic demo)",
        "limits": "Synthetic demo of a published rule-based scheme. No real beneficiary data is processed.",
        "defaults": {"age": 58, "annual_income": 72000, "land_acres_x10": 15, "bank_linked": "yes"},
    },
    "hr": {
        "name": "Small-business HR - candidate shortlist",
        "model_id": "dr-scorecard-v1.0/hr",
        "model_type": "transparent rubric scorecard (synthetic demo)",
        "limits": "Synthetic demo. Protected and proxy attributes (name, gender, age, caste, religion, marital status, PIN code) are never inputs.",
        "defaults": {"experience_years": 3, "skills_match_pct": 72, "interview_score": 66},
    },
}


def nf(n: int) -> str:
    """Indian digit grouping, e.g. 150000 -> 1,50,000."""
    s = str(abs(int(n)))
    if len(s) <= 3:
        out = s
    else:
        head, tail = s[:-3], s[-3:]
        parts = []
        while len(head) > 2:
            parts.insert(0, head[-2:])
            head = head[:-2]
        if head:
            parts.insert(0, head)
        out = ",".join(parts) + "," + tail
    return ("-" if n < 0 else "") + out


def margin_band(margin: int) -> Dict[str, Any]:
    band = "low" if margin < 3 else ("medium" if margin < 10 else "high")
    return {"band": band, "index_bp": clamp(5000 + margin * 300, 5000, 9800),
            "note": "Decision-margin index from the nearest policy threshold (%d points)." % margin}


# ---------------------------------------------------------------------------
# Scorers (kept in one place so counterfactual search matches the receipt)
# ---------------------------------------------------------------------------
def score_bank(v: Dict[str, Any]) -> int:
    rep = min(36, v["repayment_months"]) * 11 // 10
    util = (100 - v["credit_utilisation_pct"]) * 25 // 100
    burden = v["loan_amount"] * 100 // (v["monthly_income"] * 12)
    aff = clamp((60 - burden) * 25 // 35, 0, 25)
    stab = {"salaried": 10, "self_employed": 7, "gig": 4}[v["employment_type"]]
    return rep + util + aff + stab


def bank_word(t: int) -> str:
    return ("Approved, pending officer sign-off" if t >= 62 else
            "Referred to a loan officer" if t >= 48 else "Not approved")


def score_triage(v: Dict[str, Any]) -> int:
    hyp = (100 - v["spo2"]) * 4
    resp = max(0, v["respiratory_rate"] - 12) * 2
    if v["systolic_bp"] < 90:
        bp = (90 - v["systolic_bp"]) * 2
    elif v["systolic_bp"] > 160:
        bp = (v["systolic_bp"] - 160) // 2
    else:
        bp = 0
    age_risk = 6 if v["age"] >= 70 else (3 if v["age"] >= 60 else 0)
    sev = (v["symptom_severity"] - 1) * 3
    return min(100, hyp + resp + bp + age_risk + sev)


def triage_word(t: int) -> str:
    return ("Priority 1 - see a clinician now" if t >= 55 else
            "Priority 2 - see a clinician soon" if t >= 30 else
            "Priority 3 - routine appointment")


def score_hr(v: Dict[str, Any]) -> int:
    sk = v["skills_match_pct"] * 45 // 100
    iv = v["interview_score"] * 31 // 100
    ex = min(8, v["experience_years"]) * 3
    return sk + iv + ex


def hr_word(t: int) -> str:
    return ("Shortlisted for recruiter review" if t >= 68 else
            "On hold - recruiter review" if t >= 55 else "Not shortlisted")


# ---------------------------------------------------------------------------
# evaluate() for each scenario -> a presentation-free evaluation dict
# ---------------------------------------------------------------------------
def eval_bank_credit(v: Dict[str, Any]) -> Dict[str, Any]:
    pol = POLICIES["bank_credit"]
    m, u = v["repayment_months"], v["credit_utilisation_pct"]
    income, loan = v["monthly_income"], v["loan_amount"]
    rep = min(36, m) * 11 // 10
    util = (100 - u) * 25 // 100
    burden = loan * 100 // (income * 12)
    aff = clamp((60 - burden) * 25 // 35, 0, 25)
    stab = 10 if v["employment_type"] == "salaried" else (7 if v["employment_type"] == "self_employed" else 4)
    total = rep + util + aff + stab
    approve, decline_below = 62, 48
    if total >= approve:
        outcome, label, tone = "APPROVED", "Approved, pending officer sign-off", "ok"
    elif total >= decline_below:
        outcome, label, tone = "REFERRED", "Referred to a loan officer", "mid"
    else:
        outcome, label, tone = "DECLINED", "Not approved", "bad"

    emp_label = {"salaried": "Salaried", "self_employed": "Self-employed", "gig": "Gig / informal"}[v["employment_type"]]
    factors = [
        {"id": "repayment_history", "label": "Repayment history", "value": "%d on-time months" % m,
         "threshold": "at least 12 on-time months", "pts": rep, "max": 39,
         "sentence": "Repayment history of %d on-time months earns %d of 39 points%s" % (m, rep, " (the policy floor is 12 months)." if m >= 12 else " - below the 12-month policy floor.")},
        {"id": "credit_utilisation", "label": "Credit utilisation", "value": "%d%% of limit used" % u,
         "threshold": "50% or less", "pts": util, "max": 25,
         "sentence": "Credit utilisation of %d%% earns %d of 25 points%s" % (u, util, " (within the 50% guideline)." if u <= 50 else " - above the 50% guideline.")},
        {"id": "affordability", "label": "Income vs loan amount",
         "value": "INR %s loan at %d%% of INR %s annual income" % (nf(loan), burden, nf(income * 12)),
         "threshold": "60% of annual income or less", "pts": aff, "max": 25,
         "sentence": "A loan of INR %s is %d%% of your INR %s annual income (%d of 25 points; the policy limit is 60%%)." % (nf(loan), burden, nf(income * 12), aff)},
        {"id": "employment_stability", "label": "Employment stability", "value": emp_label,
         "threshold": "Salaried or established self-employment", "pts": stab, "max": 10,
         "sentence": "Employment type adds %d of 10 stability points (salaried 10, self-employed 7, gig 4)." % stab},
    ]
    for f in factors:
        f["contrib2"] = 2 * f["pts"] - f["max"]

    next_threshold = decline_below if total < decline_below else (approve if total < approve else None)
    cf: Optional[Dict[str, Any]] = None
    if next_threshold is not None:
        cands: List[Tuple[int, Dict[str, Any]]] = []
        for x in range(m + 1, 37):
            t = score_bank({**v, "repayment_months": x})
            if t >= next_threshold:
                cands.append((x - m, {"kind": "reach_threshold",
                                      "sentence": "If repayment history were %d on-time months (instead of %d), the score reaches %d and the outcome becomes %s." % (x, m, t, bank_word(t)),
                                      "field": "repayment_months", "from": m, "to": x}))
                break
        for x in range(u - 1, -1, -1):
            t = score_bank({**v, "credit_utilisation_pct": x})
            if t >= next_threshold:
                cands.append((u - x, {"kind": "reach_threshold",
                                      "sentence": "If credit utilisation were %d%% (instead of %d%%), the score reaches %d and the outcome becomes %s." % (x, u, t, bank_word(t)),
                                      "field": "credit_utilisation_pct", "from": u, "to": x}))
                break
        for x in range(income + 1000, 100001, 1000):
            t = score_bank({**v, "monthly_income": x})
            if t >= next_threshold:
                cands.append(((x - income + 999) // 1000, {"kind": "reach_threshold",
                                      "sentence": "If monthly income were INR %s (instead of INR %s), the score reaches %d and the outcome becomes %s." % (nf(x), nf(income), t, bank_word(t)),
                                      "field": "monthly_income", "from": income, "to": x}))
                break
        for x in range(loan - 5000, 9999, -5000):
            t = score_bank({**v, "loan_amount": x})
            if t >= next_threshold:
                cands.append(((loan - x + 4999) // 5000, {"kind": "reach_threshold",
                                      "sentence": "If the loan amount were INR %s (instead of INR %s), the score reaches %d and the outcome becomes %s." % (nf(x), nf(loan), t, bank_word(t)),
                                      "field": "loan_amount", "from": loan, "to": x}))
                break
        cands.sort(key=lambda p: p[0])
        if cands:
            cf = cands[0][1]
        else:
            cf = {"kind": "stable", "sentence": "No single-input change in the tested range would cross the next threshold."}
    if cf is None:
        head = "The score is %d points above the %d-point approval threshold." % (total - approve, approve)
        down = None
        for x in range(m - 1, -1, -1):
            t = score_bank({**v, "repayment_months": x})
            if t < approve:
                down = {"sentence": "If repayment history were %d on-time months (instead of %d), the score would fall to %d and the outcome would become %s." % (x, m, t, bank_word(t)),
                        "field": "repayment_months", "from": m, "to": x}
                break
        if down:
            cf = {"kind": "headroom", "sentence": head + " " + down["sentence"], "field": down["field"], "from": down["from"], "to": down["to"]}
        else:
            cf = {"kind": "stable", "sentence": head + " No single-input change in the tested range would reverse it."}

    margin = total - approve if outcome == "APPROVED" else (decline_below - total if outcome == "DECLINED" else min(total - decline_below, approve - total))

    if outcome == "APPROVED":
        plain = "Approved under policy %s v%s - score %d/100 meets the %d-point approval threshold. An officer counter-signs before disbursal." % (pol["id"], pol["version"], total, approve)
    elif outcome == "REFERRED":
        plain = "Referred to a loan officer under policy %s v%s - score %d/100 sits between the %d-point decline line and the %d-point approval line. No final decision is issued until an officer reviews it." % (pol["id"], pol["version"], total, decline_below, approve)
    else:
        plain = "Not approved under policy %s v%s - score %d/100 is below the %d-point threshold. You can ask why or object with the reference below." % (pol["id"], pol["version"], total, decline_below)

    return {"outcome": outcome, "label": label, "tone": tone, "plain": plain, "score": total,
            "thresholds": {"approve": approve, "decline_below": decline_below},
            "factors": factors, "counterfactual": cf, "confidence": margin_band(margin),
            "human_review": {"required": True, "status": "PENDING_OFFICER_SIGNOFF", "role": "Loan officer",
                             "note": "No adverse or referred outcome becomes final without an officer sign-off; a 10% sample of approvals is also audited."}}


def eval_triage(v: Dict[str, Any]) -> Dict[str, Any]:
    pol = POLICIES["triage"]
    hyp = (100 - v["spo2"]) * 4
    resp = max(0, v["respiratory_rate"] - 12) * 2
    if v["systolic_bp"] < 90:
        bp = (90 - v["systolic_bp"]) * 2
    elif v["systolic_bp"] > 160:
        bp = (v["systolic_bp"] - 160) // 2
    else:
        bp = 0
    age_risk = 6 if v["age"] >= 70 else (3 if v["age"] >= 60 else 0)
    sev = (v["symptom_severity"] - 1) * 3
    total = min(100, hyp + resp + bp + age_risk + sev)
    t1, t2 = 55, 30
    if total >= t1:
        outcome, label, tone = "PRIORITY_1", "Priority 1 - see a clinician now", "bad"
    elif total >= t2:
        outcome, label, tone = "PRIORITY_2", "Priority 2 - see a clinician soon", "mid"
    else:
        outcome, label, tone = "PRIORITY_3", "Priority 3 - routine appointment", "ok"

    factors = [
        {"id": "oxygen_saturation", "label": "Oxygen saturation", "value": "%d%% SpO2" % v["spo2"], "threshold": "95% or above",
         "pts": hyp, "baseline": 8,
         "sentence": "Oxygen saturation is %d%% (%d points below 100%%), adding %d acuity points." % (v["spo2"], 100 - v["spo2"], hyp)},
        {"id": "respiratory_rate", "label": "Breathing rate", "value": "%d breaths/min" % v["respiratory_rate"], "threshold": "12-20 per minute",
         "pts": resp, "baseline": 8,
         "sentence": "Breathing rate is %d per minute, adding %d acuity points above the 12/min baseline." % (v["respiratory_rate"], resp)},
        {"id": "blood_pressure", "label": "Blood pressure", "value": "%d mmHg systolic" % v["systolic_bp"], "threshold": "90-160 mmHg",
         "pts": bp, "baseline": 0,
         "sentence": ("Systolic blood pressure is %d mmHg - within the 90-160 normal range (0 points)." % v["systolic_bp"]) if bp == 0
                     else ("Systolic blood pressure is %d mmHg - outside the 90-160 range, adding %d acuity points." % (v["systolic_bp"], bp))},
        {"id": "age_risk", "label": "Age risk", "value": "%d years" % v["age"], "threshold": "weighting starts at 60",
         "pts": age_risk, "baseline": 0,
         "sentence": ("Age %d adds no age-risk points (weighting starts at 60)." % v["age"]) if age_risk == 0
                     else ("Age %d adds %d age-risk points." % (v["age"], age_risk))},
        {"id": "symptom_severity", "label": "Symptom severity", "value": "%d/10" % v["symptom_severity"], "threshold": "1 = mild, 10 = severe",
         "pts": sev, "baseline": 9,
         "sentence": "Reported symptom severity is %d/10, adding %d acuity points." % (v["symptom_severity"], sev)},
    ]
    for f in factors:
        f["contrib2"] = 2 * (f["pts"] - f["baseline"])

    higher = t2 if total < t2 else (t1 if total < t1 else None)
    if higher is not None:
        cands: List[Tuple[int, Dict[str, Any]]] = []
        for x in range(v["spo2"] - 1, 84, -1):
            t = score_triage({**v, "spo2": x})
            if t >= higher:
                cands.append((v["spo2"] - x, {"kind": "reach_threshold", "field": "spo2", "from": v["spo2"], "to": x,
                    "sentence": "If oxygen saturation were %d%% (instead of %d%%), acuity reaches %d and the outcome becomes %s." % (x, v["spo2"], t, triage_word(t))}))
                break
        for x in range(v["symptom_severity"] + 1, 11):
            t = score_triage({**v, "symptom_severity": x})
            if t >= higher:
                cands.append((x - v["symptom_severity"], {"kind": "reach_threshold", "field": "symptom_severity", "from": v["symptom_severity"], "to": x,
                    "sentence": "If symptom severity were %d/10 (instead of %d/10), acuity reaches %d and the outcome becomes %s." % (x, v["symptom_severity"], t, triage_word(t))}))
                break
        for x in range(v["respiratory_rate"] + 1, 41):
            t = score_triage({**v, "respiratory_rate": x})
            if t >= higher:
                cands.append((x - v["respiratory_rate"], {"kind": "reach_threshold", "field": "respiratory_rate", "from": v["respiratory_rate"], "to": x,
                    "sentence": "If breathing rate were %d/min (instead of %d/min), acuity reaches %d and the outcome becomes %s." % (x, v["respiratory_rate"], t, triage_word(t))}))
                break
        cands.sort(key=lambda p: p[0])
        cf = cands[0][1] if cands else {"kind": "stable", "sentence": "No single-input change in the tested range would move this outcome to the next priority band."}
    else:
        cands = []
        for x in range(v["spo2"] + 1, 101):
            t = score_triage({**v, "spo2": x})
            if t < t1:
                cands.append((x - v["spo2"], {"kind": "headroom", "field": "spo2", "from": v["spo2"], "to": x,
                    "sentence": "If oxygen saturation were %d%% (instead of %d%%), acuity would fall to %d and the outcome would become %s." % (x, v["spo2"], t, triage_word(t))}))
                break
        for x in range(v["symptom_severity"] - 1, 0, -1):
            t = score_triage({**v, "symptom_severity": x})
            if t < t1:
                cands.append((v["symptom_severity"] - x, {"kind": "headroom", "field": "symptom_severity", "from": v["symptom_severity"], "to": x,
                    "sentence": "If symptom severity were %d/10 (instead of %d/10), acuity would fall to %d and the outcome would become %s." % (x, v["symptom_severity"], t, triage_word(t))}))
                break
        for x in range(v["respiratory_rate"] - 1, 9, -1):
            t = score_triage({**v, "respiratory_rate": x})
            if t < t1:
                cands.append((v["respiratory_rate"] - x, {"kind": "headroom", "field": "respiratory_rate", "from": v["respiratory_rate"], "to": x,
                    "sentence": "If breathing rate were %d/min (instead of %d/min), acuity would fall to %d and the outcome would become %s." % (x, v["respiratory_rate"], t, triage_word(t))}))
                break
        cands.sort(key=lambda p: p[0])
        if cands:
            cf = cands[0][1]
            cf["sentence"] = "Acuity is %d points above the 55-point urgent line. %s" % (total - t1, cf["sentence"])
        else:
            cf = {"kind": "stable", "sentence": "Acuity is %d points above the 55-point urgent line. No single-input change in the tested range would lower the priority band." % (total - t1)}

    margin = total - t1 if outcome == "PRIORITY_1" else (t2 - total if outcome == "PRIORITY_3" else min(total - t2, t1 - total))

    if outcome == "PRIORITY_1":
        plain = "Priority 1 (urgent) under triage policy %s v%s - acuity %d/100 is at or above the 55-point urgent line. A clinician confirms this priority now." % (pol["id"], pol["version"], total)
    elif outcome == "PRIORITY_2":
        plain = "Priority 2 under triage policy %s v%s - acuity %d/100 sits between 30 and 54. A clinician confirms this priority before routing." % (pol["id"], pol["version"], total)
    else:
        plain = "Priority 3 (routine) under triage policy %s v%s - acuity %d/100 is below the 30-point line. A clinician confirms before an appointment is booked." % (pol["id"], pol["version"], total)

    return {"outcome": outcome, "label": label, "tone": tone, "plain": plain, "score": total,
            "thresholds": {"priority_1": t1, "priority_2": t2},
            "factors": factors, "counterfactual": cf, "confidence": margin_band(margin),
            "human_review": {"required": True, "status": "PENDING_CLINICIAN_CONFIRMATION", "role": "Triage nurse or doctor",
                             "note": "The model only orders the queue. A clinician confirms every priority before a patient is routed."}}


def eval_welfare(v: Dict[str, Any]) -> Dict[str, Any]:
    pol = POLICIES["welfare"]
    age_ok = v["age"] >= 60
    inc_ok = v["annual_income"] <= 60000
    land_ok = v["land_acres_x10"] <= 20
    bank_ok = v["bank_linked"] == "yes"
    rules = [
        {"id": "age_rule", "label": "Age rule", "value": "%d years old" % v["age"], "threshold": "60 years or older", "ok": age_ok,
         "sentence": "Age %d %s the 60-or-older rule." % (v["age"], "meets" if age_ok else "does not meet")},
        {"id": "income_rule", "label": "Income rule", "value": "INR %s per year" % nf(v["annual_income"]), "threshold": "INR 60,000 or less", "ok": inc_ok,
         "sentence": "Annual household income of INR %s %s the INR 60,000 limit." % (nf(v["annual_income"]), "is within" if inc_ok else "exceeds")},
        {"id": "land_rule", "label": "Land rule", "value": "%.1f acres" % (v["land_acres_x10"] / 10), "threshold": "2.0 acres or less", "ok": land_ok,
         "sentence": "Land holding of %.1f acres %s the 2.0-acre limit." % (v["land_acres_x10"] / 10, "is within" if land_ok else "exceeds")},
        {"id": "bank_rule", "label": "Bank account rule",
         "value": "Aadhaar-linked account active" if bank_ok else "Aadhaar-linked account not active",
         "threshold": "active Aadhaar-linked bank account", "ok": bank_ok,
         "sentence": "An active Aadhaar-linked bank account is on record." if bank_ok else "No active Aadhaar-linked bank account yet - the verification desk can help link it."},
    ]
    met = sum(1 for r in rules if r["ok"])
    if met == 4:
        outcome, label, tone = "ELIGIBLE", "Eligible, pending verification", "ok"
        plain = ("Meets all four published rules of the old-age pension scheme (%s v%s): age 60+, annual household income INR 60,000 or less, "
                 "land holding 2.0 acres or less, and an active Aadhaar-linked bank account. A verification officer confirms before the first payment." % (pol["id"], pol["version"]))
    elif age_ok and inc_ok and land_ok and not bank_ok:
        outcome, label, tone = "NEEDS_VERIFICATION", "Needs verification - not a rejection", "mid"
        plain = ("Meets the age, income and land rules. The Aadhaar-linked bank account condition is not yet met, so the application goes to the "
                 "verification desk for help to link it. This is not a rejection.")
    else:
        outcome, label, tone = "NOT_ELIGIBLE", "Not eligible", "bad"
        failed = [r["label"].lower().replace(" rule", "") for r in rules if not r["ok"]]
        plain = ("Does not meet the published rules of %s v%s on: %s. The exact rule and threshold are shown below with a route to object."
                 % (pol["id"], pol["version"], ", ".join(failed)))

    ordered = sorted(rules, key=lambda r: (r["ok"],))  # failed first, stable within groups
    factors = []
    for r in ordered:
        factors.append({"id": r["id"], "label": r["label"], "value": r["value"], "threshold": r["threshold"],
                        "status": "met" if r["ok"] else "not_met",
                        "direction": "supports" if r["ok"] else "opposes",
                        "weight_bp": 2500, "sentence": r["sentence"]})

    if outcome == "ELIGIBLE":
        cf = {"kind": "stable", "sentence": "All four rules are met. Eligibility is re-verified once a year while income and land holding stay within the limits."}
    elif outcome == "NEEDS_VERIFICATION":
        cf = {"kind": "rule_fix", "sentence": "If the verification desk links an Aadhaar-linked bank account, the application becomes Eligible.", "field": "bank_linked", "from": "no", "to": "yes"}
    elif not age_ok:
        cf = {"kind": "rule_fix", "sentence": "If the applicant were 60 or older (currently %d), the age rule would be met." % v["age"], "field": "age", "from": v["age"], "to": 60}
    elif not inc_ok:
        cf = {"kind": "rule_fix", "sentence": "If annual household income were INR 60,000 or less (currently INR %s), the income rule would be met." % nf(v["annual_income"]), "field": "annual_income", "from": v["annual_income"], "to": 60000}
    else:
        cf = {"kind": "rule_fix", "sentence": "If land holding were 2.0 acres or less (currently %.1f acres), the land rule would be met." % (v["land_acres_x10"] / 10), "field": "land_acres_x10", "from": v["land_acres_x10"], "to": 20}

    return {"outcome": outcome, "label": label, "tone": tone, "plain": plain, "score": None,
            "thresholds": None, "rule_check": {"met": met, "total": 4},
            "factors": factors, "counterfactual": cf,
            "confidence": {"band": "high", "index_bp": 9500,
                           "note": "Deterministic rule check - every input is a published rule and no statistical model is involved."},
            "human_review": {"required": True, "status": "PENDING_VERIFICATION_OFFICER", "role": "Block verification officer",
                             "note": "A verification officer confirms documents and the bank link before the first payment."}}


def eval_hr(v: Dict[str, Any]) -> Dict[str, Any]:
    pol = POLICIES["hr"]
    sk = v["skills_match_pct"] * 45 // 100
    iv = v["interview_score"] * 31 // 100
    ex = min(8, v["experience_years"]) * 3
    total = sk + iv + ex
    cut, minimum = 68, 55
    if total >= cut:
        outcome, label, tone = "SHORTLISTED", "Shortlisted for recruiter review", "ok"
    elif total >= minimum:
        outcome, label, tone = "ON_HOLD", "On hold - recruiter review", "mid"
    else:
        outcome, label, tone = "NOT_SHORTLISTED", "Not shortlisted", "bad"

    factors = [
        {"id": "skills_match", "label": "Skills match", "value": "%d%% of must-have skills" % v["skills_match_pct"],
         "threshold": "role rubric", "pts": sk, "max": 45,
         "sentence": "Skills assessment matches %d%% of the role's must-have skills (%d of 45 points)." % (v["skills_match_pct"], sk)},
        {"id": "interview_score", "label": "Structured interview", "value": "%d/100" % v["interview_score"],
         "threshold": "role rubric", "pts": iv, "max": 31,
         "sentence": "Structured interview score is %d/100 (%d of 31 points)." % (v["interview_score"], iv)},
        {"id": "experience", "label": "Relevant experience", "value": "%d years" % v["experience_years"],
         "threshold": "8+ years for full credit", "pts": ex, "max": 24,
         "sentence": "%d years of relevant experience (%d of 24 points; full credit at 8 years)." % (v["experience_years"], ex)},
    ]
    for f in factors:
        f["contrib2"] = 2 * f["pts"] - f["max"]

    nxt = minimum if total < minimum else (cut if total < cut else None)
    if nxt is not None:
        cands: List[Tuple[int, Dict[str, Any]]] = []
        for x in range(v["experience_years"] + 1, 16):
            t = score_hr({**v, "experience_years": x})
            if t >= nxt:
                cands.append((x - v["experience_years"], {"kind": "reach_threshold", "field": "experience_years", "from": v["experience_years"], "to": x,
                    "sentence": "If relevant experience were %d years (instead of %d), the score reaches %d and the outcome becomes %s." % (x, v["experience_years"], t, hr_word(t))}))
                break
        for x in range(v["skills_match_pct"] + 1, 101):
            t = score_hr({**v, "skills_match_pct": x})
            if t >= nxt:
                cands.append((x - v["skills_match_pct"], {"kind": "reach_threshold", "field": "skills_match_pct", "from": v["skills_match_pct"], "to": x,
                    "sentence": "If the skills match were %d%% (instead of %d%%), the score reaches %d and the outcome becomes %s." % (x, v["skills_match_pct"], t, hr_word(t))}))
                break
        for x in range(v["interview_score"] + 1, 101):
            t = score_hr({**v, "interview_score": x})
            if t >= nxt:
                cands.append((x - v["interview_score"], {"kind": "reach_threshold", "field": "interview_score", "from": v["interview_score"], "to": x,
                    "sentence": "If the interview score were %d/100 (instead of %d/100), the score reaches %d and the outcome becomes %s." % (x, v["interview_score"], t, hr_word(t))}))
                break
        cands.sort(key=lambda p: p[0])
        cf = cands[0][1] if cands else {"kind": "stable", "sentence": "No single-input change in the tested range would cross the next threshold."}
    else:
        down = []
        for x in range(v["experience_years"] - 1, -1, -1):
            t = score_hr({**v, "experience_years": x})
            if t < cut:
                down.append((v["experience_years"] - x, {"kind": "headroom", "field": "experience_years", "from": v["experience_years"], "to": x,
                    "sentence": "If relevant experience were %d years (instead of %d), the score would fall to %d and the outcome would become %s." % (x, v["experience_years"], t, hr_word(t))}))
                break
        for x in range(v["skills_match_pct"] - 1, -1, -1):
            t = score_hr({**v, "skills_match_pct": x})
            if t < cut:
                down.append((v["skills_match_pct"] - x, {"kind": "headroom", "field": "skills_match_pct", "from": v["skills_match_pct"], "to": x,
                    "sentence": "If the skills match were %d%% (instead of %d%%), the score would fall to %d and the outcome would become %s." % (x, v["skills_match_pct"], t, hr_word(t))}))
                break
        down.sort(key=lambda p: p[0])
        if down:
            cf = down[0][1]
            cf["sentence"] = "The score is %d points above the 68-point shortlist threshold. %s" % (total - cut, cf["sentence"])
        else:
            cf = {"kind": "stable", "sentence": "The score is %d points above the 68-point shortlist threshold. No single-input change in the tested range would reverse it." % (total - cut)}

    margin = total - cut if outcome == "SHORTLISTED" else (minimum - total if outcome == "NOT_SHORTLISTED" else min(total - minimum, cut - total))
    if outcome == "SHORTLISTED":
        plain = "Shortlisted under hiring policy %s v%s - score %d/100 is at or above the 68-point shortlist threshold. A recruiter reviews the file before any next step." % (pol["id"], pol["version"], total)
    elif outcome == "ON_HOLD":
        plain = "On hold under hiring policy %s v%s - score %d/100 sits between the 55-point minimum and the 68-point shortlist threshold. A recruiter reviews before any next step." % (pol["id"], pol["version"], total)
    else:
        plain = "Not shortlisted under hiring policy %s v%s - score %d/100 is below the 55-point minimum." % (pol["id"], pol["version"], total)

    return {"outcome": outcome, "label": label, "tone": tone, "plain": plain, "score": total,
            "thresholds": {"shortlist": cut, "minimum": minimum},
            "factors": factors, "counterfactual": cf, "confidence": margin_band(margin),
            "human_review": {"required": True, "status": "PENDING_RECRUITER_REVIEW", "role": "Recruiter",
                             "note": "Final hiring decisions are made by people; the model only ranks applications against the same rubric."}}


EVALUATORS = {"bank_credit": eval_bank_credit, "triage": eval_triage, "welfare": eval_welfare, "hr": eval_hr}


# ---------------------------------------------------------------------------
# Receipt assembly
# ---------------------------------------------------------------------------
def policy_hash(scenario_id: str) -> str:
    return sha256_hex(canonical_json(POLICIES[scenario_id]))


def new_receipt_id(now: Optional[_dt.datetime] = None) -> str:
    d = now or _dt.datetime.now(_dt.timezone.utc)
    return "DR-%d-%02d-%02d-%s" % (d.year, d.month, d.day, secrets.token_hex(4).upper())


def now_iso(now: Optional[_dt.datetime] = None) -> str:
    d = now or _dt.datetime.now(_dt.timezone.utc)
    return d.strftime("%Y-%m-%dT%H:%M:%SZ")


def build_receipt(scenario_id: str, values: Dict[str, Any], seq: int = 1, prev_hash: str = GENESIS,
                  receipt_id: Optional[str] = None, issued_at: Optional[str] = None,
                  now: Optional[_dt.datetime] = None) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Return (receipt, evaluation). Mirrors buildReceipt() in the browser app."""
    if scenario_id not in EVALUATORS:
        raise ValueError("unknown scenario: %s" % scenario_id)
    meta = SCENARIO_META[scenario_id]
    pol = POLICIES[scenario_id]
    merged = dict(meta["defaults"])
    merged.update(values or {})
    ev = EVALUATORS[scenario_id](merged)

    weights = normalise_weights([abs(f.get("contrib2", 1)) for f in ev["factors"]])
    if scenario_id != "welfare":
        order = sorted(range(len(ev["factors"])), key=lambda i: (-abs(ev["factors"][i].get("contrib2", 0)), i))
    else:
        order = list(range(len(ev["factors"])))

    factors = []
    for rank, i in enumerate(order):
        f = ev["factors"][i]
        if scenario_id == "welfare":
            direction = f["direction"]
        else:
            c = f.get("contrib2", 0)
            direction = "supports" if c > 0 else ("opposes" if c < 0 else "neutral")
        item = {"rank": rank + 1, "id": f["id"], "label": f["label"], "value": f["value"],
                "threshold": f["threshold"], "direction": direction,
                "weight_bp": weights[i], "sentence": f["sentence"]}
        if "status" in f:          # welfare rule checks carry met / not_met
            item["status"] = f["status"]
        factors.append(item)

    rid = receipt_id or new_receipt_id(now)
    decision: Dict[str, Any] = {"outcome": ev["outcome"], "label": ev["label"], "plain": ev["plain"],
                                "policy_id": pol["id"], "policy_version": pol["version"],
                                "policy_hash": policy_hash(scenario_id)}
    if ev.get("score") is not None:
        decision["score_bp"] = ev["score"] * 100
        decision["thresholds_bp"] = {k: v * 100 for k, v in sorted(ev["thresholds"].items())}
    else:
        decision["rules_met"] = ev["rule_check"]["met"]
        decision["rules_total"] = ev["rule_check"]["total"]

    receipt: Dict[str, Any] = {
        "schema": SCHEMA,
        "receipt_id": rid,
        "issued_at": issued_at or now_iso(now),
        "scenario": {"id": scenario_id, "name": meta["name"], "notice": NOTICE},
        "decision": decision,
        "model": {"id": meta["model_id"], "type": meta["model_type"]},
        "factors": factors,
        "counterfactual": {"kind": ev["counterfactual"]["kind"], "sentence": ev["counterfactual"]["sentence"]},
        "human_review": ev["human_review"],
        "confidence": ev["confidence"],
        "appeal": {"reference": "OBJ-" + rid[-4:],
                   "route": "Ask why or object at the institution grievance desk; acknowledgement immediately, first response within 2 business days."},
        "limits": meta["limits"],
        "chain": {"seq": seq, "prev_hash": prev_hash},
    }
    receipt["hash"] = receipt_hash(receipt)
    return receipt, ev


def verify(receipt: Dict[str, Any], prev_receipt: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Verify one receipt; optionally check its chain link to the previous receipt."""
    out: Dict[str, Any] = {"schema_ok": receipt.get("schema") == SCHEMA}
    recorded = receipt.get("hash") if isinstance(receipt.get("hash"), str) else ""
    computed = receipt_hash(receipt)
    out["recorded_hash"] = recorded
    out["computed_hash"] = computed
    out["hash_ok"] = bool(recorded) and recorded == computed

    chain = receipt.get("chain") or {}
    seq = chain.get("seq")
    prev = chain.get("prev_hash")
    if prev_receipt is not None:
        expect = prev.get("hash")
        out["chain_ok"] = (seq == prev.get("chain", {}).get("seq", 0) + 1) and prev == expect
    else:
        out["chain_ok"] = (seq == 1 and prev == GENESIS) or (prev_receipt is None and bool(prev))
    out["ok"] = bool(out["hash_ok"] and out["schema_ok"])
    return out


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def _parse_scalar(key: str, raw: str) -> Any:
    if key in ("employment_type", "bank_linked"):
        return raw
    try:
        return int(raw)
    except ValueError:
        return raw


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Issue a synthetic Decision Receipt JSON (reference implementation).")
    ap.add_argument("--scenario", choices=sorted(EVALUATORS), default="bank_credit")
    ap.add_argument("--income", type=int, help="alias for monthly_income (bank_credit)")
    ap.add_argument("--repayment", type=int, help="alias for repayment_months (bank_credit)")
    ap.add_argument("--utilisation", type=int, help="alias for credit_utilisation_pct (bank_credit)")
    ap.add_argument("--employment", help="alias for employment_type (bank_credit)")
    ap.add_argument("--loan", type=int, help="alias for loan_amount (bank_credit)")
    ap.add_argument("--seq", type=int, default=1)
    ap.add_argument("--prev-hash", default=GENESIS)
    ap.add_argument("--receipt-id", default=None)
    ap.add_argument("--issued-at", default=None)
    ap.add_argument("--out", default=None, help="write receipt JSON to this path (default: stdout)")
    ap.add_argument("--set", action="append", default=[], metavar="KEY=VALUE",
                    help="set any scenario input, e.g. --set spo2=94 (repeatable)")
    args = ap.parse_args(argv)

    aliases = {"income": "monthly_income", "repayment": "repayment_months",
               "utilisation": "credit_utilisation_pct", "employment": "employment_type", "loan": "loan_amount"}
    values: Dict[str, Any] = {}
    for alias_key, target in aliases.items():
        val = getattr(args, alias_key)
        if val is not None:
            values[target] = val
    for item in args.set:
        if "=" not in item:
            ap.error("--set expects KEY=VALUE, got: %s" % item)
        k, raw = item.split("=", 1)
        values[k] = _parse_scalar(k, raw)

    receipt, ev = build_receipt(args.scenario, values, seq=args.seq, prev_hash=args.prev_hash,
                                receipt_id=args.receipt_id, issued_at=args.issued_at)
    text = json.dumps(receipt, indent=2, ensure_ascii=False)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
        sys.stderr.write("wrote %s  |  %s  |  %s  |  hash %s\n" % (args.out, receipt["decision"]["outcome"], receipt["decision"]["label"], receipt["hash"]))
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
