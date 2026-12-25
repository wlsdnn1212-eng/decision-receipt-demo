/* ============================================================
   Decision Receipt — live demo (client-side only)
   - Synthetic scenarios; no network calls; no personal data.
   - Canonical JSON + SHA-256 via Web Crypto (works on HTTPS).
   - Same canonicalisation is implemented in reference/decision_receipt.py
   ============================================================ */
(function () {
  'use strict';

  /* ------------------------------------------------------------
     Utilities
     ------------------------------------------------------------ */
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));
  const clamp = (v, a, b) => Math.max(a, Math.min(b, v));
  const nf = (n) => Number(n).toLocaleString('en-IN');
  const pad = (n, w) => String(n).padStart(w, '0');

  function hexFromBytes(bytes) {
    let out = '';
    for (let i = 0; i < bytes.length; i++) out += pad(bytes[i].toString(16), 2);
    return out;
  }
  function randomHex(n) {
    const b = new Uint8Array(Math.ceil(n / 2));
    crypto.getRandomValues(b);
    return hexFromBytes(b).slice(0, n).toUpperCase();
  }

  /* Returns true when Web Crypto can run (HTTPS or localhost). */
  const hasSubtle = !!(window.crypto && window.crypto.subtle && window.crypto.subtle.digest);

  /* --- Canonical JSON: keys sorted, no whitespace, arrays in order --- */
  function canonicalize(v) {
    if (v === null || typeof v !== 'object') return JSON.stringify(v);
    if (Array.isArray(v)) return '[' + v.map(canonicalize).join(',') + ']';
    const keys = Object.keys(v).filter((k) => v[k] !== undefined).sort();
    return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalize(v[k])).join(',') + '}';
  }

  async function sha256Hex(str) {
    if (!hasSubtle) throw new Error('Web Crypto is unavailable (needs HTTPS).');
    const data = new TextEncoder().encode(str);
    const buf = await crypto.subtle.digest('SHA-256', data);
    return hexFromBytes(new Uint8Array(buf));
  }

  /* Largest-remainder rounding so weights sum to exactly 10,000 bp. */
  function normaliseWeights(absValues) {
    const total = absValues.reduce((a, b) => a + b, 0);
    if (total === 0) {
      const base = Math.floor(10000 / absValues.length);
      const w = absValues.map(() => base);
      let rem = 10000 - base * absValues.length;
      for (let i = 0; i < w.length && rem > 0; i++, rem--) w[i] += 1;
      return w;
    }
    const raw = absValues.map((v) => (v * 10000) / total);
    const floors = raw.map((x) => Math.floor(x));
    let rem = 10000 - floors.reduce((a, b) => a + b, 0);
    const order = raw
      .map((x, i) => ({ i, frac: x - Math.floor(x) }))
      .sort((a, b) => b.frac - a.frac || a.i - b.i);
    for (let k = 0; k < order.length && rem > 0; k++, rem--) floors[order[k].i] += 1;
    return floors;
  }

  /* ------------------------------------------------------------
     Policy packs (the policy_hash hashes exactly this object)
     ------------------------------------------------------------ */
  const POLICIES = {
    bank_credit: {
      id: 'NBFC-LEND-ELIG',
      version: '3.2',
      title: 'Microloan eligibility - transparent scorecard',
      thresholds: { approve: 62, decline_below: 48 },
      rules: [
        'Repayment factor: min(36, on_time_months) * 11 / 10 points (max 39). Policy floor: at least 12 on-time months.',
        'Utilisation factor: (100 - utilisation_pct) * 25 / 100 points (max 25). Guideline: 50% or less.',
        'Affordability factor: burden = loan_amount / (monthly_income * 12); (60 - burden%) * 25 / 35, clamped 0..25. Policy limit: 60% of annual income.',
        'Stability factor: salaried 10, self-employed 7, gig 4.',
        'Outcome: APPROVED at >= 62; REFERRED at 48..61; DECLINED below 48. Every adverse or referred outcome requires officer sign-off.'
      ]
    },
    triage: {
      id: 'TRIAGE-OPD',
      version: '2.1',
      title: 'OPD / emergency acuity ordering - transparent scorecard',
      thresholds: { priority_1: 55, priority_2: 30 },
      rules: [
        'Hypoxia: (100 - SpO2) * 4 points.',
        'Respiratory rate: max(0, rate - 12) * 2 points.',
        'Blood pressure: (90 - systolic) * 2 if below 90; (systolic - 160) / 2 if above 160.',
        'Age risk: 6 points at 70+, 3 points at 60+.',
        'Symptom severity: (severity - 1) * 3 points on a 1-10 scale.',
        'Outcome: PRIORITY_1 at >= 55; PRIORITY_2 at 30..54; PRIORITY_3 below 30. A clinician confirms every priority.'
      ]
    },
    welfare: {
      id: 'WELFARE-PENSION',
      version: '1.4',
      title: 'State old-age pension - published eligibility rules',
      thresholds: null,
      rules: [
        'Age: 60 years or older.',
        'Annual household income: INR 60,000 or less.',
        'Land holding: 2.0 acres or less.',
        'Aadhaar-linked bank account: must be active. If missing, outcome is NEEDS_VERIFICATION, never an automatic rejection.'
      ]
    },
    hr: {
      id: 'HR-SHORTLIST',
      version: '1.1',
      title: 'Candidate shortlist - structured scoring rubric',
      thresholds: { shortlist: 68, minimum: 55 },
      rules: [
        'Skills match: skills_match_pct * 45 / 100 points (max 45).',
        'Structured interview: interview_score * 31 / 100 points (max 31).',
        'Relevant experience: min(8, years) * 3 points (max 24).',
        'Outcome: SHORTLISTED at >= 68; ON_HOLD at 55..67; NOT_SHORTLISTED below 55. A recruiter reviews every outcome.',
        'Protected or proxy attributes (name, gender, age, caste, religion, marital status, PIN code) are never inputs.'
      ]
    }
  };

  const policyHashCache = {};
  async function policyHash(id) {
    if (policyHashCache[id]) return policyHashCache[id];
    const h = await sha256Hex(canonicalize(POLICIES[id]));
    policyHashCache[id] = h;
    return h;
  }

  /* ------------------------------------------------------------
     Synthetic scenarios
     ------------------------------------------------------------ */
  const SCENARIOS = {
    bank_credit: {
      id: 'bank_credit',
      name: 'Bank credit - microloan eligibility',
      org: 'NBFC / microfinance lender',
      model: { id: 'dr-scorecard-v1.0/bank_credit', type: 'transparent additive scorecard (synthetic demo)' },
      dirLabels: { supports: 'supports approval', opposes: 'counts against approval' },
      limits: 'Synthetic demo. Uses only the five inputs shown; does not use name, gender, caste, religion, address or PIN code.',
      fields: [
        { key: 'monthly_income', label: 'Monthly income', type: 'range', min: 5000, max: 100000, step: 1000, value: 28000, fmt: 'inr', hint: 'Take-home income of the applicant.' },
        { key: 'repayment_months', label: 'On-time repayment history', type: 'range', min: 0, max: 36, step: 1, value: 14, fmt: 'months', hint: 'Policy floor: at least 12 months.' },
        { key: 'credit_utilisation_pct', label: 'Credit utilisation', type: 'range', min: 0, max: 100, step: 1, value: 42, fmt: 'pct', hint: 'Share of existing credit limits in use. Guideline: 50% or less.' },
        { key: 'employment_type', label: 'Employment type', type: 'select', value: 'gig', options: [['salaried', 'Salaried'], ['self_employed', 'Self-employed'], ['gig', 'Gig / informal']], hint: 'Stability points: 10 / 7 / 4.' },
        { key: 'loan_amount', label: 'Loan amount requested', type: 'range', min: 10000, max: 500000, step: 5000, value: 150000, fmt: 'inr', hint: 'Policy limit: 60% of annual income.' }
      ],
      evaluate(v) {
        const m = v.repayment_months;
        const u = v.credit_utilisation_pct;
        const income = v.monthly_income;
        const loan = v.loan_amount;
        const rep = Math.floor(Math.min(36, m) * 11 / 10);          // max 39
        const util = Math.floor((100 - u) * 25 / 100);               // max 25
        const burden = Math.floor(loan * 100 / (income * 12));      // % of annual income
        const aff = clamp(Math.floor((60 - burden) * 25 / 35), 0, 25); // max 25
        const stab = v.employment_type === 'salaried' ? 10 : v.employment_type === 'self_employed' ? 7 : 4;
        const total = rep + util + aff + stab;
        const approve = 62, declineBelow = 48;
        let outcome, label;
        if (total >= approve) { outcome = 'APPROVED'; label = 'Approved, pending officer sign-off'; }
        else if (total >= declineBelow) { outcome = 'REFERRED'; label = 'Referred to a loan officer'; }
        else { outcome = 'DECLINED'; label = 'Not approved'; }

        const factors = [
          {
            id: 'repayment_history', label: 'Repayment history',
            value: m + ' on-time months', threshold: 'at least 12 on-time months',
            pts: rep, max: 39,
            sentence: 'Repayment history of ' + m + ' on-time months earns ' + rep + ' of 39 points' + (m >= 12 ? ' (the policy floor is 12 months).' : ' - below the 12-month policy floor.')
          },
          {
            id: 'credit_utilisation', label: 'Credit utilisation',
            value: u + '% of limit used', threshold: '50% or less',
            pts: util, max: 25,
            sentence: 'Credit utilisation of ' + u + '% earns ' + util + ' of 25 points' + (u <= 50 ? ' (within the 50% guideline).' : ' - above the 50% guideline.')
          },
          {
            id: 'affordability', label: 'Income vs loan amount',
            value: 'INR ' + nf(loan) + ' loan at ' + burden + '% of INR ' + nf(income * 12) + ' annual income',
            threshold: '60% of annual income or less',
            pts: aff, max: 25,
            sentence: 'A loan of INR ' + nf(loan) + ' is ' + burden + '% of your INR ' + nf(income * 12) + ' annual income (' + aff + ' of 25 points; the policy limit is 60%).'
          },
          {
            id: 'employment_stability', label: 'Employment stability',
            value: v.employment_type === 'salaried' ? 'Salaried' : v.employment_type === 'self_employed' ? 'Self-employed' : 'Gig / informal',
            threshold: 'Salaried or established self-employment',
            pts: stab, max: 10,
            sentence: 'Employment type adds ' + stab + ' of 10 stability points (salaried 10, self-employed 7, gig 4).'
          }
        ];

        // signed contributions around the mid-point of each factor's range
        factors.forEach((f) => { f.contrib2 = 2 * f.pts - f.max; });

        // --- counterfactual: smallest single-input change to cross the next threshold
        const nextThreshold = total < declineBelow ? declineBelow : (total < approve ? approve : null);
        let cf = null;
        if (nextThreshold !== null) {
          const cands = [];
          for (let x = m + 1; x <= 36; x++) {
            const t = scoreBank(Object.assign({}, v, { repayment_months: x }));
            if (t >= nextThreshold) { cands.push({ steps: x - m, sentence: 'If repayment history were ' + x + ' on-time months (instead of ' + m + '), the score reaches ' + t + ' and the outcome becomes ' + bankWord(t) + '.', field: 'repayment_months', from: m, to: x }); break; }
          }
          for (let x = u - 1; x >= 0; x--) {
            const t = scoreBank(Object.assign({}, v, { credit_utilisation_pct: x }));
            if (t >= nextThreshold) { cands.push({ steps: u - x, sentence: 'If credit utilisation were ' + x + '% (instead of ' + u + '%), the score reaches ' + t + ' and the outcome becomes ' + bankWord(t) + '.', field: 'credit_utilisation_pct', from: u, to: x }); break; }
          }
          for (let x = income + 1000; x <= 100000; x += 1000) {
            const t = scoreBank(Object.assign({}, v, { monthly_income: x }));
            if (t >= nextThreshold) { cands.push({ steps: Math.ceil((x - income) / 1000), sentence: 'If monthly income were INR ' + nf(x) + ' (instead of INR ' + nf(income) + '), the score reaches ' + t + ' and the outcome becomes ' + bankWord(t) + '.', field: 'monthly_income', from: income, to: x }); break; }
          }
          for (let x = loan - 5000; x >= 10000; x -= 5000) {
            const t = scoreBank(Object.assign({}, v, { loan_amount: x }));
            if (t >= nextThreshold) { cands.push({ steps: Math.ceil((loan - x) / 5000), sentence: 'If the loan amount were INR ' + nf(x) + ' (instead of INR ' + nf(loan) + '), the score reaches ' + t + ' and the outcome becomes ' + bankWord(t) + '.', field: 'loan_amount', from: loan, to: x }); break; }
          }
          cands.sort((a, b) => a.steps - b.steps);
          if (cands.length) cf = { kind: 'reach_threshold', sentence: cands[0].sentence, field: cands[0].field, from: cands[0].from, to: cands[0].to };
        }
        if (!cf) {
          // already APPROVED: nearest downgrade, or a stability statement
          let head = 'The score is ' + (total - approve) + ' points above the ' + approve + '-point approval threshold.';
          let down = null;
          for (let x = m - 1; x >= 0; x--) {
            const t = scoreBank(Object.assign({}, v, { repayment_months: x }));
            if (t < approve) { down = { steps: m - x, sentence: 'If repayment history were ' + x + ' on-time months (instead of ' + m + '), the score would fall to ' + t + ' and the outcome would become ' + bankWord(t) + '.', field: 'repayment_months', from: m, to: x }; break; }
          }
          cf = down
            ? { kind: 'headroom', sentence: head + ' ' + down.sentence, field: down.field, from: down.from, to: down.to }
            : { kind: 'stable', sentence: head + ' No single-input change in the tested range would reverse it.' };
        }

        const margin = outcome === 'APPROVED' ? total - approve : outcome === 'DECLINED' ? declineBelow - total : Math.min(total - declineBelow, approve - total);
        const conf = marginBand(margin);
        let plain;
        if (outcome === 'APPROVED') plain = 'Approved under policy ' + POLICIES.bank_credit.id + ' v' + POLICIES.bank_credit.version + ' - score ' + total + '/100 meets the ' + approve + '-point approval threshold. An officer counter-signs before disbursal.';
        else if (outcome === 'REFERRED') plain = 'Referred to a loan officer under policy ' + POLICIES.bank_credit.id + ' v' + POLICIES.bank_credit.version + ' - score ' + total + '/100 sits between the ' + declineBelow + '-point decline line and the ' + approve + '-point approval line. No final decision is issued until an officer reviews it.';
        else plain = 'Not approved under policy ' + POLICIES.bank_credit.id + ' v' + POLICIES.bank_credit.version + ' - score ' + total + '/100 is below the ' + declineBelow + '-point threshold. You can ask why or object with the reference below.';

        return {
          outcome, label,
          tone: outcome === 'APPROVED' ? 'ok' : outcome === 'REFERRED' ? 'mid' : 'bad',
          plain, score: total,
          thresholds: { approve: approve, decline_below: declineBelow },
          scoreCaption: 'Score out of 100 (threshold ' + approve + ')',
          factors: factors,
          counterfactual: cf,
          confidence: conf,
          humanReview: {
            required: true,
            status: 'PENDING_OFFICER_SIGNOFF',
            role: 'Loan officer',
            note: 'No adverse or referred outcome becomes final without an officer sign-off; a 10% sample of approvals is also audited.'
          }
        };
      }
    },

    triage: {
      id: 'triage',
      name: 'Healthcare triage - OPD / emergency priority',
      org: 'Clinic or small hospital',
      model: { id: 'dr-scorecard-v1.0/triage', type: 'transparent acuity scorecard (synthetic demo)' },
      dirLabels: { supports: 'raises priority', opposes: 'lowers priority' },
      limits: 'Synthetic demo, not medical advice. A clinician confirms every priority before a patient is routed.',
      fields: [
        { key: 'spo2', label: 'Oxygen saturation (SpO2)', type: 'range', min: 85, max: 100, step: 1, value: 90, fmt: 'pct', hint: 'Normal 95-100%.' },
        { key: 'respiratory_rate', label: 'Breathing rate', type: 'range', min: 10, max: 40, step: 1, value: 25, fmt: 'per_min', hint: 'Breaths per minute; normal 12-20.' },
        { key: 'systolic_bp', label: 'Systolic blood pressure', type: 'range', min: 80, max: 200, step: 5, value: 118, fmt: 'mmhg', hint: 'Normal 90-160 mmHg in this model.' },
        { key: 'age', label: 'Age', type: 'range', min: 18, max: 90, step: 1, value: 46, fmt: 'years', hint: 'Age risk weighting starts at 60.' },
        { key: 'symptom_severity', label: 'Reported symptom severity', type: 'range', min: 1, max: 10, step: 1, value: 7, fmt: 'score10', hint: '1 = mild, 10 = severe.' }
      ],
      evaluate(v) {
        const hyp = (100 - v.spo2) * 4;
        const resp = Math.max(0, v.respiratory_rate - 12) * 2;
        const bp = v.systolic_bp < 90 ? (90 - v.systolic_bp) * 2 : v.systolic_bp > 160 ? Math.floor((v.systolic_bp - 160) / 2) : 0;
        const ageRisk = v.age >= 70 ? 6 : v.age >= 60 ? 3 : 0;
        const sev = (v.symptom_severity - 1) * 3;
        const total = Math.min(100, hyp + resp + bp + ageRisk + sev);
        const t1 = 55, t2 = 30;
        let outcome, label;
        if (total >= t1) { outcome = 'PRIORITY_1'; label = 'Priority 1 - see a clinician now'; }
        else if (total >= t2) { outcome = 'PRIORITY_2'; label = 'Priority 2 - see a clinician soon'; }
        else { outcome = 'PRIORITY_3'; label = 'Priority 3 - routine appointment'; }

        const factors = [
          { id: 'oxygen_saturation', label: 'Oxygen saturation', value: v.spo2 + '% SpO2', threshold: '95% or above', pts: hyp, baseline: 8,
            sentence: 'Oxygen saturation is ' + v.spo2 + '% (' + (100 - v.spo2) + ' points below 100%), adding ' + hyp + ' acuity points.' },
          { id: 'respiratory_rate', label: 'Breathing rate', value: v.respiratory_rate + ' breaths/min', threshold: '12-20 per minute', pts: resp, baseline: 8,
            sentence: 'Breathing rate is ' + v.respiratory_rate + ' per minute, adding ' + resp + ' acuity points above the 12/min baseline.' },
          { id: 'blood_pressure', label: 'Blood pressure', value: v.systolic_bp + ' mmHg systolic', threshold: '90-160 mmHg', pts: bp, baseline: 0,
            sentence: bp === 0 ? 'Systolic blood pressure is ' + v.systolic_bp + ' mmHg - within the 90-160 normal range (0 points).' : 'Systolic blood pressure is ' + v.systolic_bp + ' mmHg - outside the 90-160 range, adding ' + bp + ' acuity points.' },
          { id: 'age_risk', label: 'Age risk', value: v.age + ' years', threshold: 'weighting starts at 60', pts: ageRisk, baseline: 0,
            sentence: ageRisk === 0 ? 'Age ' + v.age + ' adds no age-risk points (weighting starts at 60).' : 'Age ' + v.age + ' adds ' + ageRisk + ' age-risk points.' },
          { id: 'symptom_severity', label: 'Symptom severity', value: v.symptom_severity + '/10', threshold: '1 = mild, 10 = severe', pts: sev, baseline: 9,
            sentence: 'Reported symptom severity is ' + v.symptom_severity + '/10, adding ' + sev + ' acuity points.' }
        ];
        factors.forEach((f) => { f.max = null; f.contrib2 = 2 * (f.pts - f.baseline); });

        // counterfactual: smallest single change to cross the nearest threshold
        const higher = total < t2 ? t2 : total < t1 ? t1 : null;
        let cf;
        if (higher !== null) {
          const cands = [];
          for (let x = v.spo2 - 1; x >= 85; x--) { const t = scoreTriage(Object.assign({}, v, { spo2: x })); if (t >= higher) { cands.push({ steps: v.spo2 - x, sentence: 'If oxygen saturation were ' + x + '% (instead of ' + v.spo2 + '%), acuity reaches ' + t + ' and the outcome becomes ' + triageWord(t) + '.', field: 'spo2', from: v.spo2, to: x }); break; } }
          for (let x = v.symptom_severity + 1; x <= 10; x++) { const t = scoreTriage(Object.assign({}, v, { symptom_severity: x })); if (t >= higher) { cands.push({ steps: x - v.symptom_severity, sentence: 'If symptom severity were ' + x + '/10 (instead of ' + v.symptom_severity + '/10), acuity reaches ' + t + ' and the outcome becomes ' + triageWord(t) + '.', field: 'symptom_severity', from: v.symptom_severity, to: x }); break; } }
          for (let x = v.respiratory_rate + 1; x <= 40; x++) { const t = scoreTriage(Object.assign({}, v, { respiratory_rate: x })); if (t >= higher) { cands.push({ steps: x - v.respiratory_rate, sentence: 'If breathing rate were ' + x + '/min (instead of ' + v.respiratory_rate + '/min), acuity reaches ' + t + ' and the outcome becomes ' + triageWord(t) + '.', field: 'respiratory_rate', from: v.respiratory_rate, to: x }); break; } }
          cands.sort((a, b) => a.steps - b.steps);
          if (cands.length) cf = { kind: 'reach_threshold', sentence: cands[0].sentence, field: cands[0].field, from: cands[0].from, to: cands[0].to };
          else cf = { kind: 'stable', sentence: 'No single-input change in the tested range would move this outcome to the next priority band.' };
        } else {
          // PRIORITY_1: nearest downgrade
          const low = t1;
          const cands = [];
          for (let x = v.spo2 + 1; x <= 100; x++) { const t = scoreTriage(Object.assign({}, v, { spo2: x })); if (t < low) { cands.push({ steps: x - v.spo2, sentence: 'If oxygen saturation were ' + x + '% (instead of ' + v.spo2 + '%), acuity would fall to ' + t + ' and the outcome would become ' + triageWord(t) + '.', field: 'spo2', from: v.spo2, to: x }); break; } }
          for (let x = v.symptom_severity - 1; x >= 1; x--) { const t = scoreTriage(Object.assign({}, v, { symptom_severity: x })); if (t < low) { cands.push({ steps: v.symptom_severity - x, sentence: 'If symptom severity were ' + x + '/10 (instead of ' + v.symptom_severity + '/10), acuity would fall to ' + t + ' and the outcome would become ' + triageWord(t) + '.', field: 'symptom_severity', from: v.symptom_severity, to: x }); break; } }
          for (let x = v.respiratory_rate - 1; x >= 10; x--) { const t = scoreTriage(Object.assign({}, v, { respiratory_rate: x })); if (t < low) { cands.push({ steps: v.respiratory_rate - x, sentence: 'If breathing rate were ' + x + '/min (instead of ' + v.respiratory_rate + '/min), acuity would fall to ' + t + ' and the outcome would become ' + triageWord(t) + '.', field: 'respiratory_rate', from: v.respiratory_rate, to: x }); break; } }
          cands.sort((a, b) => a.steps - b.steps);
          cf = cands.length
            ? { kind: 'headroom', sentence: 'Acuity is ' + (total - t1) + ' points above the 55-point urgent line. ' + cands[0].sentence, field: cands[0].field, from: cands[0].from, to: cands[0].to }
            : { kind: 'stable', sentence: 'Acuity is ' + (total - t1) + ' points above the 55-point urgent line. No single-input change in the tested range would lower the priority band.' };
        }

        const margin = outcome === 'PRIORITY_1' ? total - t1 : outcome === 'PRIORITY_3' ? t2 - total : Math.min(total - t2, t1 - total);
        const conf = marginBand(margin);
        const plain = outcome === 'PRIORITY_1'
          ? 'Priority 1 (urgent) under triage policy ' + POLICIES.triage.id + ' v' + POLICIES.triage.version + ' - acuity ' + total + '/100 is at or above the 55-point urgent line. A clinician confirms this priority now.'
          : outcome === 'PRIORITY_2'
            ? 'Priority 2 under triage policy ' + POLICIES.triage.id + ' v' + POLICIES.triage.version + ' - acuity ' + total + '/100 sits between 30 and 54. A clinician confirms this priority before routing.'
            : 'Priority 3 (routine) under triage policy ' + POLICIES.triage.id + ' v' + POLICIES.triage.version + ' - acuity ' + total + '/100 is below the 30-point line. A clinician confirms before an appointment is booked.';

        return {
          outcome, label,
          tone: outcome === 'PRIORITY_1' ? 'bad' : outcome === 'PRIORITY_2' ? 'mid' : 'ok',
          plain, score: total,
          thresholds: { priority_1: t1, priority_2: t2 },
          scoreCaption: 'Acuity out of 100 (urgent line ' + t1 + ')',
          factors: factors,
          counterfactual: cf,
          confidence: conf,
          humanReview: {
            required: true,
            status: 'PENDING_CLINICIAN_CONFIRMATION',
            role: 'Triage nurse or doctor',
            note: 'The model only orders the queue. A clinician confirms every priority before a patient is routed.'
          }
        };
      }
    },

    welfare: {
      id: 'welfare',
      name: 'Municipal benefit - state old-age pension screening',
      org: 'Municipal ward office',
      model: { id: 'dr-rules-v1.0/welfare', type: 'deterministic rule check (synthetic demo)' },
      dirLabels: { supports: 'rule met', opposes: 'rule not met' },
      limits: 'Synthetic demo of a published rule-based scheme. No real beneficiary data is processed.',
      fields: [
        { key: 'age', label: 'Applicant age', type: 'range', min: 45, max: 90, step: 1, value: 58, fmt: 'years', hint: 'Rule: 60 years or older.' },
        { key: 'annual_income', label: 'Annual household income', type: 'range', min: 0, max: 300000, step: 5000, value: 72000, fmt: 'inr', hint: 'Rule: INR 60,000 or less.' },
        { key: 'land_acres_x10', label: 'Land holding', type: 'range', min: 0, max: 100, step: 5, value: 15, fmt: 'acres', hint: 'Rule: 2.0 acres or less.' },
        { key: 'bank_linked', label: 'Aadhaar-linked bank account active', type: 'select', value: 'yes', options: [['yes', 'Yes'], ['no', 'No / not yet linked']], hint: 'Missing link gives NEEDS_VERIFICATION, never an automatic rejection.' }
      ],
      evaluate(v) {
        const ageOk = v.age >= 60;
        const incOk = v.annual_income <= 60000;
        const landOk = v.land_acres_x10 <= 20;
        const bankOk = v.bank_linked === 'yes';
        const rules = [
          { id: 'age_rule', label: 'Age rule', value: v.age + ' years old', threshold: '60 years or older', ok: ageOk,
            sentence: 'Age ' + v.age + ' ' + (ageOk ? 'meets' : 'does not meet') + ' the 60-or-older rule.' },
          { id: 'income_rule', label: 'Income rule', value: 'INR ' + nf(v.annual_income) + ' per year', threshold: 'INR 60,000 or less', ok: incOk,
            sentence: 'Annual household income of INR ' + nf(v.annual_income) + ' ' + (incOk ? 'is within' : 'exceeds') + ' the INR 60,000 limit.' },
          { id: 'land_rule', label: 'Land rule', value: (v.land_acres_x10 / 10).toFixed(1) + ' acres', threshold: '2.0 acres or less', ok: landOk,
            sentence: 'Land holding of ' + (v.land_acres_x10 / 10).toFixed(1) + ' acres ' + (landOk ? 'is within' : 'exceeds') + ' the 2.0-acre limit.' },
          { id: 'bank_rule', label: 'Bank account rule', value: bankOk ? 'Aadhaar-linked account active' : 'Aadhaar-linked account not active', threshold: 'active Aadhaar-linked bank account', ok: bankOk,
            sentence: bankOk ? 'An active Aadhaar-linked bank account is on record.' : 'No active Aadhaar-linked bank account yet - the verification desk can help link it.' }
        ];
        const met = rules.filter((r) => r.ok).length;
        let outcome, label, plain;
        if (met === 4) {
          outcome = 'ELIGIBLE'; label = 'Eligible, pending verification';
          plain = 'Meets all four published rules of the old-age pension scheme (' + POLICIES.welfare.id + ' v' + POLICIES.welfare.version + '): age 60+, annual household income INR 60,000 or less, land holding 2.0 acres or less, and an active Aadhaar-linked bank account. A verification officer confirms before the first payment.';
        } else if (ageOk && incOk && landOk && !bankOk) {
          outcome = 'NEEDS_VERIFICATION'; label = 'Needs verification - not a rejection';
          plain = 'Meets the age, income and land rules. The Aadhaar-linked bank account condition is not yet met, so the application goes to the verification desk for help to link it. This is not a rejection.';
        } else {
          outcome = 'NOT_ELIGIBLE'; label = 'Not eligible';
          const failed = rules.filter((r) => !r.ok).map((r) => r.label.toLowerCase().replace(' rule', ''));
          plain = 'Does not meet the published rules of ' + POLICIES.welfare.id + ' v' + POLICIES.welfare.version + ' on: ' + failed.join(', ') + '. The exact rule and threshold are shown below with a route to object.';
        }

        // equal weights (25% each); failed rules listed first
        const ordered = rules.slice().sort((a, b) => (a.ok === b.ok ? 0 : a.ok ? 1 : -1));
        const factors = ordered.map((r, i) => ({
          id: r.id, label: r.label, value: r.value, threshold: r.threshold,
          status: r.ok ? 'met' : 'not_met', direction: r.ok ? 'supports' : 'opposes',
          weight_bp: 2500, sentence: r.sentence
        }));

        let cf;
        if (outcome === 'ELIGIBLE') {
          cf = { kind: 'stable', sentence: 'All four rules are met. Eligibility is re-verified once a year while income and land holding stay within the limits.' };
        } else if (outcome === 'NEEDS_VERIFICATION') {
          cf = { kind: 'rule_fix', sentence: 'If the verification desk links an Aadhaar-linked bank account, the application becomes Eligible.', field: 'bank_linked', from: 'no', to: 'yes' };
        } else if (!ageOk) {
          cf = { kind: 'rule_fix', sentence: 'If the applicant were 60 or older (currently ' + v.age + '), the age rule would be met.', field: 'age', from: v.age, to: 60 };
        } else if (!incOk) {
          cf = { kind: 'rule_fix', sentence: 'If annual household income were INR 60,000 or less (currently INR ' + nf(v.annual_income) + '), the income rule would be met.', field: 'annual_income', from: v.annual_income, to: 60000 };
        } else {
          cf = { kind: 'rule_fix', sentence: 'If land holding were 2.0 acres or less (currently ' + (v.land_acres_x10 / 10).toFixed(1) + ' acres), the land rule would be met.', field: 'land_acres_x10', from: v.land_acres_x10, to: 20 };
        }

        return {
          outcome, label,
          tone: outcome === 'ELIGIBLE' ? 'ok' : outcome === 'NEEDS_VERIFICATION' ? 'mid' : 'bad',
          plain, score: null,
          thresholds: null,
          ruleCheck: { met: met, total: 4 },
          scoreCaption: 'Rules met out of 4',
          factors: factors,
          counterfactual: cf,
          confidence: { band: 'high', index_bp: 9500, note: 'Deterministic rule check - every input is a published rule and no statistical model is involved.' },
          humanReview: {
            required: true,
            status: 'PENDING_VERIFICATION_OFFICER',
            role: 'Block verification officer',
            note: 'A verification officer confirms documents and the bank link before the first payment.'
          }
        };
      }
    },

    hr: {
      id: 'hr',
      name: 'Small-business HR - candidate shortlist',
      org: 'Small business (HR)',
      model: { id: 'dr-scorecard-v1.0/hr', shortType: 'transparent rubric scorecard (synthetic demo)', type: 'transparent rubric scorecard (synthetic demo)' },
      dirLabels: { supports: 'supports shortlisting', opposes: 'counts against shortlisting' },
      limits: 'Synthetic demo. Protected and proxy attributes (name, gender, age, caste, religion, marital status, PIN code) are never inputs.',
      fields: [
        { key: 'experience_years', label: 'Relevant experience', type: 'range', min: 0, max: 15, step: 1, value: 3, fmt: 'years', hint: 'Full score at 8+ years.' },
        { key: 'skills_match_pct', label: 'Skills assessment match', type: 'range', min: 0, max: 100, step: 1, value: 72, fmt: 'pct', hint: 'Share of the role\'s must-have skills demonstrated.' },
        { key: 'interview_score', label: 'Structured interview score', type: 'range', min: 0, max: 100, step: 1, value: 66, fmt: 'score100', hint: 'Same rubric for every candidate.' }
      ],
      evaluate(v) {
        const sk = Math.floor(v.skills_match_pct * 45 / 100);
        const iv = Math.floor(v.interview_score * 31 / 100);
        const ex = Math.min(8, v.experience_years) * 3;
        const total = sk + iv + ex;
        const cut = 68, min = 55;
        let outcome, label;
        if (total >= cut) { outcome = 'SHORTLISTED'; label = 'Shortlisted for recruiter review'; }
        else if (total >= min) { outcome = 'ON_HOLD'; label = 'On hold - recruiter review'; }
        else { outcome = 'NOT_SHORTLISTED'; label = 'Not shortlisted'; }

        const factors = [
          { id: 'skills_match', label: 'Skills match', value: v.skills_match_pct + '% of must-have skills', threshold: 'role rubric', pts: sk, max: 45,
            sentence: 'Skills assessment matches ' + v.skills_match_pct + '% of the role\'s must-have skills (' + sk + ' of 45 points).' },
          { id: 'interview_score', label: 'Structured interview', value: v.interview_score + '/100', threshold: 'role rubric', pts: iv, max: 31,
            sentence: 'Structured interview score is ' + v.interview_score + '/100 (' + iv + ' of 31 points).' },
          { id: 'experience', label: 'Relevant experience', value: v.experience_years + ' years', threshold: '8+ years for full credit', pts: ex, max: 24,
            sentence: v.experience_years + ' years of relevant experience (' + ex + ' of 24 points; full credit at 8 years).' }
        ];
        factors.forEach((f) => { f.contrib2 = 2 * f.pts - f.max; });

        const next = total < min ? min : total < cut ? cut : null;
        let cf;
        if (next !== null) {
          const cands = [];
          for (let x = v.experience_years + 1; x <= 15; x++) { const t = scoreHr(Object.assign({}, v, { experience_years: x })); if (t >= next) { cands.push({ steps: x - v.experience_years, sentence: 'If relevant experience were ' + x + ' years (instead of ' + v.experience_years + '), the score reaches ' + t + ' and the outcome becomes ' + hrWord(t) + '.', field: 'experience_years', from: v.experience_years, to: x }); break; } }
          for (let x = v.skills_match_pct + 1; x <= 100; x++) { const t = scoreHr(Object.assign({}, v, { skills_match_pct: x })); if (t >= next) { cands.push({ steps: x - v.skills_match_pct, sentence: 'If the skills match were ' + x + '% (instead of ' + v.skills_match_pct + '%), the score reaches ' + t + ' and the outcome becomes ' + hrWord(t) + '.', field: 'skills_match_pct', from: v.skills_match_pct, to: x }); break; } }
          for (let x = v.interview_score + 1; x <= 100; x++) { const t = scoreHr(Object.assign({}, v, { interview_score: x })); if (t >= next) { cands.push({ steps: x - v.interview_score, sentence: 'If the interview score were ' + x + '/100 (instead of ' + v.interview_score + '/100), the score reaches ' + t + ' and the outcome becomes ' + hrWord(t) + '.', field: 'interview_score', from: v.interview_score, to: x }); break; } }
          cands.sort((a, b) => a.steps - b.steps);
          cf = cands.length
            ? { kind: 'reach_threshold', sentence: cands[0].sentence, field: cands[0].field, from: cands[0].from, to: cands[0].to }
            : { kind: 'stable', sentence: 'No single-input change in the tested range would cross the next threshold.' };
        } else {
          const down = [];
          for (let x = v.experience_years - 1; x >= 0; x--) { const t = scoreHr(Object.assign({}, v, { experience_years: x })); if (t < cut) { down.push({ steps: v.experience_years - x, sentence: 'If relevant experience were ' + x + ' years (instead of ' + v.experience_years + '), the score would fall to ' + t + ' and the outcome would become ' + hrWord(t) + '.', field: 'experience_years', from: v.experience_years, to: x }); break; } }
          for (let x = v.skills_match_pct - 1; x >= 0; x--) { const t = scoreHr(Object.assign({}, v, { skills_match_pct: x })); if (t < cut) { down.push({ steps: v.skills_match_pct - x, sentence: 'If the skills match were ' + x + '% (instead of ' + v.skills_match_pct + '%), the score would fall to ' + t + ' and the outcome would become ' + hrWord(t) + '.', field: 'skills_match_pct', from: v.skills_match_pct, to: x }); break; } }
          down.sort((a, b) => a.steps - b.steps);
          cf = down.length
            ? { kind: 'headroom', sentence: 'The score is ' + (total - cut) + ' points above the 68-point shortlist threshold. ' + down[0].sentence, field: down[0].field, from: down[0].from, to: down[0].to }
            : { kind: 'stable', sentence: 'The score is ' + (total - cut) + ' points above the 68-point shortlist threshold. No single-input change in the tested range would reverse it.' };
        }

        const margin = outcome === 'SHORTLISTED' ? total - cut : outcome === 'NOT_SHORTLISTED' ? min - total : Math.min(total - min, cut - total);
        const conf = marginBand(margin);
        const plain = outcome === 'SHORTLISTED'
          ? 'Shortlisted under hiring policy ' + POLICIES.hr.id + ' v' + POLICIES.hr.version + ' - score ' + total + '/100 is at or above the 68-point shortlist threshold. A recruiter reviews the file before any next step.'
          : outcome === 'ON_HOLD'
            ? 'On hold under hiring policy ' + POLICIES.hr.id + ' v' + POLICIES.hr.version + ' - score ' + total + '/100 sits between the 55-point minimum and the 68-point shortlist threshold. A recruiter reviews before any next step.'
            : 'Not shortlisted under hiring policy ' + POLICIES.hr.id + ' v' + POLICIES.hr.version + ' - score ' + total + '/100 is below the 55-point minimum.';

        return {
          outcome, label,
          tone: outcome === 'SHORTLISTED' ? 'ok' : outcome === 'ON_HOLD' ? 'mid' : 'bad',
          plain, score: total,
          thresholds: { shortlist: cut, minimum: min },
          scoreCaption: 'Score out of 100 (shortlist at ' + cut + ')',
          factors: factors,
          counterfactual: cf,
          confidence: conf,
          humanReview: {
            required: true,
            status: 'PENDING_RECRUITER_REVIEW',
            role: 'Recruiter',
            note: 'Final hiring decisions are made by people; the model only ranks applications against the same rubric.'
          }
        };
      }
    }
  };

  /* --- compact scorers used for counterfactual searches --- */
  function scoreBank(v) {
    const rep = Math.floor(Math.min(36, v.repayment_months) * 11 / 10);
    const util = Math.floor((100 - v.credit_utilisation_pct) * 25 / 100);
    const burden = Math.floor(v.loan_amount * 100 / (v.monthly_income * 12));
    const aff = clamp(Math.floor((60 - burden) * 25 / 35), 0, 25);
    const stab = v.employment_type === 'salaried' ? 10 : v.employment_type === 'self_employed' ? 7 : 4;
    return rep + util + aff + stab;
  }
  function bankWord(t) { return t >= 62 ? 'Approved, pending officer sign-off' : t >= 48 ? 'Referred to a loan officer' : 'Not approved'; }
  function scoreTriage(v) {
    const hyp = (100 - v.spo2) * 4;
    const resp = Math.max(0, v.respiratory_rate - 12) * 2;
    const bp = v.systolic_bp < 90 ? (90 - v.systolic_bp) * 2 : v.systolic_bp > 160 ? Math.floor((v.systolic_bp - 160) / 2) : 0;
    const ageRisk = v.age >= 70 ? 6 : v.age >= 60 ? 3 : 0;
    const sev = (v.symptom_severity - 1) * 3;
    return Math.min(100, hyp + resp + bp + ageRisk + sev);
  }
  function triageWord(t) { return t >= 55 ? 'Priority 1 - see a clinician now' : t >= 30 ? 'Priority 2 - see a clinician soon' : 'Priority 3 - routine appointment'; }
  function scoreHr(v) {
    return Math.floor(v.skills_match_pct * 45 / 100) + Math.floor(v.interview_score * 31 / 100) + Math.min(8, v.experience_years) * 3;
  }
  function hrWord(t) { return t >= 68 ? 'Shortlisted for recruiter review' : t >= 55 ? 'On hold - recruiter review' : 'Not shortlisted'; }
  function marginBand(margin) {
    const band = margin < 3 ? 'low' : margin < 10 ? 'medium' : 'high';
    return { band: band, index_bp: clamp(5000 + margin * 300, 5000, 9800), note: 'Decision-margin index from the nearest policy threshold (' + margin + ' points).' };
  }

  /* ------------------------------------------------------------
     Receipt assembly (canonical, hashable, PII-free)
     ------------------------------------------------------------ */
  const GENESIS = 'GENESIS';

  function fmtValue(f, v) {
    return v;
  }

  async function buildReceipt(scenarioId, values, seq, prevHash, receiptId, issuedAt) {
    const sc = SCENARIOS[scenarioId];
    const pol = POLICIES[scenarioId];
    const ev = sc.evaluate(values);
    const pHash = await policyHash(scenarioId);

    // weights: proportional to |signed contribution|; equal for welfare (already 2500 each)
    const abs = ev.factors.map((f) => Math.abs(f.contrib2 !== undefined ? f.contrib2 : 1));
    const weights = normaliseWeights(abs);

    // rank: biggest |contribution| first (welfare already ordered: failed rules first)
    const idx = ev.factors.map((f, i) => ({ i: i, a: Math.abs(f.contrib2 !== undefined ? f.contrib2 : 0) }));
    if (scenarioId !== 'welfare') idx.sort((x, y) => y.a - x.a || x.i - y.i);

    const factors = idx.map((o, rank) => {
      const f = ev.factors[o.i];
      const dir = scenarioId === 'welfare' ? f.direction : (f.contrib2 > 0 ? 'supports' : f.contrib2 < 0 ? 'opposes' : 'neutral');
      const out = {
        rank: rank + 1,
        id: f.id,
        label: f.label,
        value: f.value,
        threshold: f.threshold,
        direction: dir,
        weight_bp: weights[o.i],
        sentence: f.sentence
      };
      if (f.status) out.status = f.status;
      return out;
    });

    const decision = {
      outcome: ev.outcome,
      label: ev.label,
      plain: ev.plain,
      policy_id: pol.id,
      policy_version: pol.version,
      policy_hash: pHash
    };
    if (ev.score !== null && ev.score !== undefined) {
      decision.score_bp = ev.score * 100;
      const tb = {};
      Object.keys(ev.thresholds).sort().forEach((k) => { tb[k] = ev.thresholds[k] * 100; });
      decision.thresholds_bp = tb;
    } else if (ev.ruleCheck) {
      decision.rules_met = ev.ruleCheck.met;
      decision.rules_total = ev.ruleCheck.total;
    }

    const receipt = {
      schema: 'decision-receipt/1.0',
      receipt_id: receiptId,
      issued_at: issuedAt,
      scenario: { id: sc.id, name: sc.name, notice: 'Synthetic Demo Scenario' },
      decision: decision,
      model: { id: sc.model.id, type: sc.model.type },
      factors: factors,
      counterfactual: { kind: ev.counterfactual.kind, sentence: ev.counterfactual.sentence },
      human_review: {
        required: ev.humanReview.required,
        status: ev.humanReview.status,
        role: ev.humanReview.role,
        note: ev.humanReview.note
      },
      confidence: { band: ev.confidence.band, index_bp: ev.confidence.index_bp, note: ev.confidence.note },
      appeal: {
        reference: 'OBJ-' + receiptId.slice(-4),
        route: 'Ask why or object at the institution grievance desk; acknowledgement immediately, first response within 2 business days.'
      },
      limits: sc.limits,
      chain: { seq: seq, prev_hash: prevHash }
    };

    const canonical = canonicalize(receipt);         // without hash
    const hash = await sha256Hex(canonical);
    receipt.hash = hash;                              // hash covers every field above
    return { receipt: receipt, evaluation: ev };
  }

  async function verifyReceiptObject(obj) {
    const clone = JSON.parse(JSON.stringify(obj));
    const recorded = typeof clone.hash === 'string' ? clone.hash : '';
    delete clone.hash;
    const canonical = canonicalize(clone);
    const computed = await sha256Hex(canonical);
    return { recorded: recorded, computed: computed, ok: recorded !== '' && recorded === computed, canonical: canonical };
  }

  /* ------------------------------------------------------------
     State
     ------------------------------------------------------------ */
  let state = { scenarioId: 'bank_credit', values: {}, seq: 0, receiptId: '', issuedAt: '', prevHash: GENESIS, receipt: null, chain: [] };
  let verifyState = { originalText: '', originalObj: null, currentObj: null, timer: null };

  function defaultsFor(id) {
    const v = {};
    SCENARIOS[id].fields.forEach((f) => { v[f.key] = f.value; });
    return v;
  }

  /* ------------------------------------------------------------
     Field rendering
     ------------------------------------------------------------ */
  function fmtField(f, val) {
    switch (f.fmt) {
      case 'inr': return 'INR ' + nf(val);
      case 'months': return val + (val === 1 ? ' month' : ' months');
      case 'pct': return val + '%';
      case 'years': return val + (val === 1 ? ' year' : ' years');
      case 'acres': return (val / 10).toFixed(1) + ' acres';
      case 'per_min': return val + ' /min';
      case 'mmhg': return val + ' mmHg';
      case 'score10': return val + ' / 10';
      case 'score100': return val + ' / 100';
      default: return String(val);
    }
  }

  function renderFields() {
    const sc = SCENARIOS[state.scenarioId];
    const wrap = $('#field-list');
    wrap.innerHTML = '';
    sc.fields.forEach((f) => {
      const div = document.createElement('div');
      div.className = 'field';
      if (f.type === 'select') {
        const id = 'f-' + f.key;
        div.innerHTML =
          '<div class="field-top"><label for="' + id + '">' + f.label + '</label></div>' +
          '<select id="' + id + '"></select>' +
          (f.hint ? '<p class="hint">' + f.hint + '</p>' : '');
        const sel = $('select', div);
        f.options.forEach((o) => { const op = document.createElement('option'); op.value = o[0]; op.textContent = o[1]; sel.appendChild(op); });
        sel.value = state.values[f.key];
        sel.addEventListener('change', () => { state.values[f.key] = sel.value; scheduleRefresh(); });
      } else {
        const id = 'f-' + f.key;
        div.innerHTML =
          '<div class="field-top"><label for="' + id + '">' + f.label + '</label><output class="field-val" for="' + id + '">' + fmtField(f, state.values[f.key]) + '</output></div>' +
          '<input id="' + id + '" type="range" min="' + f.min + '" max="' + f.max + '" step="' + f.step + '" value="' + state.values[f.key] + '">' +
          '<div class="range-scale"><span>' + fmtField(f, f.min) + '</span><span>' + fmtField(f, f.max) + '</span></div>' +
          (f.hint ? '<p class="hint">' + f.hint + '</p>' : '');
        const inp = $('input', div);
        const out = $('output', div);
        inp.addEventListener('input', () => {
          state.values[f.key] = Number(inp.value);
          out.textContent = fmtField(f, state.values[f.key]);
          scheduleRefresh();
        });
      }
      wrap.appendChild(div);
    });
  }

  let refreshTimer = null;
  function scheduleRefresh() {
    clearTimeout(refreshTimer);
    refreshTimer = setTimeout(() => refreshCurrent(false), 90);
  }

  /* ------------------------------------------------------------
     Issue / render receipt
     ------------------------------------------------------------ */
  function newReceiptId() {
    const d = new Date();
    return 'DR-' + d.getUTCFullYear() + '-' + pad(d.getUTCMonth() + 1, 2) + '-' + pad(d.getUTCDate(), 2) + '-' + randomHex(8);
  }
  function nowIso() {
    return new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
  }

  async function refreshCurrent(newIssue) {
    if (!hasSubtle) { alert('Web Crypto is unavailable on this page context (it needs HTTPS).'); return; }
    const sc = SCENARIOS[state.scenarioId];
    if (newIssue || !state.receipt) {
      state.seq = state.chain.length + 1;
      state.receiptId = newReceiptId();
      state.issuedAt = nowIso();
      state.prevHash = state.chain.length ? state.chain[state.chain.length - 1].hash : GENESIS;
    }
    const t0 = performance.now();
    const built = await buildReceipt(state.scenarioId, state.values, state.seq, state.prevHash, state.receiptId, state.issuedAt);
    const elapsed = performance.now() - t0;
    state.receipt = built.receipt;
    state.evaluation = built.evaluation;
    state.elapsedMs = elapsed;
    const entry = { seq: state.seq, id: state.receiptId, hash: built.receipt.hash, prev_hash: state.prevHash, outcome: built.receipt.decision.outcome, scenario: state.scenarioId };
    if (state.chain.length && state.chain[state.chain.length - 1].seq === state.seq) state.chain[state.chain.length - 1] = entry;
    else state.chain.push(entry);
    renderReceipt();
    renderLedger();
  }

  function renderReceipt() {
    const r = state.receipt;
    const ev = state.evaluation;
    const sc = SCENARIOS[state.scenarioId];
    const el = $('#receipt');
    el.classList.remove('is-fresh'); void el.offsetWidth; el.classList.add('is-fresh');

    const factorHTML = r.factors.map((f) => {
      const w = (f.weight_bp / 100).toFixed(0);
      const dirTxt = sc.dirLabels[f.direction] || f.direction;
      return '<div class="r-factor dir-' + f.direction + '">' +
        '<span class="rn">' + f.rank + '</span>' +
        '<span class="rs">' + escapeHtml(f.sentence) + '</span>' +
        '<span class="rw">' + w + '%</span>' +
        '<span class="rbar"><i style="width:' + Math.max(4, f.weight_bp / 100) + '%"></i></span>' +
        '<span class="rth"><span class="dir">' + dirTxt + '</span> · threshold: ' + escapeHtml(f.threshold) + '</span>' +
        '</div>';
    }).join('');

    const scoreHTML = ev.score !== null && ev.score !== undefined
      ? '<div class="r-score"><div class="num">' + ev.score + '<small> / 100</small></div><div class="lbl">' + escapeHtml(ev.scoreCaption) + '</div></div>'
      : '<div class="r-score"><div class="num">' + ev.ruleCheck.met + '<small> / ' + ev.ruleCheck.total + '</small></div><div class="lbl">' + escapeHtml(ev.scoreCaption) + '</div></div>';

    const cfNone = r.counterfactual.kind === 'stable' && r.decision.outcome !== 'ELIGIBLE';
    el.innerHTML =
      '<div class="r-band"><span class="r-band-title">DECISION RECEIPT</span><span class="r-band-id">' + r.receipt_id + '</span></div>' +
      '<div class="r-body">' +
        '<div class="r-kicker"><span class="tag">Synthetic Demo Scenario</span><span>' + escapeHtml(sc.org) + '</span><span>·</span><span>' + r.issued_at + '</span></div>' +
        '<div class="r-outcome-row"><div class="r-outcome ' + ev.tone + '">' + escapeHtml(r.decision.label) + '</div>' + scoreHTML + '</div>' +
        '<p class="r-plain">' + escapeHtml(r.decision.plain) + '</p>' +
        '<div class="r-sec-title">What mainly influenced this decision <span>ranked by weight · policy ' + r.decision.policy_id + ' v' + r.decision.policy_version + '</span></div>' +
        '<div class="r-factors">' + factorHTML + '</div>' +
        '<div class="r-sec-title">What would change this outcome</div>' +
        '<div class="r-cf' + (cfNone ? ' is-none' : '') + '"><strong>' + (cfNone ? 'Headroom.' : (r.counterfactual.kind === 'stable' ? 'Stable.' : 'Counterfactual.')) + '</strong> ' + escapeHtml(r.counterfactual.sentence) + '</div>' +
        '<div class="r-meta">' +
          '<div class="box"><div class="k">Human review</div><div class="v"><strong>' + (r.human_review.required ? 'Required' : 'Not required') + '</strong> · ' + escapeHtml(r.human_review.role) + '<br><span class="pill-status">' + r.human_review.status.replace(/_/g, ' ') + '</span></div></div>' +
          '<div class="box"><div class="k">Confidence band</div><div class="v"><strong>' + r.confidence.band + '</strong> · index ' + (r.confidence.index_bp / 100).toFixed(0) + '/100<br><span style="color:#5C6B7E">' + escapeHtml(r.confidence.note) + '</span></div></div>' +
        '</div>' +
        '<div class="r-appeal"><span>Ask why or object &nbsp;→&nbsp; <span class="ref">' + r.appeal.reference + '</span></span><span class="route">' + escapeHtml(r.appeal.route) + '</span></div>' +
      '</div>' +
      '<div class="r-hash-foot"><span>hash <b>' + r.hash.slice(0, 16) + '…' + r.hash.slice(-8) + '</b></span><span>chain #' + r.chain.seq + ' · prev ' + r.chain.prev_hash.slice(0, 10) + '…</span><span>issued in ' + (state.elapsedMs || 0).toFixed(1) + ' ms</span></div>';

    $('#receipt-json').textContent = JSON.stringify(r, null, 2);
  }

  function renderLedger() {
    const rows = state.chain.slice(-6).reverse();
    $('#ledger-count').textContent = state.chain.length + (state.chain.length === 1 ? ' receipt' : ' receipts');
    $('#ledger-rows').innerHTML = rows.map((c, i) =>
      '<div class="ledger-row' + (i === 0 ? ' cur' : '') + '"><span>#' + c.seq + '</span><span><b>' + c.id.replace('DR-', '') + '</b> · ' + c.scenario + ' · ' + c.outcome + '</span><span>' + c.hash.slice(0, 10) + '… ← ' + c.prev_hash.slice(0, 10) + '…</span></div>'
    ).join('') || '<div class="ledger-empty">No receipts yet in this session.</div>';
  }

  function escapeHtml(s) {
    return String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  }

  /* ------------------------------------------------------------
     Verifier
     ------------------------------------------------------------ */
  function loadVerifier(receipt) {
    const pretty = JSON.stringify(receipt, null, 2);
    verifyState.originalText = pretty;
    verifyState.originalObj = JSON.parse(pretty);
    const ta = $('#verify-json');
    ta.value = pretty;
    runVerify();
  }

  let verifyTimer = null;
  function scheduleVerify() { clearTimeout(verifyTimer); verifyTimer = setTimeout(runVerify, 140); }

  async function runVerify() {
    const ta = $('#verify-json');
    const txt = ta.value;
    let obj = null, parseErr = null;
    try { obj = JSON.parse(txt); } catch (e) { parseErr = e; }
    verifyState.currentObj = obj;
    const out = $('#verify-result');

    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
      out.className = 'panel panel-dark verdict is-idle';
      out.innerHTML = '<div class="vd-top"><div class="vd-icon">?</div><div><div class="vd-head">INVALID JSON</div></div></div>' +
        '<p class="vd-sub">The editor does not contain a valid JSON object, so no receipt can be verified.</p>' +
        '<p class="vd-note">' + escapeHtml(parseErr ? String(parseErr.message) : 'Expected a JSON object.') + '</p>';
      return;
    }

    let res;
    try { res = await verifyReceiptObject(obj); }
    catch (e) {
      out.className = 'panel panel-dark verdict is-idle';
      out.innerHTML = '<div class="vd-top"><div class="vd-icon">!</div><div><div class="vd-head">CANNOT HASH</div></div></div><p class="vd-sub">' + escapeHtml(String(e.message || e)) + '</p>';
      return;
    }

    const ok = res.ok;
    const schemaOk = obj.schema === 'decision-receipt/1.0';
    const factorsOk = Array.isArray(obj.factors) && obj.factors.length >= 3 && obj.factors.length <= 5;

    // chain check against the session ledger
    let chainCls = 'na', chainMark = '–', chainWhy = 'This receipt is not in this browser session\'s ledger (imported from elsewhere); chain link not checked.';
    const led = state.chain.find((c) => c.id === obj.receipt_id && c.seq === (obj.chain && obj.chain.seq));
    if (obj.chain && typeof obj.chain === 'object') {
      if (led) {
        const prevEntry = state.chain.find((c) => c.seq === led.seq - 1);
        const expectPrev = led.seq === 1 ? GENESIS : (prevEntry ? prevEntry.hash : null);
        if (expectPrev !== null && obj.chain.prev_hash === expectPrev) { chainCls = 'pass'; chainMark = '✓'; chainWhy = 'prev_hash matches receipt #' + (led.seq - 1) + (led.seq === 1 ? ' genesis' : ''); }
        else { chainCls = 'fail'; chainMark = '✗'; chainWhy = 'prev_hash does not match the preceding receipt in the session ledger.'; }
      }
    }

    // hashes with first differing char highlighted
    const a = res.recorded || '', b = res.computed || '';
    let recHtml, compHtml;
    if (ok) {
      recHtml = '<span class="same">' + escapeHtml(a) + '</span>';
      compHtml = '<span class="same">' + escapeHtml(b) + '</span>';
    } else {
      let k = 0; while (k < Math.min(a.length, b.length) && a[k] === b[k]) k++;
      recHtml = escapeHtml(a.slice(0, k)) + '<span class="mm">' + escapeHtml(a.slice(k, k + 1) || ' ') + '</span>' + escapeHtml(a.slice(k + 1));
      compHtml = escapeHtml(b.slice(0, k)) + '<span class="mm">' + escapeHtml(b.slice(k, k + 1) || ' ') + '</span>' + escapeHtml(b.slice(k + 1));
    }

    // line diff against the original loaded receipt
    let diffHtml = '';
    if (verifyState.originalText) {
      const oldL = verifyState.originalText.split('\n');
      const newL = txt.split('\n');
      const ops = lineDiff(oldL, newL);
      const changed = ops.filter((o) => o.t !== 'same');
      if (changed.length) {
        diffHtml = '<div class="vd-diff"><div class="dh">What changed vs. the original receipt</div>' +
          changed.slice(0, 8).map((o) => '<div class="dl ' + (o.t === 'del' ? 'before' : 'after') + '"><span class="sign">' + (o.t === 'del' ? '−' : '+') + '</span><span>' + escapeHtml(o.s) + '</span></div>').join('') +
          (changed.length > 8 ? '<div class="more">… ' + (changed.length - 8) + ' more changed lines</div>' : '') + '</div>';
      } else {
        diffHtml = '<div class="vd-diff"><div class="dh">What changed vs. the original receipt</div><div class="more" style="padding:8px 11px">No change - the text is identical to the receipt that was issued.</div></div>';
      }
    }

    const hashesBlock =
      '<div class="vd-hashes">' +
        '<div class="vd-hash"><span class="k">Recorded hash</span><span class="v">' + (recHtml || '(missing)') + '</span></div>' +
        '<div class="vd-hash"><span class="k">Recomputed hash</span><span class="v">' + compHtml + '</span></div>' +
      '</div>';

    const checksBlock =
      '<div class="vd-checks">' +
        checkRow('pass', 'Valid JSON object') +
        checkRow(schemaOk ? 'pass' : 'fail', 'Schema decision-receipt/1.0', schemaOk ? '' : 'expected "decision-receipt/1.0"') +
        checkRow(ok ? 'pass' : 'fail', 'Hash matches receipt content', ok ? 'SHA-256 over canonical JSON' : 'content was altered after issue') +
        checkRow(factorsOk ? 'pass' : 'fail', 'Factors present (3–5)') +
        checkRow(chainCls === 'na' ? 'na' : chainCls, 'Chain link (prev_hash)', chainWhy) +
      '</div>';

    if (ok) {
      out.className = 'panel panel-dark verdict is-ok';
      out.innerHTML =
        '<div class="vd-top"><div class="vd-icon">✓</div><div><div class="vd-head">VERIFIED</div></div></div>' +
        '<p class="vd-sub">The receipt is authentic. The recomputed SHA-256 matches the hash recorded at issue.</p>' +
        hashesBlock + checksBlock +
        '<p class="vd-note">Any change to a single character - a digit, a word, the outcome - changes the hash completely and turns this verdict red. Try the <strong>Edit 1 character</strong> button.</p>';
    } else {
      out.className = 'panel panel-dark verdict is-bad';
      out.innerHTML =
        '<div class="vd-top"><div class="vd-icon">✗</div><div><div class="vd-head">TAMPERED</div></div></div>' +
        '<p class="vd-sub">' + (res.recorded ? 'Hash mismatch: the receipt text no longer matches the hash recorded at issue. This receipt would be rejected by any verifier.' : 'The receipt has no hash field, so authenticity cannot be established.') + '</p>' +
        hashesBlock + checksBlock + diffHtml +
        '<p class="vd-note">In production the verifier would also check the institution\'s signature on the log; here the SHA-256 chain alone is the proof.</p>';
    }
  }

  function checkRow(cls, label, why) {
    const mark = cls === 'pass' ? '✓' : cls === 'fail' ? '✗' : '–';
    return '<div class="vd-check ' + cls + '"><span class="m">' + mark + '</span><span>' + escapeHtml(label) + (why ? ' <span class="why">— ' + escapeHtml(why) + '</span>' : '') + '</span></div>';
  }

  /* line-level LCS diff (n is small) */
  function lineDiff(a, b) {
    const n = a.length, m = b.length;
    const dp = Array.from({ length: n + 1 }, () => new Uint16Array(m + 1));
    for (let i = n - 1; i >= 0; i--) for (let j = m - 1; j >= 0; j--) dp[i][j] = a[i] === b[j] ? dp[i + 1][j + 1] + 1 : Math.max(dp[i + 1][j], dp[i][j + 1]);
    const ops = []; let i = 0, j = 0;
    while (i < n && j < m) {
      if (a[i] === b[j]) { ops.push({ t: 'same', s: a[i] }); i++; j++; }
      else if (dp[i + 1][j] >= dp[i][j + 1]) { ops.push({ t: 'del', s: a[i] }); i++; }
      else { ops.push({ t: 'ins', s: b[j] }); j++; }
    }
    while (i < n) { ops.push({ t: 'del', s: a[i] }); i++; }
    while (j < m) { ops.push({ t: 'ins', s: b[j] }); j++; }
    return ops;
  }

  function tamperOneChar() {
    const ta = $('#verify-json');
    let obj;
    try { obj = JSON.parse(ta.value); } catch (e) { ta.value = verifyState.originalText; runVerify(); return; }
    let note = '';
    // Target 1: increment a digit in a factor's numeric value
    if (obj.factors && obj.factors[0] && typeof obj.factors[0].value === 'string') {
      const v = obj.factors[0].value;
      const m = v.match(/\d/);
      if (m) {
        const d = Number(m[0]);
        const nd = (d + 1) % 10;
        obj.factors[0].value = v.slice(0, m.index) + String(nd) + v.slice(m.index + 1);
        note = 'factors[0].value: "' + v + '" → "' + obj.factors[0].value + '" (one digit changed)';
      }
    }
    if (!note && obj.decision && typeof obj.decision.outcome === 'string') {
      const o = obj.decision.outcome;
      const first = o[0];
      const nf2 = first === 'A' ? 'B' : first === 'B' ? 'A' : String.fromCharCode(first.charCodeAt(0) + 1);
      obj.decision.outcome = nf2 + o.slice(1);
      note = 'decision.outcome: "' + o + '" → "' + obj.decision.outcome + '" (one character changed)';
    }
    ta.value = JSON.stringify(obj, null, 2);
    runVerify();
    const msg = $('#copy-msg');
    if (msg) { msg.textContent = note ? 'Edited ' + note : 'Could not find a character to edit'; msg.style.color = '#9A5A17'; setTimeout(() => { msg.textContent = ''; }, 6000); }
  }

  /* ------------------------------------------------------------
     Small-org adoption calculator
     ------------------------------------------------------------ */
  function managedMonthly(n) {
    if (n <= 10000) return 0;
    let cost = 0, idx = 10000;
    const tiers = [[50000, 2.0], [150000, 1.5], [Infinity, 1.0]];
    for (let i = 0; i < tiers.length; i++) {
      const upper = tiers[i][0], rate = tiers[i][1];
      if (n > idx) { const upto = Math.min(n, upper); cost += (upto - idx) * rate; idx = upto; }
    }
    return cost;
  }
  function inr(n) { return '₹' + Math.round(n).toLocaleString('en-IN'); }

  function renderAdopt() {
    const n = Number($('#adopt-decisions').value);
    const org = $('#adopt-org').value;
    const mode = $('#adopt-mode').value;
    $('#adopt-decisions-out').textContent = nf(n);

    const freeIncluded = Math.min(n, 10000);
    const billable = Math.max(0, n - 10000);
    let price, priceNote, plan, tag, lede, cells, bar;

    const publicInterest = ['ngo', 'clinic', 'municipal'].indexOf(org) >= 0;

    if (mode === 'selfhost') {
      plan = 'Open-core · self-hosted';
      price = '₹0';
      priceNote = '<small>/ month, unlimited receipts</small>';
      tag = 'MIT licence · no per-decision fee';
      lede = 'Run the schema, reference adapter and static verifier on your own machine or intranet. You keep every byte; the licence is MIT and the full pipeline is auditable line by line.';
      cells = [
        { k: 'Licence cost', v: '₹0', s: 'MIT · forever' },
        { k: 'Per-decision fee', v: '₹0', s: 'unlimited receipts' },
        { k: 'Onboarding', v: '≈5 min', s: 'clone + one command' }
      ];
      bar = '<div class="as-bar"><span class="free" style="width:100%"></span></div><div class="as-bar-legend"><span><i style="background:var(--teal-b)"></i>All ' + nf(n) + ' receipts self-hosted · ₹0</span></div>';
    } else if (n <= 10000) {
      plan = 'Managed cloud · Free tier';
      price = '₹0';
      priceNote = '<small>/ month for the first 6 months</small>';
      tag = 'Free tier · under 10,000 decisions/month';
      lede = 'Organisations under 10,000 decisions a month get the first 25,000 receipts and six months of the managed tier free. After that the below-list public-interest tier applies at ₹1 per decision (illustrative).';
      cells = [
        { k: 'Now', v: '₹0', s: '25,000 free receipts + 6 months' },
        { k: 'After free period', v: inr(n * 1.0), s: 'at ₹1.00 / decision below-list' },
        { k: 'Onboarding', v: '≈5 min', s: 'no card required' }
      ];
      bar = '<div class="as-bar"><span class="free" style="width:100%"></span></div><div class="as-bar-legend"><span><i style="background:var(--teal-b)"></i>' + nf(freeIncluded) + ' free receipts / month</span><span>free allowance: 25,000 receipts</span></div>';
    } else {
      const cost = managedMonthly(n);
      const eff = cost / n;
      plan = 'Managed cloud · Volume tier';
      price = inr(cost);
      priceNote = '<small>/ month</small>';
      tag = 'Tiered: ₹2.00 → ₹1.50 → ₹1.00 per decision';
      lede = 'The first 10,000 decisions each month are free. Above that, the volume tiers apply only to the billable decisions — with no setup fee and no lock-in to the open-core format.';
      cells = [
        { k: 'Effective rate', v: '₹' + eff.toFixed(2), s: 'per decision' },
        { k: 'Billable decisions', v: nf(billable), s: 'of ' + nf(n) + ' / month' },
        { k: 'Annual (indicative)', v: inr(cost * 12), s: 'at current volume' }
      ];
      const fp = (freeIncluded / n) * 100;
      bar = '<div class="as-bar"><span class="free" style="width:' + fp.toFixed(2) + '%"></span><span class="paid" style="width:' + (100 - fp).toFixed(2) + '%"></span></div>' +
        '<div class="as-bar-legend"><span><i style="background:var(--teal-b)"></i>Free ' + nf(freeIncluded) + '</span><span><i style="background:var(--amber)"></i>Billable ' + nf(billable) + '</span></div>';
    }

    const bullets = [];
    bullets.push('<li><span class="tick">✓</span><span><strong>Free tier:</strong> under 10,000 decisions/month → first 25,000 receipts and 6 months free, then a below-list tier.</span></li>');
    bullets.push('<li><span class="tick">✓</span><span><strong>Zero-integration path:</strong> hosted receipt page, CSV / webhook connector, printable QR receipt — no engineering sprint.</span></li>');
    bullets.push('<li><span class="tick">✓</span><span><strong>Open-source core:</strong> schema, rule templates, reference adapter and verifier under MIT; the paid tier only adds hosting.</span></li>');
    if (publicInterest) bullets.push('<li><span class="tick">✓</span><span><strong>Public-interest eligibility:</strong> NGO / clinic / municipal desk — below-list managed rate and a funded local-language pack.</span></li>');
    bullets.push('<li><span class="tick">✓</span><span><strong>Consortium pricing:</strong> MFIs, cooperatives and NGOs share one deployment at a lower rate; grant-funded local onboarding.</span></li>');

    $('#adopt-summary').innerHTML =
      '<div class="as-top"><div><div class="as-plan">' + plan + '</div><div class="as-price">' + price + ' ' + priceNote + '</div></div><div class="as-tag">' + tag + '</div></div>' +
      '<p class="as-lede">' + lede + '</p>' +
      '<div class="as-grid">' + cells.map((c) => '<div class="as-cell"><div class="k">' + c.k + '</div><div class="v">' + c.v + '</div><div class="s">' + c.s + '</div></div>').join('') + '</div>' +
      bar +
      '<ul class="as-list">' + bullets.join('') + '</ul>' +
      '<p class="fineprint" style="margin-top:12px">Illustrative pilot pricing from the Stage 3 unit-economics model (list API INR 2–4 per decision; unit cost INR 1.2–1.6; ~50–60% gross margin at INR 3). Not an offer; no payment can be made on this page.</p>';
  }

  /* ------------------------------------------------------------
     Wire-up
     ------------------------------------------------------------ */
  function wire() {
    $$('.scenario-tab').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const id = btn.dataset.scenario;
        if (id === state.scenarioId) return;
        $$('.scenario-tab').forEach((b) => { b.classList.toggle('is-active', b === btn); b.setAttribute('aria-selected', b === btn ? 'true' : 'false'); });
        state.scenarioId = id;
        state.values = defaultsFor(id);
        renderFields();
        await refreshCurrent(true);
        loadVerifier(state.receipt);
      });
    });

    $('#btn-issue').addEventListener('click', async () => { await refreshCurrent(true); loadVerifier(state.receipt); });

    $('#btn-copy').addEventListener('click', async () => {
      const text = JSON.stringify(state.receipt, null, 2);
      let done = false;
      try { await navigator.clipboard.writeText(text); done = true; } catch (e) { done = false; }
      if (!done) { const ta = document.createElement('textarea'); ta.value = text; document.body.appendChild(ta); ta.select(); try { done = document.execCommand('copy'); } catch (e2) { done = false; } ta.remove(); }
      const msg = $('#copy-msg'); msg.style.color = done ? '#2E7D5B' : '#B3261E'; msg.textContent = done ? 'Copied receipt JSON ✓' : 'Copy failed — select the JSON below instead';
      setTimeout(() => { msg.textContent = ''; }, 3500);
    });

    $('#btn-download').addEventListener('click', () => {
      const blob = new Blob([JSON.stringify(state.receipt, null, 2)], { type: 'application/json' });
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob); a.download = state.receipt.receipt_id + '.json';
      document.body.appendChild(a); a.click(); setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 500);
    });

    $('#btn-to-verify').addEventListener('click', () => { loadVerifier(state.receipt); document.getElementById('verify').scrollIntoView({ behavior: 'smooth' }); });

    $('#verify-json').addEventListener('input', scheduleVerify);
    $('#btn-verify').addEventListener('click', runVerify);
    $('#btn-tamper').addEventListener('click', tamperOneChar);
    $('#btn-restore').addEventListener('click', () => { $('#verify-json').value = verifyState.originalText; runVerify(); });
    $('#btn-paste-issued').addEventListener('click', () => { loadVerifier(state.receipt); });

    $('#adopt-decisions').addEventListener('input', renderAdopt);
    $('#adopt-org').addEventListener('change', renderAdopt);
    $('#adopt-mode').addEventListener('change', renderAdopt);
    $('#btn-adopt-reset').addEventListener('click', () => { $('#adopt-decisions').value = 4000; $('#adopt-org').value = 'ngo'; $('#adopt-mode').value = 'selfhost'; renderAdopt(); });
  }

  async function init() {
    if (!hasSubtle) {
      const note = document.querySelector('.synthetic-note');
      if (note) note.innerHTML = '<strong>HTTPS required.</strong> Web Crypto (SHA-256) is only available in a secure context — open this page over https:// to use the live hash demo.';
    }
    state.scenarioId = 'bank_credit';
    state.values = defaultsFor('bank_credit');
    wire();
    renderFields();
    renderAdopt();
    if (hasSubtle) {
      await refreshCurrent(true);
      loadVerifier(state.receipt);
    }
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();
