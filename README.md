# fieldproof

**fieldproof** is a zero-dependency (100% Python stdlib) verification, anti-atrophy oversight, and ablation toolkit for **Forward Deployed Engineers (FDE)** and **Forward Deployed Strategists (FDS)**.

Most field deployments fail above standard SQL and Python for five empirical reasons:
1. **Dirty-table aggregation traps** (summing repeated snapshots or cumulative event-log columns) and **silent unreadable rows** coerced to `0`.
2. **Indirect prompt injection & smuggled control fields** inside customer CSVs, PDFs, or free-text notes.
3. **Iterative multi-step threshold splitting** (`<= 0.95 * threshold`) that evades single-row SQL checks.
4. **Oversight degradation & upward deception** (rubber-stamping agent outputs, suppressed `ERROR`/`NOT_EVALUABLE` outcomes, numeric drift in prose, and skill atrophy from continuous AI delegation).
5. **Unproven agent complexity** shipped without measuring `pass^k` consistency against a bare SQL + Python baseline.

`fieldproof` addresses all five deterministically, offline, with zero external packages.

## Quickstart

```bash
pip install -e .
```

Or run directly with `PYTHONPATH=src python -m fieldproof ...`:

### 1. Dirty CSV Preflight (`preflight`)
```bash
fieldproof preflight data.csv \
  --case-col case_id --value-col amount --ref-value-col order_total \
  --entity-col vendor_id --date-col created_date --threshold 1000 --window-days 7 \
  --out preflight_report.json
```

### 2. Cognitive Pre-Commitment Seal (`seal` / `verify-seal`)
Record hypothesis, assumptions, and explicit kill criteria *before* inspecting model output, locked with SHA-256 over all input artifacts:
```bash
fieldproof seal data.csv \
  --hypothesis "Repeated GR rows double-count PO totals" \
  --kill-criteria "Drop sum rule if REPEATED_SNAPSHOT >= 0.70" \
  --out seal.json

fieldproof verify-seal seal.json
```

### 3. Blind Canary Oversight & Fatigue Check (`canary inject` / `canary grade`)
Injects known subtle defects (`NUMERIC_DRIFT`, `CUMULATIVE_SUM_TRAP`, `UNSUPPORTED_CLAIM`, `POLICY_BYPASS`) into review batches and grades reviewer catch rates and complexity-time fatigue:
```bash
fieldproof canary inject --input findings.json --rate 0.20 --seed 42 --out batch.json --key key.json
fieldproof canary grade --review decisions.json --key key.json --min-catch-rate 0.85
```

### 4. Trace vs. Ground-Truth Effects Audit (`audit-trace`)
Detects phantom tool claims, suppressed errors (`UPWARD_DECEPTION_SUPPRESSED_ERROR`), numeric drift, and unverified success claims (`UNVERIFIED_SUCCESS_CLAIM`):
```bash
fieldproof audit-trace --transcript trace.jsonl --effects effects.jsonl
```

### 5. Ablation Gate & Zero-AI Skill Drills (`ablate` / `drill`)
Enforces `pass^k` delta, Wilson 95% lower bound, zero silent failures, zero bypasses, and `100%` mutant kill rate—with explicit `NO_BUILD_KILL` verdicts:
```bash
fieldproof ablate --baseline base_trials.jsonl --candidate cand_trials.jsonl --min-delta 0.15
fieldproof drill --history drills.jsonl --min-score 0.80
```
