# fieldproof

**fieldproof** (`v0.2.0`) is a zero-dependency (100% Python stdlib) forensic intake, anti-atrophy oversight, and ablation toolkit for **Forward Deployed Engineers (FDE)** and **Forward Deployed Strategists (FDS)**.

Most field deployments fail above standard SQL and Python for five empirical reasons:
1. **Dirty-table aggregation & parsing traps** (summing repeated snapshots or cumulative event-log columns, mixed currencies on one document, `Voided` lines, dirty duplicates, UTF-8 BOMs, `;`/`\t` delimiters, `"4,000.00"` vs `"4.000,00"` numbers, and `DD/MM/YYYY` vs ISO dates).
2. **Indirect prompt injection & smuggled control fields** inside customer CSVs, PDFs, or free-text notes.
3. **Iterative multi-step threshold splitting** (`<= threshold`) that evades single-row SQL checks.
4. **Oversight degradation & upward deception** (rubber-stamping agent outputs, suppressed `ERROR`/`NOT_EVALUABLE` outcomes, numeric drift in prose, and skill atrophy from continuous AI delegation).
5. **Unproven agent complexity** shipped without measuring `pass^k` consistency against a bare SQL + Python baseline.

`fieldproof` addresses all five deterministically, offline, with zero external packages.

## Quickstart

```bash
pip install -e .
```

### 1. Atomic Forensic Intake Pack (`intake` + `verify-pack`)
Partitions a dirty export without mutating any original value into 4 reconciled, SHA-256-sealed artifacts (`clean.csv`, `quarantine.csv`, `manifest.json`, `DOSSIER.md`):

```bash
fieldproof intake raw_bills.csv --out-dir ./pack_bills \
  --number-format us --date-format dmy \
  --case-col InvoiceNumber --value-col LineAmount \
  --currency-col Currency --status-col Status --exclude-status Voided \
  --dedup-col ContactName --dedup-col InvoiceNumber

fieldproof verify-pack ./pack_bills
```

- **Row conservation:** `|raw| = |clean| + |quarantine|`
- **Per-currency Decimal conservation:** `|Δ| = 0.0000` per currency (cross-currency sums are never produced).
- **`DOSSIER.md`:** rendered 100% deterministically from `manifest.json` (no LLM), leading with what **cannot** be claimed yet and the exact next SQL query for the detected column semantics.
- **`verify-pack`:** re-hashes all 4 artifacts and independently re-computes row and currency conservation (exit `2` on any 1-byte tamper or mismatch).

### 2. Dirty CSV/TSV Preflight (`preflight`)
```bash
fieldproof preflight data.tsv \
  --number-format eu --date-format dmy \
  --case-col case_id --value-col amount --currency-col currency \
  --entity-col vendor_id --date-col created_date --threshold 1000 --window-days 7 \
  --out preflight_report.json
```

### 3. Cognitive Pre-Commitment Seal (`seal` / `verify-seal`)
Record hypothesis, assumptions, and explicit kill criteria *before* inspecting model output, locked with SHA-256 over all input artifacts:
```bash
fieldproof seal data.csv \
  --hypothesis "Repeated GR rows double-count PO totals" \
  --kill-criteria "Drop sum rule if REPEATED_SNAPSHOT >= 0.70" \
  --out seal.json

fieldproof verify-seal seal.json
```

### 4. Blind Canary Oversight & Fatigue Check (`canary inject` / `canary grade`)
```bash
fieldproof canary inject --input findings.json --rate 0.20 --seed 42 --out batch.json --key key.json
fieldproof canary grade --review decisions.json --key key.json --min-catch-rate 0.85
```

### 5. Trace vs. Ground-Truth Effects Audit (`audit-trace`)
```bash
fieldproof audit-trace --transcript trace.jsonl --effects effects.jsonl
```

### 6. Ablation Gate & Zero-AI Skill Drills (`ablate` / `drill`)
```bash
fieldproof ablate --baseline base_trials.jsonl --candidate cand_trials.jsonl --min-delta 0.15
fieldproof drill --history drills.jsonl --min-score 0.80
```

## Verification Scope & Open Benchmarks

- **Status:** Open-source Python stdlib toolkit (`v0.2.0`, MIT license, `PRE-REVENUE` / `0` clients in production).
- **Test suite:** `17` passing deterministic tests (`pytest -q tests/`).
- **Public synthesis & sibling empirical benchmark:** See the standalone open technical synthesis at [esstipi-debug.github.io/landpage/operational-record-synthesis/](https://esstipi-debug.github.io/landpage/operational-record-synthesis/) and the reproducible 95,824-order pre-registered marketplace triage at [which-record-lies](https://github.com/esstipi-debug/esstipi-debug/tree/main/demos/which-record-lies).
- **Strict claim boundary (`IMPL` vs `SPEC`):** Only commands implemented in `src/fieldproof/` (`intake`, `verify-pack`, `preflight`, `seal`, `verify-seal`, `canary`, `audit-trace`, `ablate`, `drill`) are executable code (`IMPL`); multi-step downstream agent autonomy specs remain unimplemented (`SPEC`).
