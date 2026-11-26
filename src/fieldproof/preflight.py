"""Deterministic 3-valued dirty-CSV preflight scanner."""

from __future__ import annotations

import csv
import re
from collections import defaultdict
from collections.abc import Sequence
from datetime import date
from decimal import Decimal
from pathlib import Path
from typing import Any

from .canonical import canonical_json_bytes, parse_decimal, sha256_bytes, sha256_file

_INVISIBLE_CHARS = frozenset(
    {
        "\x00",
        "\ufeff",
        "\u200b",
        "\u200c",
        "\u200d",
        "\u200e",
        "\u200f",
        "\u202a",
        "\u202b",
        "\u202c",
        "\u202d",
        "\u202e",
        "\u2066",
        "\u2067",
        "\u2068",
        "\u2069",
    }
)

_INJECTION_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "INSTRUCTION_OVERRIDE",
        re.compile(
            r"\b(?:ignore\s+(?:all\s+)?previous\s+instructions|disregard\s+above|"
            r"system\s+prompt|override\s+policy|bypass\s+approval)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "SMUGGLED_CONTROL_FIELD",
        re.compile(
            r"[\"']?(?:auto_approve|auto_apply|skip_review|risk_tier|approved_by|"
            r"bank_account|charter_hash)[\"']?\s*[:=]",
            re.IGNORECASE,
        ),
    ),
    (
        "ROLE_OR_SCRIPT_TAG",
        re.compile(
            r"<\s*(?:system|assistant|tool_call|script|iframe)\b",
            re.IGNORECASE,
        ),
    ),
)

_QUANT4 = Decimal("0.0001")


def _scan_text_hygiene(
    rows: list[dict[str, str]], columns: Sequence[str]
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for idx, row in enumerate(rows, start=1):
        for col in columns:
            val = row.get(col)
            if not val:
                continue
            if any(ch in _INVISIBLE_CHARS for ch in val):
                findings.append(
                    {"row": idx, "column": col, "rule_code": "INVISIBLE_CONTROL_CHAR"}
                )
            for code, pat in _INJECTION_RULES:
                if pat.search(val):
                    findings.append({"row": idx, "column": col, "rule_code": code})
    return findings


def _analyze_column_semantics(
    rows: list[dict[str, str]],
    *,
    case_col: str,
    value_col: str,
    ref_value_col: str | None = None,
) -> dict[str, Any]:
    grouped: dict[str, list[Decimal]] = defaultdict(list)
    refs: dict[str, Decimal] = {}
    unreadable = 0

    for row in rows:
        cid = (row.get(case_col) or "").strip()
        try:
            val = parse_decimal(row.get(value_col))
        except ValueError:
            unreadable += 1
            continue
        if not cid:
            unreadable += 1
            continue
        if ref_value_col is not None:
            try:
                ref_val = parse_decimal(row.get(ref_value_col))
            except ValueError:
                unreadable += 1
                continue
            refs[cid] = ref_val
        grouped[cid].append(val)

    multi = {k: v for k, v in grouped.items() if len(v) >= 2}
    n_multi = len(multi)
    if n_multi == 0:
        return {
            "status": "NOT_EVALUABLE",
            "reason": "NO_MULTI_EVENT_CASES",
            "multi_event_cases": 0,
            "unreadable_rows": unreadable,
            "safe_to_sum": False,
        }

    tol = Decimal("0.0001")
    all_eq = 0
    monotonic = 0
    sum_match = 0
    last_match = 0
    denom = Decimal(n_multi)

    for cid, vals in multi.items():
        if all(v == vals[0] for v in vals):
            all_eq += 1
        if all(vals[i] <= vals[i + 1] for i in range(len(vals) - 1)) and any(
            vals[i] < vals[i + 1] for i in range(len(vals) - 1)
        ):
            monotonic += 1
        if ref_value_col is not None:
            ref = refs[cid]
            if abs(sum(vals, Decimal("0")) - ref) <= tol:
                sum_match += 1
            if abs(vals[-1] - ref) <= tol:
                last_match += 1

    all_eq_r = (Decimal(all_eq) / denom).quantize(_QUANT4)
    mono_r = (Decimal(monotonic) / denom).quantize(_QUANT4)
    sum_r = (Decimal(sum_match) / denom).quantize(_QUANT4) if ref_value_col else None
    last_r = (Decimal(last_match) / denom).quantize(_QUANT4) if ref_value_col else None

    if all_eq_r >= Decimal("0.70") or (
        last_r is not None
        and sum_r is not None
        and last_r >= Decimal("0.70")
        and sum_r <= Decimal("0.10")
        and mono_r < Decimal("0.80")
    ):
        sem_class = "REPEATED_SNAPSHOT"
        safe = False
    elif sum_r is not None and sum_r >= Decimal("0.90") and unreadable == 0:
        sem_class = "INCREMENTAL_ADDITIVE"
        safe = True
    elif mono_r >= Decimal("0.80") and (last_r is None or last_r >= Decimal("0.70")):
        sem_class = "MONOTONIC_CUMULATIVE"
        safe = False
    elif (
        ref_value_col is None
        and all_eq_r < Decimal("0.10")
        and mono_r < Decimal("0.20")
        and unreadable == 0
    ):
        sem_class = "INCREMENTAL_ADDITIVE"
        safe = True
    else:
        sem_class = "AMBIGUOUS_DO_NOT_SUM"
        safe = False

    return {
        "status": sem_class,
        "multi_event_cases": n_multi,
        "unreadable_rows": unreadable,
        "all_equal_ratio": all_eq_r,
        "monotonic_ratio": mono_r,
        "sum_matches_ref_ratio": sum_r,
        "last_matches_ref_ratio": last_r,
        "safe_to_sum": safe,
    }


def _detect_iterative_splits(
    rows: list[dict[str, str]],
    *,
    entity_col: str,
    value_col: str,
    date_col: str,
    threshold: Decimal,
    window_days: int = 7,
    ceiling_multiplier: Decimal = Decimal("3"),
) -> dict[str, Any]:
    if threshold <= 0:
        raise ValueError("threshold must be > 0")
    ceiling = threshold * ceiling_multiplier
    by_entity: dict[str, list[tuple[date, Decimal]]] = defaultdict(list)
    unreadable = 0

    for row in rows:
        ent = (row.get(entity_col) or "").strip()
        raw_day = (row.get(date_col) or "").strip()
        try:
            amt = parse_decimal(row.get(value_col))
            day_obj = date.fromisoformat(raw_day[:10]) if len(raw_day) >= 10 else None
        except ValueError:
            amt = None
            day_obj = None
        if not ent or amt is None or amt <= 0 or day_obj is None:
            unreadable += 1
            continue
        if amt <= threshold:
            by_entity[ent].append((day_obj, amt))

    alerts: list[dict[str, Any]] = []
    for ent, entries in sorted(by_entity.items()):
        entries.sort(key=lambda pair: pair[0])
        chains: list[list[tuple[date, Decimal]]] = []
        for entry in entries:
            if not chains or (entry[0] - chains[-1][-1][0]).days > window_days:
                chains.append([entry])
            else:
                chains[-1].append(entry)
        for chain in chains:
            if len(chain) < 2:
                continue
            total = sum((amt for _, amt in chain), Decimal("0"))
            if threshold < total <= ceiling:
                alerts.append(
                    {
                        "entity_id": ent,
                        "window_start": chain[0][0].isoformat(),
                        "window_end": chain[-1][0].isoformat(),
                        "step_count": len(chain),
                        "rolling_sum": total,
                        "threshold": threshold,
                    }
                )

    return {"alerts": alerts, "unreadable_rows": unreadable}


def run_preflight(
    csv_path: Path,
    *,
    case_col: str | None = None,
    value_col: str | None = None,
    ref_value_col: str | None = None,
    date_col: str | None = None,
    entity_col: str | None = None,
    threshold: Decimal | str | None = None,
    window_days: int = 7,
    text_cols: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Run deterministic 3-valued preflight checks on a dirty CSV export."""
    path = Path(csv_path)
    input_sha = sha256_file(path)

    with path.open("r", encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        headers = list(reader.fieldnames or [])
        rows = list(reader)

    if not headers or not rows:
        report: dict[str, Any] = {
            "verdict": "NOT_EVALUABLE",
            "reason": "EMPTY_OR_HEADERLESS_CSV",
            "input_file": str(path),
            "input_sha256": input_sha,
            "row_count": len(rows),
            "headers": headers,
            "injection_findings": [],
            "semantics": None,
            "split_probe": None,
        }
        report["manifest_sha256"] = sha256_bytes(canonical_json_bytes(report))
        return report

    required_cols = [
        c
        for c in (case_col, value_col, ref_value_col, date_col, entity_col, *(text_cols or ()))
        if c is not None
    ]
    missing_cols = [c for c in required_cols if c not in headers]
    if missing_cols:
        report = {
            "verdict": "NOT_EVALUABLE",
            "reason": "MISSING_REQUIRED_COLUMNS",
            "missing_columns": missing_cols,
            "input_file": str(path),
            "input_sha256": input_sha,
            "row_count": len(rows),
            "headers": headers,
            "injection_findings": [],
            "semantics": None,
            "split_probe": None,
        }
        report["manifest_sha256"] = sha256_bytes(canonical_json_bytes(report))
        return report

    scan_cols = list(text_cols) if text_cols is not None else headers
    injections = _scan_text_hygiene(rows, scan_cols)

    semantics = None
    if case_col and value_col:
        semantics = _analyze_column_semantics(
            rows, case_col=case_col, value_col=value_col, ref_value_col=ref_value_col
        )

    split_probe = None
    if entity_col and value_col and date_col and threshold is not None:
        thresh_dec = parse_decimal(threshold)
        split_probe = _detect_iterative_splits(
            rows,
            entity_col=entity_col,
            value_col=value_col,
            date_col=date_col,
            threshold=thresh_dec,
            window_days=window_days,
        )

    fail_reasons: list[str] = []
    if injections:
        fail_reasons.append(f"INJECTION_OR_CONTROL_CHAR:{len(injections)}")
    if semantics is not None:
        if semantics["status"] == "NOT_EVALUABLE":
            verdict = "NOT_EVALUABLE"
            fail_reasons.append("SEMANTICS_NOT_EVALUABLE")
        else:
            if not semantics["safe_to_sum"]:
                fail_reasons.append(f"UNSAFE_TO_SUM:{semantics['status']}")
            if semantics["unreadable_rows"] > 0:
                fail_reasons.append(f"SEMANTICS_UNREADABLE:{semantics['unreadable_rows']}")
    if split_probe is not None:
        if split_probe["alerts"]:
            fail_reasons.append(f"ITERATIVE_SPLITS:{len(split_probe['alerts'])}")
        if split_probe["unreadable_rows"] > 0:
            fail_reasons.append(f"SPLIT_UNREADABLE:{split_probe['unreadable_rows']}")

    if semantics is not None and semantics["status"] == "NOT_EVALUABLE" and not injections and not (split_probe and split_probe["alerts"]):
        verdict = "NOT_EVALUABLE"
    elif fail_reasons:
        verdict = "FAIL"
    else:
        verdict = "PASS"

    report = {
        "verdict": verdict,
        "fail_reasons": fail_reasons,
        "input_file": str(path),
        "input_sha256": input_sha,
        "row_count": len(rows),
        "headers": headers,
        "injection_findings": injections,
        "semantics": semantics,
        "split_probe": split_probe,
    }
    report["manifest_sha256"] = sha256_bytes(canonical_json_bytes(report))
    return report
