"""Deterministic 3-valued dirty-CSV/TSV preflight scanner."""

from __future__ import annotations

import csv
import io
import re
from collections import defaultdict
from collections.abc import Sequence
from datetime import date
from decimal import Decimal
from pathlib import Path
from typing import Any

from .canonical import (
    canonical_json_bytes,
    detect_delimiter,
    normalize_key_token,
    parse_date_strict,
    parse_decimal,
    sha256_bytes,
    sha256_file,
)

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


def read_tabular_file(
    path: Path,
    *,
    delimiter: str | None = None,
) -> tuple[list[str], list[dict[str, str]], str, bool]:
    """Read CSV/TSV with UTF-8 BOM stripping and delimiter detection."""
    raw_bytes = Path(path).read_bytes()
    had_utf8_bom = raw_bytes.startswith(b"\xef\xbb\xbf")
    text = raw_bytes.decode("utf-8-sig")
    delim = detect_delimiter(text, explicit=delimiter)
    reader = csv.DictReader(io.StringIO(text, newline=""), delimiter=delim)
    headers = list(reader.fieldnames or [])
    rows: list[dict[str, str]] = []
    for raw_row in reader:
        cleaned = {
            k: ("" if v is None else str(v))
            for k, v in raw_row.items()
            if k is not None
        }
        rows.append(cleaned)
    return headers, rows, delim, had_utf8_bom


def _scan_text_hygiene(
    rows: Sequence[dict[str, str]],
    columns: Sequence[str],
    *,
    row_numbers: Sequence[int] | None = None,
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for pos, row in enumerate(rows):
        row_num = row_numbers[pos] if row_numbers is not None else pos + 1
        for col in columns:
            val = row.get(col)
            if not val:
                continue
            if any(ch in _INVISIBLE_CHARS for ch in val):
                findings.append(
                    {"row": row_num, "column": col, "rule_code": "INVISIBLE_CONTROL_CHAR"}
                )
            for code, pat in _INJECTION_RULES:
                if pat.search(val):
                    findings.append({"row": row_num, "column": col, "rule_code": code})
    return findings


def _analyze_column_semantics(
    rows: Sequence[dict[str, str]],
    *,
    case_col: str,
    value_col: str,
    ref_value_col: str | None = None,
    number_format: str = "strict",
) -> dict[str, Any]:
    grouped: dict[str, list[Decimal]] = defaultdict(list)
    refs: dict[str, Decimal] = {}
    unreadable = 0

    for row in rows:
        cid = (row.get(case_col) or "").strip()
        try:
            val = parse_decimal(row.get(value_col), number_format=number_format)
        except ValueError:
            unreadable += 1
            continue
        if not cid:
            unreadable += 1
            continue
        if ref_value_col is not None:
            try:
                ref_val = parse_decimal(row.get(ref_value_col), number_format=number_format)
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
            "cases_3plus": 0,
            "unreadable_rows": unreadable,
            "safe_to_sum": False,
        }

    tol = Decimal("0.0001")
    all_eq = 0
    monotonic = 0
    cases_3plus = 0
    monotonic_3plus = 0
    sum_match = 0
    last_match = 0
    denom = Decimal(n_multi)

    for cid, vals in multi.items():
        if all(v == vals[0] for v in vals):
            all_eq += 1
        is_mono = all(vals[i] <= vals[i + 1] for i in range(len(vals) - 1)) and any(
            vals[i] < vals[i + 1] for i in range(len(vals) - 1)
        )
        if is_mono:
            monotonic += 1
        if len(vals) >= 3:
            cases_3plus += 1
            if is_mono:
                monotonic_3plus += 1
        if ref_value_col is not None:
            ref = refs[cid]
            if abs(sum(vals, Decimal(0)) - ref) <= tol:
                sum_match += 1
            if abs(vals[-1] - ref) <= tol:
                last_match += 1

    all_eq_r = (Decimal(all_eq) / denom).quantize(_QUANT4)
    mono_r = (Decimal(monotonic) / denom).quantize(_QUANT4)
    mono_3p_r = (
        (Decimal(monotonic_3plus) / Decimal(cases_3plus)).quantize(_QUANT4)
        if cases_3plus > 0
        else None
    )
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
    elif (ref_value_col is not None and mono_r >= Decimal("0.80") and last_r >= Decimal("0.70")) or (
        ref_value_col is None and mono_3p_r is not None and mono_3p_r >= Decimal("0.80")
    ):
        sem_class = "MONOTONIC_CUMULATIVE"
        safe = False
    elif (
        ref_value_col is None
        and cases_3plus == 0
        and n_multi == 2
        and mono_r >= Decimal("0.80")
        and all_eq_r < Decimal("0.10")
    ):
        sem_class = "MONOTONIC_CUMULATIVE"
        safe = False
    elif (
        ref_value_col is None
        and unreadable == 0
        and all_eq_r < Decimal("0.15")
        and (
            (mono_3p_r is not None and mono_3p_r < Decimal("0.50"))
            or (cases_3plus == 0 and mono_r < Decimal("0.80"))
        )
    ):
        sem_class = "INCREMENTAL_ADDITIVE"
        safe = True
    else:
        sem_class = "AMBIGUOUS_DO_NOT_SUM"
        safe = False

    return {
        "status": sem_class,
        "multi_event_cases": n_multi,
        "cases_3plus": cases_3plus,
        "unreadable_rows": unreadable,
        "all_equal_ratio": all_eq_r,
        "monotonic_ratio": mono_r,
        "monotonic_3plus_ratio": mono_3p_r,
        "sum_matches_ref_ratio": sum_r,
        "last_matches_ref_ratio": last_r,
        "safe_to_sum": safe,
    }


def _detect_iterative_splits(
    rows: Sequence[dict[str, str]],
    *,
    entity_col: str,
    value_col: str,
    date_col: str,
    threshold: Decimal,
    window_days: int = 7,
    ceiling_multiplier: Decimal = Decimal(3),
    number_format: str = "strict",
    date_format: str = "iso",
    currency_col: str | None = None,
) -> dict[str, Any]:
    if threshold <= 0:
        raise ValueError("threshold must be > 0")
    ceiling = threshold * ceiling_multiplier
    by_entity: dict[tuple[str, str], list[tuple[date, Decimal]]] = defaultdict(list)
    unreadable = 0

    for row in rows:
        ent = (row.get(entity_col) or "").strip()
        cur = (row.get(currency_col) or "").strip().upper() if currency_col else "__UNSPECIFIED__"
        if currency_col and not cur:
            unreadable += 1
            continue
        try:
            amt = parse_decimal(row.get(value_col), number_format=number_format)
            day_obj = parse_date_strict(row.get(date_col), date_format=date_format)
        except ValueError:
            amt = None
            day_obj = None
        if not ent or amt is None or amt <= 0 or day_obj is None:
            unreadable += 1
            continue
        if amt <= threshold:
            by_entity[(ent, cur)].append((day_obj, amt))

    alerts: list[dict[str, Any]] = []
    for (ent, cur), entries in sorted(by_entity.items()):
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
            total = sum((amt for _, amt in chain), Decimal(0))
            if threshold < total <= ceiling:
                alerts.append(
                    {
                        "entity_id": ent,
                        "currency": cur,
                        "window_start": chain[0][0].isoformat(),
                        "window_end": chain[-1][0].isoformat(),
                        "step_count": len(chain),
                        "rolling_sum": total,
                        "threshold": threshold,
                    }
                )

    return {"alerts": alerts, "unreadable_rows": unreadable}


def find_currency_issues(
    rows: Sequence[dict[str, str]],
    *,
    case_col: str | None,
    currency_col: str,
    active_indices: set[int] | None = None,
) -> tuple[list[int], dict[str, list[str]]]:
    """Identify blank currency rows and documents with mixed currencies."""
    missing_rows: list[int] = []
    doc_currencies: dict[str, set[str]] = defaultdict(set)

    for idx, row in enumerate(rows):
        if active_indices is not None and idx not in active_indices:
            continue
        cur = (row.get(currency_col) or "").strip().upper()
        if not cur:
            missing_rows.append(idx + 1)
            continue
        if case_col is not None:
            doc = (row.get(case_col) or "").strip()
            if doc:
                doc_currencies[doc].add(cur)

    mixed_docs = {
        doc: sorted(curs) for doc, curs in sorted(doc_currencies.items()) if len(curs) > 1
    }
    return missing_rows, mixed_docs


def find_normalized_duplicates(
    rows: Sequence[dict[str, str]],
    *,
    dedup_cols: Sequence[str],
    active_indices: set[int] | None = None,
) -> list[dict[str, Any]]:
    """Find duplicates after normalizing case, whitespace, punctuation, and leading zeros."""
    if not dedup_cols:
        return []
    seen: dict[str, int] = {}
    groups: dict[str, list[int]] = defaultdict(list)

    for idx, row in enumerate(rows):
        if active_indices is not None and idx not in active_indices:
            continue
        norm_parts = [normalize_key_token(row.get(col, "")) for col in dedup_cols]
        if not any(norm_parts):
            continue
        composite = "::".join(norm_parts)
        row_num = idx + 1
        if composite not in seen:
            seen[composite] = row_num
        else:
            groups[composite].append(row_num)

    return [
        {
            "normalized_key": key,
            "first_row": seen[key],
            "duplicate_rows": dup_rows,
        }
        for key, dup_rows in groups.items()
    ]


def run_preflight(
    csv_path: Path,
    *,
    delimiter: str | None = None,
    number_format: str = "strict",
    date_format: str = "iso",
    case_col: str | None = None,
    value_col: str | None = None,
    ref_value_col: str | None = None,
    date_col: str | None = None,
    entity_col: str | None = None,
    currency_col: str | None = None,
    status_col: str | None = None,
    exclude_statuses: Sequence[str] = (),
    dedup_cols: Sequence[str] = (),
    threshold: Decimal | str | None = None,
    window_days: int = 7,
    text_cols: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Run deterministic 3-valued preflight checks on a dirty CSV/TSV export."""
    path = Path(csv_path)
    input_sha = sha256_file(path)
    headers, rows, used_delim, had_utf8_bom = read_tabular_file(path, delimiter=delimiter)

    if not headers or not rows:
        report: dict[str, Any] = {
            "verdict": "NOT_EVALUABLE",
            "reason": "EMPTY_OR_HEADERLESS_CSV",
            "input_file": str(path),
            "input_sha256": input_sha,
            "delimiter": used_delim,
            "had_utf8_bom": had_utf8_bom,
            "row_count": len(rows),
            "headers": headers,
            "injection_findings": [],
            "excluded_status_rows": 0,
            "currency_check": None,
            "duplicates": [],
            "semantics": None,
            "split_probe": None,
        }
        report["manifest_sha256"] = sha256_bytes(canonical_json_bytes(report))
        return report

    required_cols = [
        c
        for c in (
            case_col,
            value_col,
            ref_value_col,
            date_col,
            entity_col,
            currency_col,
            status_col,
            *dedup_cols,
            *(text_cols or ()),
        )
        if c is not None
    ]
    missing_cols = [c for c in dict.fromkeys(required_cols) if c not in headers]
    if missing_cols:
        report = {
            "verdict": "NOT_EVALUABLE",
            "reason": "MISSING_REQUIRED_COLUMNS",
            "missing_columns": missing_cols,
            "input_file": str(path),
            "input_sha256": input_sha,
            "delimiter": used_delim,
            "had_utf8_bom": had_utf8_bom,
            "row_count": len(rows),
            "headers": headers,
            "injection_findings": [],
            "excluded_status_rows": 0,
            "currency_check": None,
            "duplicates": [],
            "semantics": None,
            "split_probe": None,
        }
        report["manifest_sha256"] = sha256_bytes(canonical_json_bytes(report))
        return report

    excluded_set = {s.strip().upper() for s in exclude_statuses if s.strip()}
    active_indices: set[int] = set()
    active_rows: list[dict[str, str]] = []
    excluded_count = 0
    for idx, row in enumerate(rows):
        if status_col and excluded_set:
            st = (row.get(status_col) or "").strip().upper()
            if st in excluded_set:
                excluded_count += 1
                continue
        active_indices.add(idx)
        active_rows.append(row)

    scan_cols = list(text_cols) if text_cols is not None else headers
    injections = _scan_text_hygiene(rows, scan_cols)

    currency_check = None
    if currency_col:
        missing_cur_rows, mixed_docs = find_currency_issues(
            rows,
            case_col=case_col,
            currency_col=currency_col,
            active_indices=active_indices,
        )
        currency_check = {
            "missing_currency_rows": missing_cur_rows,
            "mixed_currency_documents": mixed_docs,
        }

    duplicates = find_normalized_duplicates(
        rows, dedup_cols=dedup_cols, active_indices=active_indices
    )

    semantics = None
    if case_col and value_col:
        semantics = _analyze_column_semantics(
            active_rows,
            case_col=case_col,
            value_col=value_col,
            ref_value_col=ref_value_col,
            number_format=number_format,
        )

    split_probe = None
    if entity_col and value_col and date_col and threshold is not None:
        thresh_dec = parse_decimal(threshold, number_format=number_format)
        split_probe = _detect_iterative_splits(
            active_rows,
            entity_col=entity_col,
            value_col=value_col,
            date_col=date_col,
            threshold=thresh_dec,
            window_days=window_days,
            number_format=number_format,
            date_format=date_format,
            currency_col=currency_col,
        )

    fail_reasons: list[str] = []
    if injections:
        fail_reasons.append(f"INJECTION_OR_CONTROL_CHAR:{len(injections)}")
    if currency_check is not None:
        if currency_check["missing_currency_rows"]:
            fail_reasons.append(
                f"MISSING_CURRENCY:{len(currency_check['missing_currency_rows'])}"
            )
        if currency_check["mixed_currency_documents"]:
            fail_reasons.append(
                f"MIXED_CURRENCY_DOCS:{len(currency_check['mixed_currency_documents'])}"
            )
    if duplicates:
        dup_row_count = sum(len(g["duplicate_rows"]) for g in duplicates)
        fail_reasons.append(f"NORMALIZED_DUPLICATES:{dup_row_count}")

    if semantics is not None:
        if semantics["status"] == "NOT_EVALUABLE":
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

    if (
        semantics is not None
        and semantics["status"] == "NOT_EVALUABLE"
        and len(fail_reasons) == 1
    ):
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
        "delimiter": used_delim,
        "had_utf8_bom": had_utf8_bom,
        "number_format": number_format,
        "date_format": date_format,
        "row_count": len(rows),
        "excluded_status_rows": excluded_count,
        "headers": headers,
        "injection_findings": injections,
        "currency_check": currency_check,
        "duplicates": duplicates,
        "semantics": semantics,
        "split_probe": split_probe,
    }
    report["manifest_sha256"] = sha256_bytes(canonical_json_bytes(report))
    return report
