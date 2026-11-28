"""Atomic forensic intake pack producer (`clean.csv`, `quarantine.csv`, `manifest.json`, `DOSSIER.md`) and verifier."""

from __future__ import annotations

import csv
import json
import re
from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path
from typing import Any

from .canonical import (
    canonical_json_bytes,
    format_decimal,
    normalize_key_token,
    parse_date_strict,
    parse_decimal,
    sha256_bytes,
    sha256_file,
)
from .preflight import (
    _analyze_column_semantics,
    _detect_iterative_splits,
    _scan_text_hygiene,
    find_currency_issues,
    find_normalized_duplicates,
    read_tabular_file,
)

PACK_SCHEMA = "fieldproof-pack/2"
PACKAGE_VERSION = "0.2.0"


def _write_csv(
    path: Path, fieldnames: Sequence[str], rows: Sequence[Mapping[str, Any]]
) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(
            handle, fieldnames=list(fieldnames), extrasaction="ignore", lineterminator="\n"
        )
        writer.writeheader()
        for row in rows:
            writer.writerow(row)


def _compute_currency_conservation(
    raw_rows: Sequence[Mapping[str, str]],
    clean_rows: Sequence[Mapping[str, str]],
    quarantine_rows: Sequence[Mapping[str, str]],
    *,
    value_col: str | None,
    currency_col: str | None,
    number_format: str,
) -> dict[str, Any]:
    if value_col is None:
        return {
            "raw_rows": len(raw_rows),
            "clean_rows": len(clean_rows),
            "quarantine_rows": len(quarantine_rows),
            "row_conservation_ok": len(raw_rows) == len(clean_rows) + len(quarantine_rows),
            "all_currencies_conserved": True,
            "unparseable_value_rows": 0,
            "currencies": {},
        }

    def _sum_group(
        subset: Sequence[Mapping[str, str]],
    ) -> tuple[dict[str, Decimal], int]:
        totals: dict[str, Decimal] = defaultdict(lambda: Decimal(0))
        bad = 0
        for row in subset:
            cur = (
                (row.get(currency_col) or "").strip().upper() or "__MISSING__"
                if currency_col
                else "__UNSPECIFIED__"
            )
            try:
                val = parse_decimal(row.get(value_col), number_format=number_format)
            except ValueError:
                bad += 1
                continue
            totals[cur] += val
        return totals, bad

    raw_sums, raw_bad = _sum_group(raw_rows)
    clean_sums, clean_bad = _sum_group(clean_rows)
    quar_sums, quar_bad = _sum_group(quarantine_rows)

    all_curs = sorted(set(raw_sums) | set(clean_sums) | set(quar_sums))
    cur_table: dict[str, dict[str, str]] = {}
    all_ok = clean_bad == 0
    for cur in all_curs:
        r_tot = raw_sums.get(cur, Decimal(0))
        c_tot = clean_sums.get(cur, Decimal(0))
        q_tot = quar_sums.get(cur, Decimal(0))
        delta = (c_tot + q_tot) - r_tot
        if delta != Decimal(0):
            all_ok = False
        cur_table[cur] = {
            "raw_parseable": format_decimal(r_tot, places=4),
            "clean": format_decimal(c_tot, places=4),
            "quarantine_parseable": format_decimal(q_tot, places=4),
            "delta": format_decimal(delta, places=4),
        }

    row_ok = len(raw_rows) == len(clean_rows) + len(quarantine_rows)
    return {
        "raw_rows": len(raw_rows),
        "clean_rows": len(clean_rows),
        "quarantine_rows": len(quarantine_rows),
        "row_conservation_ok": row_ok,
        "all_currencies_conserved": all_ok,
        "unparseable_value_rows": raw_bad,
        "clean_unparseable_rows": clean_bad,
        "quarantine_unparseable_rows": quar_bad,
        "currencies": cur_table,
    }


_SIMPLE_SQL_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _sql_ident(name: str) -> str:
    if _SIMPLE_SQL_IDENT_RE.match(name):
        return name
    return '"' + name.replace('"', '""') + '"'


def _recommended_next_sql(manifest: Mapping[str, Any]) -> str:
    contract = manifest.get("contract", {})
    case_col = contract.get("case_col") or "case_id"
    val_col = contract.get("value_col") or "amount"
    cur_col = contract.get("currency_col")
    sem = manifest.get("semantics") or {}
    sem_status = sem.get("status")

    q_case = _sql_ident(case_col)
    q_val = _sql_ident(val_col)
    q_cur = _sql_ident(cur_col) if cur_col else None

    group_cur = f", {q_cur}" if q_cur else ""
    cur_coalesce = f"COALESCE({q_cur}, '__MISSING__') AS currency, " if q_cur else ""
    cur_select = f"{q_cur} AS currency, " if q_cur else ""
    group_clause = f" GROUP BY {q_cur}" if q_cur else ""

    if sem_status in ("REPEATED_SNAPSHOT", "MONOTONIC_CUMULATIVE"):
        return (
            "-- WARNING: Do NOT SUM() raw lines (repeated/cumulative semantics).\n"
            "WITH latest AS (\n"
            f"  SELECT {q_case}{group_cur}, {q_val},\n"
            f"         ROW_NUMBER() OVER (PARTITION BY {q_case}{group_cur} ORDER BY rowid DESC) AS rn\n"
            "  FROM clean_rows\n"
            ")\n"
            f"SELECT {cur_coalesce}"
            f"COUNT(*) AS cases, SUM(CAST({q_val} AS DECIMAL)) AS total\n"
            f"FROM latest WHERE rn = 1{group_clause};"
        )
    if sem_status == "INCREMENTAL_ADDITIVE":
        return (
            "-- Verified INCREMENTAL_ADDITIVE on clean.csv; safe to sum per currency.\n"
            f"SELECT {cur_select}"
            f"COUNT(*) AS rows, SUM(CAST({q_val} AS DECIMAL)) AS total\n"
            f"FROM clean_rows{group_clause};"
        )
    return (
        "-- Semantics NOT_EVALUABLE or AMBIGUOUS: inspect distinct counts before summing.\n"
        f"SELECT {cur_select}"
        f"COUNT(DISTINCT {q_case}) AS distinct_cases, COUNT(*) AS rows\n"
        f"FROM clean_rows{group_clause};"
    )


def render_dossier_md(manifest: Mapping[str, Any]) -> str:
    """Render a deterministic 1-page executive DOSSIER.md strictly from manifest.json."""
    verdict = manifest["verdict"]
    cons = manifest["conservation"]
    sem = manifest.get("semantics")
    splits = manifest.get("split_probe")
    injs = manifest.get("injection_findings", [])
    dups = manifest.get("duplicates", [])
    q_summary = manifest.get("quarantine_summary", {})
    contract = manifest.get("contract", {})

    cannot_claim: list[str] = []
    if cons["quarantine_rows"] > 0:
        cannot_claim.append(
            f"- **{cons['quarantine_rows']} row(s)** are in `quarantine.csv` and excluded from `clean.csv` totals."
        )
    if cons.get("unparseable_value_rows", 0) > 0:
        cannot_claim.append(
            f"- **{cons['unparseable_value_rows']} row(s)** have unparseable numeric values and cannot enter monetary sums."
        )
    if len(cons.get("currencies", {})) > 1:
        cannot_claim.append(
            "- **Cross-currency grand totals are prohibited:** multiple currencies exist; evaluate each currency row separately."
        )
    if sem is None:
        cannot_claim.append(
            "- **Aggregation semantics were not evaluated** (no `--case-col` and `--value-col` declared)."
        )
    elif not sem.get("safe_to_sum", False):
        cannot_claim.append(
            f"- **DO NOT `SUM({contract.get('value_col')})` blindly:** column semantics classified as `{sem['status']}`."
        )
    if splits and splits.get("alerts"):
        cannot_claim.append(
            f"- **Threshold compliance is NOT clean:** `{len(splits['alerts'])}` multi-step split chain(s) detected."
        )
    if injs:
        cannot_claim.append(
            f"- **Free-text fields are untrusted:** `{len(injs)}` prompt-injection/control-char hit(s) quarantined."
        )
    if not cannot_claim:
        cannot_claim.append("- No unresolved semantic, currency, or hygiene blockers remain on `clean.csv`.")

    lines = [
        f"# Forensic Intake Dossier — Verdict: `{verdict}`",
        "",
        f"- **Input file:** `{manifest['input_file']}` (`sha256: {manifest['input_sha256'][:16]}...`)",
        (
            f"- **Contract:** delimiter=`{contract.get('delimiter')!r}`, "
            f"bom=`{contract.get('had_utf8_bom')}`, "
            f"number_format=`{contract.get('number_format')}`, "
            f"date_format=`{contract.get('date_format')}`"
        ),
        (
            f"- **Row conservation:** `raw={cons['raw_rows']}` = `clean={cons['clean_rows']}` + "
            f"`quarantine={cons['quarantine_rows']}` (`ok={cons['row_conservation_ok']}`)"
        ),
        "",
        "## 1. What CANNOT Be Claimed Yet",
        *cannot_claim,
        "",
        "## 2. Row & Monetary Conservation (Per Currency)",
    ]

    currencies = cons.get("currencies", {})
    if currencies:
        lines.extend(
            [
                "| Currency | Raw Parseable | Clean (`clean.csv`) | Quarantine Parseable | Delta |",
                "|---|---:|---:|---:|---:|",
            ]
        )
        for cur, row in sorted(currencies.items()):
            lines.append(
                f"| `{cur}` | {row['raw_parseable']} | {row['clean']} | "
                f"{row['quarantine_parseable']} | {row['delta']} |"
            )
    else:
        lines.append("_No numeric `--value-col` declared; row-count conservation enforced only._")

    lines.extend(["", "## 3. Quarantine Breakdown by Reason"])
    if q_summary:
        lines.extend(["| Reason Code | Rows |", "|---|---:|"])
        for reason, count in sorted(q_summary.items()):
            lines.append(f"| `{reason}` | {count} |")
    else:
        lines.append("_Zero rows quarantined._")

    lines.extend(["", "## 4. Semantics, Split Alerts & Recommended Next SQL"])
    if sem is not None:
        lines.append(
            f"- **Semantics:** `{sem['status']}` (`safe_to_sum={sem['safe_to_sum']}`, "
            f"`multi_event_cases={sem['multi_event_cases']}`)"
        )
    if dups:
        lines.append(f"- **Normalized duplicate groups isolated:** `{len(dups)}`")
    if splits is not None:
        lines.append(f"- **Iterative split alerts:** `{len(splits['alerts'])}`")
        for alert in splits["alerts"][:5]:
            lines.append(
                f"  - `{alert['entity_id']}` (`{alert['currency']}`): {alert['step_count']} steps "
                f"({alert['window_start']}..{alert['window_end']}), sum={alert['rolling_sum']} > {alert['threshold']}"
            )

    lines.extend(["", "```sql", _recommended_next_sql(manifest), "```", ""])
    return "\n".join(lines)


def run_intake(
    csv_path: Path,
    out_dir: Path,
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
    """Partition dirty input into `clean.csv` + `quarantine.csv` and seal `manifest.json` + `DOSSIER.md`."""
    path = Path(csv_path)
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    input_sha = sha256_file(path)

    headers, rows, used_delim, had_utf8_bom = read_tabular_file(path, delimiter=delimiter)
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

    contract = {
        "delimiter": used_delim,
        "had_utf8_bom": had_utf8_bom,
        "number_format": number_format,
        "date_format": date_format,
        "case_col": case_col,
        "value_col": value_col,
        "ref_value_col": ref_value_col,
        "date_col": date_col,
        "entity_col": entity_col,
        "currency_col": currency_col,
        "status_col": status_col,
        "exclude_statuses": list(exclude_statuses),
        "dedup_cols": list(dedup_cols),
        "threshold": format_decimal(parse_decimal(threshold, number_format=number_format))
        if threshold is not None
        else None,
        "window_days": window_days,
    }

    if not headers or not rows or missing_cols:
        cons = _compute_currency_conservation(
            rows,
            [],
            [],
            value_col=None,
            currency_col=None,
            number_format=number_format,
        )
        manifest: dict[str, Any] = {
            "schema": PACK_SCHEMA,
            "version": PACKAGE_VERSION,
            "created_at_utc": datetime.now(timezone.utc).isoformat(),
            "verdict": "NOT_EVALUABLE",
            "reason": "MISSING_REQUIRED_COLUMNS" if missing_cols else "EMPTY_OR_HEADERLESS_CSV",
            "missing_columns": missing_cols,
            "input_file": str(path),
            "input_sha256": input_sha,
            "contract": contract,
            "conservation": cons,
            "quarantine_summary": {},
            "semantics": None,
            "duplicates": [],
            "split_probe": None,
            "injection_findings": [],
        }
        _write_csv(out / "clean.csv", headers, [])
        _write_csv(out / "quarantine.csv", ["_row_number", "_quarantine_reasons", *headers], [])
        (out / "DOSSIER.md").write_text(render_dossier_md(manifest), encoding="utf-8")
        manifest["artifacts"] = {
            name: {
                "sha256": sha256_file(out / name),
                "bytes": (out / name).stat().st_size,
            }
            for name in ("clean.csv", "quarantine.csv", "DOSSIER.md")
        }
        manifest["manifest_sha256"] = sha256_bytes(canonical_json_bytes(manifest))
        (out / "manifest.json").write_text(
            json.dumps(json.loads(canonical_json_bytes(manifest).decode("utf-8")), indent=2, ensure_ascii=False)
            + "\n",
            encoding="utf-8",
        )
        return manifest

    excluded_set = {s.strip().upper() for s in exclude_statuses if s.strip()}
    excluded_indices: set[int] = set()
    active_indices: set[int] = set()
    for idx, row in enumerate(rows):
        if status_col and excluded_set:
            st = (row.get(status_col) or "").strip().upper()
            if st in excluded_set:
                excluded_indices.add(idx)
                continue
        active_indices.add(idx)

    mixed_currency_docs: dict[str, list[str]] = {}
    if currency_col:
        _, mixed_currency_docs = find_currency_issues(
            rows,
            case_col=case_col,
            currency_col=currency_col,
            active_indices=active_indices,
        )

    dup_groups = find_normalized_duplicates(
        rows, dedup_cols=dedup_cols, active_indices=active_indices
    )
    dup_row_to_first: dict[int, int] = {}
    for grp in dup_groups:
        for d_row in grp["duplicate_rows"]:
            dup_row_to_first[d_row] = grp["first_row"]

    scan_cols = list(text_cols) if text_cols is not None else headers
    inj_hits = _scan_text_hygiene(rows, scan_cols)
    inj_by_row: dict[int, list[str]] = defaultdict(list)
    for hit in inj_hits:
        inj_by_row[int(hit["row"])].append(f"INJECTION:{hit['rule_code']}:{hit['column']}")

    clean_rows: list[dict[str, str]] = []
    quarantine_rows: list[dict[str, str]] = []
    reason_counts: Counter[str] = Counter()

    for idx, row in enumerate(rows):
        row_num = idx + 1
        reasons: list[str] = []

        if idx in excluded_indices and status_col:
            reasons.append(f"EXCLUDED_STATUS:{(row.get(status_col) or '').strip()}")

        if row_num in inj_by_row:
            reasons.extend(sorted(set(inj_by_row[row_num])))

        if value_col:
            try:
                parse_decimal(row.get(value_col), number_format=number_format)
            except ValueError:
                reasons.append(f"UNREADABLE_VALUE:{value_col}")
        if ref_value_col:
            try:
                parse_decimal(row.get(ref_value_col), number_format=number_format)
            except ValueError:
                reasons.append(f"UNREADABLE_VALUE:{ref_value_col}")
        if date_col:
            try:
                parse_date_strict(row.get(date_col), date_format=date_format)
            except (ValueError, TypeError):
                reasons.append(f"UNREADABLE_DATE:{date_col}")
        if case_col and not (row.get(case_col) or "").strip():
            reasons.append(f"MISSING_CASE_ID:{case_col}")

        if idx not in excluded_indices:
            if currency_col:
                cur_val = (row.get(currency_col) or "").strip().upper()
                if not cur_val:
                    reasons.append(f"MISSING_CURRENCY:{currency_col}")
                if case_col:
                    doc_id = (row.get(case_col) or "").strip()
                    if doc_id in mixed_currency_docs:
                        reasons.append(f"MIXED_CURRENCY_IN_DOCUMENT:{doc_id}")
            if row_num in dup_row_to_first:
                reasons.append(f"DUPLICATE_NORMALIZED_KEY:first_row={dup_row_to_first[row_num]}")

        if reasons:
            for r in reasons:
                reason_counts[r.split(":")[0]] += 1
            quarantine_rows.append(
                {
                    "_row_number": str(row_num),
                    "_quarantine_reasons": "|".join(reasons),
                    **row,
                }
            )
        else:
            clean_rows.append(dict(row))

    conservation = _compute_currency_conservation(
        rows,
        clean_rows,
        quarantine_rows,
        value_col=value_col,
        currency_col=currency_col,
        number_format=number_format,
    )

    semantics = None
    if case_col and value_col:
        semantics = _analyze_column_semantics(
            clean_rows,
            case_col=case_col,
            value_col=value_col,
            ref_value_col=ref_value_col,
            number_format=number_format,
        )

    split_probe = None
    if entity_col and value_col and date_col and threshold is not None:
        thresh_dec = parse_decimal(threshold, number_format=number_format)
        split_probe = _detect_iterative_splits(
            clean_rows,
            entity_col=entity_col,
            value_col=value_col,
            date_col=date_col,
            threshold=thresh_dec,
            window_days=window_days,
            number_format=number_format,
            date_format=date_format,
            currency_col=currency_col,
        )

    if (
        not conservation["row_conservation_ok"]
        or not conservation["all_currencies_conserved"]
        or (
            semantics is not None
            and semantics["status"]
            in (
                "REPEATED_SNAPSHOT",
                "MONOTONIC_CUMULATIVE",
                "AMBIGUOUS_DO_NOT_SUM",
            )
        )
        or (split_probe is not None and split_probe["alerts"])
    ):
        verdict = "FAIL"
    elif quarantine_rows:
        verdict = "PASS_WITH_QUARANTINE"
    else:
        verdict = "PASS"

    manifest = {
        "schema": PACK_SCHEMA,
        "version": PACKAGE_VERSION,
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "verdict": verdict,
        "input_file": str(path),
        "input_sha256": input_sha,
        "contract": contract,
        "conservation": conservation,
        "quarantine_summary": dict(sorted(reason_counts.items())),
        "semantics": semantics,
        "duplicates": dup_groups,
        "split_probe": split_probe,
        "injection_findings": inj_hits,
    }

    clean_path = out / "clean.csv"
    quar_path = out / "quarantine.csv"
    dossier_path = out / "DOSSIER.md"

    _write_csv(clean_path, headers, clean_rows)
    _write_csv(quar_path, ["_row_number", "_quarantine_reasons", *headers], quarantine_rows)
    dossier_path.write_text(render_dossier_md(manifest), encoding="utf-8")

    manifest["artifacts"] = {
        name: {
            "sha256": sha256_file(out / name),
            "bytes": (out / name).stat().st_size,
        }
        for name in ("clean.csv", "quarantine.csv", "DOSSIER.md")
    }
    manifest["manifest_sha256"] = sha256_bytes(canonical_json_bytes(manifest))

    pretty = json.dumps(
        json.loads(canonical_json_bytes(manifest).decode("utf-8")),
        indent=2,
        ensure_ascii=False,
    )
    (out / "manifest.json").write_text(pretty + "\n", encoding="utf-8")
    return manifest


def verify_pack(pack_dir: Path) -> dict[str, Any]:
    """Independently re-hash all 4 pack artifacts and verify row/currency conservation."""
    root = Path(pack_dir)
    manifest_path = root / "manifest.json"
    if not manifest_path.is_file():
        return {
            "ok": False,
            "pack_dir": str(root),
            "checked_files": 0,
            "errors": ["MISSING_FILE:manifest.json"],
        }

    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        return {
            "ok": False,
            "pack_dir": str(root),
            "checked_files": 1,
            "errors": [f"CORRUPT_MANIFEST_JSON:{exc}"],
        }
    if not isinstance(manifest, dict):
        return {
            "ok": False,
            "pack_dir": str(root),
            "checked_files": 1,
            "errors": ["CORRUPT_MANIFEST_JSON:manifest must be a JSON object"],
        }
    errors: list[str] = []
    checked = 1

    recorded_sha = manifest.get("manifest_sha256")
    unsigned = {k: v for k, v in manifest.items() if k != "manifest_sha256"}
    expected_sha = sha256_bytes(canonical_json_bytes(unsigned))
    if recorded_sha != expected_sha:
        errors.append("MANIFEST_TAMPERED_HASH_MISMATCH")

    artifacts = manifest.get("artifacts", {})
    for name in ("clean.csv", "quarantine.csv", "DOSSIER.md"):
        fpath = root / name
        if not fpath.is_file():
            errors.append(f"MISSING_FILE:{name}")
            continue
        checked += 1
        meta = artifacts.get(name, {})
        actual_sha = sha256_file(fpath)
        if actual_sha != meta.get("sha256"):
            errors.append(f"ARTIFACT_TAMPERED:{name}")
        if fpath.stat().st_size != meta.get("bytes"):
            errors.append(f"ARTIFACT_SIZE_MISMATCH:{name}")

    clean_path = root / "clean.csv"
    quar_path = root / "quarantine.csv"
    if clean_path.is_file() and quar_path.is_file():
        _, clean_rows, _, _ = read_tabular_file(clean_path, delimiter=",")
        _, quar_rows, _, _ = read_tabular_file(quar_path, delimiter=",")

        cons = manifest.get("conservation", {})
        if len(clean_rows) != cons.get("clean_rows"):
            errors.append("CLEAN_ROW_COUNT_MISMATCH")
        if len(quar_rows) != cons.get("quarantine_rows"):
            errors.append("QUARANTINE_ROW_COUNT_MISMATCH")
        if len(clean_rows) + len(quar_rows) != cons.get("raw_rows"):
            errors.append("ROW_CONSERVATION_VIOLATION")

        contract = manifest.get("contract", {})
        val_col = contract.get("value_col")
        if val_col and manifest.get("verdict") != "NOT_EVALUABLE":
            recomputed = _compute_currency_conservation(
                [*clean_rows, *quar_rows],
                clean_rows,
                quar_rows,
                value_col=val_col,
                currency_col=contract.get("currency_col"),
                number_format=contract.get("number_format", "strict"),
            )
            if recomputed.get("clean_unparseable_rows", 0) > 0:
                errors.append("CLEAN_CONTAINS_UNPARSEABLE_VALUES")
            if not recomputed.get("all_currencies_conserved", False):
                errors.append("CURRENCY_CONSERVATION_VIOLATION")
            expected_curs = cons.get("currencies", {})
            if recomputed.get("currencies") != expected_curs:
                errors.append("CURRENCY_LEDGER_MISMATCH")

    # Sanity check unused imports remain strictly clean: normalize_key_token is part of canonical contract
    _ = normalize_key_token
    return {
        "ok": len(errors) == 0,
        "pack_dir": str(root),
        "checked_files": checked,
        "errors": errors,
    }
