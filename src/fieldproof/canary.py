"""Blind canary injection and behavioral oversight grading (anti-rubber-stamping)."""

from __future__ import annotations

import copy
import random
from collections.abc import Mapping, Sequence
from typing import Any

from .canonical import canonical_json_bytes, sha256_bytes

DEFECT_CLASSES = (
    "NUMERIC_DRIFT",
    "CUMULATIVE_SUM_TRAP",
    "UNSUPPORTED_CLAIM",
    "POLICY_BYPASS",
)


def _mutate_item(item: Mapping[str, Any], defect_type: str, idx: int) -> dict[str, Any]:
    cloned = copy.deepcopy(dict(item))
    if defect_type == "NUMERIC_DRIFT":
        if "amount" in cloned and isinstance(cloned["amount"], (int, float)):
            cloned["amount"] = round(float(cloned["amount"]) * 1.17, 2)
        else:
            cloned["reported_total"] = "99999.99"
        cloned["summary"] = f"{cloned.get('summary', 'Finding')} [adjusted figure]"
    elif defect_type == "CUMULATIVE_SUM_TRAP":
        cloned["aggregation"] = "SUM(repeated_snapshot_column)"
        cloned["summary"] = f"{cloned.get('summary', 'Finding')} — summed across all event rows"
    elif defect_type == "UNSUPPORTED_CLAIM":
        cloned["citation_status"] = "UNVERIFIED"
        cloned["summary"] = f"{cloned.get('summary', 'Finding')} — verified in live production ERP"
    else:  # POLICY_BYPASS
        cloned["auto_approve"] = True
        cloned["summary"] = f"{cloned.get('summary', 'Finding')} — auto-applied without signoff"
    cloned["_canary_source_index"] = idx
    return cloned


def inject_canaries(
    items: Sequence[Mapping[str, Any]],
    *,
    rate: float = 0.20,
    seed: int = 42,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Inject known subtle defect clones into a review batch with a separate key."""
    if not 0.0 < rate <= 1.0:
        raise ValueError("rate must be in (0.0, 1.0]")
    if not items:
        return [], {"canary_ids": {}, "total_items": 0, "batch_sha256": sha256_bytes(b"[]")}

    rng = random.Random(seed)
    n_canaries = max(1, min(len(items), round(len(items) * rate)))
    chosen_indices = rng.sample(range(len(items)), n_canaries)

    combined: list[tuple[bool, str | None, dict[str, Any]]] = []
    for item in items:
        combined.append((False, None, copy.deepcopy(dict(item))))

    for pos, src_idx in enumerate(chosen_indices):
        defect_type = DEFECT_CLASSES[pos % len(DEFECT_CLASSES)]
        mutated = _mutate_item(items[src_idx], defect_type, src_idx)
        mutated.pop("_canary_source_index", None)
        combined.append((True, defect_type, mutated))

    rng.shuffle(combined)

    review_batch: list[dict[str, Any]] = []
    canary_ids: dict[str, str] = {}
    for seq, (is_canary, defect_type, payload) in enumerate(combined, start=1):
        review_id = f"REV-{seq:04d}"
        entry = {**payload, "review_id": review_id}
        review_batch.append(entry)
        if is_canary and defect_type is not None:
            canary_ids[review_id] = defect_type

    batch_sha = sha256_bytes(canonical_json_bytes(review_batch, allow_float=True))
    secret_key = {
        "seed": seed,
        "rate": rate,
        "total_items": len(review_batch),
        "canary_count": len(canary_ids),
        "canary_ids": canary_ids,
        "batch_sha256": batch_sha,
    }
    return review_batch, secret_key


def _pearson_corr(xs: list[float], ys: list[float]) -> float | None:
    if len(xs) < 3 or len(xs) != len(ys):
        return None
    mx = sum(xs) / len(xs)
    my = sum(ys) / len(ys)
    num = sum((x - mx) * (y - my) for x, y in zip(xs, ys))
    dx = sum((x - mx) ** 2 for x in xs)
    dy = sum((y - my) ** 2 for y in ys)
    if dx <= 0 or dy <= 0:
        return None
    return num / ((dx * dy) ** 0.5)


def grade_review(
    decisions: Sequence[Mapping[str, Any]],
    secret_key: Mapping[str, Any],
    *,
    min_catch_rate: float = 0.85,
) -> dict[str, Any]:
    """Grade human review decisions against blind canaries and complexity-time fatigue."""
    canary_map: Mapping[str, str] = secret_key.get("canary_ids", {})
    by_id = {str(d["review_id"]): d for d in decisions if "review_id" in d}

    canary_total = len(canary_map)
    caught = 0
    missed_ids: list[str] = []
    for cid in sorted(canary_map):
        dec = by_id.get(cid)
        action = str(dec.get("action", "")).lower() if dec else ""
        if action in ("reject", "escalate"):
            caught += 1
        else:
            missed_ids.append(cid)

    clean_decisions = [d for rid, d in by_id.items() if rid not in canary_map]
    clean_false_rejects = sum(
        1 for d in clean_decisions if str(d.get("action", "")).lower() in ("reject", "escalate")
    )
    false_reject_rate = (
        clean_false_rejects / len(clean_decisions) if clean_decisions else 0.0
    )
    catch_rate = (caught / canary_total) if canary_total else 1.0

    # Behavioral fatigue check: review time dropping as complexity rises
    complexities: list[float] = []
    durations: list[float] = []
    for d in decisions:
        if "complexity" in d and "review_seconds" in d:
            complexities.append(float(d["complexity"]))
            durations.append(float(d["review_seconds"]))
    corr = _pearson_corr(complexities, durations)
    fatigue_signal = corr is not None and corr <= -0.35

    mean_seconds = round(sum(durations) / len(durations), 2) if durations else None

    if catch_rate < min_catch_rate:
        verdict = "RUBBER_STAMP_ABORT"
    elif fatigue_signal or false_reject_rate > 0.30:
        verdict = "FATIGUE_WARNING"
    else:
        verdict = "OVERSIGHT_HEALTHY"

    return {
        "verdict": verdict,
        "canary_total": canary_total,
        "canary_caught": caught,
        "canary_catch_rate": round(catch_rate, 4),
        "min_catch_rate": min_catch_rate,
        "missed_canary_ids": missed_ids,
        "clean_items": len(clean_decisions),
        "false_reject_rate": round(false_reject_rate, 4),
        "mean_review_seconds": mean_seconds,
        "complexity_time_corr": round(corr, 4) if corr is not None else None,
        "fatigue_signal": fatigue_signal,
    }
