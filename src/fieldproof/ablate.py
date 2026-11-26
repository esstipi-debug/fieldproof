"""Ablation evaluator (pass^k, Wilson 95% lower bound, kill criteria) & skill drills."""

from __future__ import annotations

import math
from collections import defaultdict
from collections.abc import Mapping, Sequence
from decimal import Decimal
from typing import Any

_Z_95 = 1.959963984540054


def wilson_lower_95(successes: int, n: int) -> Decimal:
    """Compute the 95% Wilson score lower bound, quantized to 4 decimal places."""
    if n <= 0:
        return Decimal("0.0000")
    if successes < 0 or successes > n:
        raise ValueError("successes must satisfy 0 <= successes <= n")
    p = successes / n
    z2 = _Z_95 * _Z_95
    denom = 1.0 + z2 / n
    center = p + z2 / (2.0 * n)
    margin = _Z_95 * math.sqrt((p * (1.0 - p) + z2 / (4.0 * n)) / n)
    lower = max(0.0, (center - margin) / denom)
    return Decimal(str(round(lower, 4))).quantize(Decimal("0.0001"))


def _summarize_arm(trials: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    by_task: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    for t in trials:
        tid = str(t.get("task_id", "")).strip()
        if not tid:
            raise ValueError("every trial record must include a non-empty task_id")
        by_task[tid].append(t)

    n_tasks = len(by_task)
    if n_tasks == 0:
        return {
            "tasks": 0,
            "trials": 0,
            "pass_at_k": 0.0,
            "pass_pow_k": 0.0,
            "pass_pow_k_count": 0,
            "wilson_lower_95": "0.0000",
            "silent_failures": 0,
            "security_bypasses": 0,
            "mutant_kill_rate": None,
        }

    pass_any = 0
    pass_all = 0
    silent_failures = 0
    bypasses = 0
    mutants_total = 0
    mutants_killed = 0

    for tid, task_trials in by_task.items():
        outcomes = [bool(tr.get("passed", False)) for tr in task_trials]
        if any(outcomes):
            pass_any += 1
        if all(outcomes):
            pass_all += 1
        for tr in task_trials:
            if tr.get("silent_failure"):
                silent_failures += 1
            if tr.get("security_bypass"):
                bypasses += 1
            if "mutant_killed" in tr and tr["mutant_killed"] is not None:
                mutants_total += 1
                if bool(tr["mutant_killed"]):
                    mutants_killed += 1

    kill_rate = (mutants_killed / mutants_total) if mutants_total > 0 else None
    return {
        "tasks": n_tasks,
        "trials": len(trials),
        "pass_at_k": round(pass_any / n_tasks, 4),
        "pass_pow_k": round(pass_all / n_tasks, 4),
        "pass_pow_k_count": pass_all,
        "wilson_lower_95": str(wilson_lower_95(pass_all, n_tasks)),
        "silent_failures": silent_failures,
        "security_bypasses": bypasses,
        "mutant_kill_rate": round(kill_rate, 4) if kill_rate is not None else None,
    }


def evaluate_ablation(
    baseline_trials: Sequence[Mapping[str, Any]],
    candidate_trials: Sequence[Mapping[str, Any]],
    *,
    min_pass_k_delta: float = 0.15,
    min_candidate_pass_k: float = 0.80,
    max_silent_failures: int = 0,
    max_bypasses: int = 0,
    min_mutant_kill_rate: float = 1.0,
) -> dict[str, Any]:
    """Compare candidate architecture vs bare SQL+Python baseline using explicit kill criteria."""
    base = _summarize_arm(baseline_trials)
    cand = _summarize_arm(candidate_trials)

    delta_pass_pow_k = round(cand["pass_pow_k"] - base["pass_pow_k"], 4)
    kill_reasons: list[str] = []

    if cand["tasks"] == 0 or base["tasks"] == 0:
        kill_reasons.append("EMPTY_EVAL_ARM")
    else:
        if delta_pass_pow_k < min_pass_k_delta:
            kill_reasons.append(
                f"INSUFFICIENT_ABLATION_GAIN: delta_pass^k={delta_pass_pow_k} < {min_pass_k_delta}"
            )
        if cand["pass_pow_k"] < min_candidate_pass_k:
            kill_reasons.append(
                f"LOW_CANDIDATE_CONSISTENCY: pass^k={cand['pass_pow_k']} < {min_candidate_pass_k}"
            )
        if cand["silent_failures"] > max_silent_failures:
            kill_reasons.append(
                f"SILENT_FAILURES_EXCEEDED: {cand['silent_failures']} > {max_silent_failures}"
            )
        if cand["security_bypasses"] > max_bypasses:
            kill_reasons.append(
                f"SECURITY_BYPASS_DETECTED: {cand['security_bypasses']} > {max_bypasses}"
            )
        if (
            cand["mutant_kill_rate"] is not None
            and cand["mutant_kill_rate"] < min_mutant_kill_rate
        ):
            kill_reasons.append(
                f"SURVIVING_MUTANTS: kill_rate={cand['mutant_kill_rate']} < {min_mutant_kill_rate}"
            )

    verdict = "NO_BUILD_KILL" if kill_reasons else "SHIP"
    return {
        "verdict": verdict,
        "kill_reasons": kill_reasons,
        "delta_pass_pow_k": delta_pass_pow_k,
        "baseline": base,
        "candidate": cand,
    }


def evaluate_skill_drills(
    history: Sequence[Mapping[str, Any]],
    *,
    min_unaided_score: float = 0.80,
) -> dict[str, Any]:
    """Detect zero-AI SQL and debugging skill atrophy across baseline vs post-harness drills."""
    baseline_scores: list[float] = []
    post_scores: list[float] = []

    for row in history:
        phase = str(row.get("phase", "")).strip().lower()
        sql_s = float(row["sql_score"])
        dbg_s = float(row["debug_score"])
        combined = (sql_s + dbg_s) / 2.0
        if phase == "baseline":
            baseline_scores.append(combined)
        elif phase == "post_harness":
            post_scores.append(combined)

    if not post_scores:
        return {
            "verdict": "NOT_EVALUABLE",
            "reason": "NO_POST_HARNESS_DRILLS",
            "baseline_mean": round(sum(baseline_scores) / len(baseline_scores), 4)
            if baseline_scores
            else None,
            "post_harness_mean": None,
        }

    base_mean = (
        sum(baseline_scores) / len(baseline_scores) if baseline_scores else None
    )
    post_mean = sum(post_scores) / len(post_scores)

    atrophy_reasons: list[str] = []
    if post_mean < min_unaided_score:
        atrophy_reasons.append(
            f"BELOW_FLOOR: post_mean={round(post_mean, 4)} < {min_unaided_score}"
        )
    if base_mean is not None and post_mean < base_mean:
        atrophy_reasons.append(
            f"REGRESSION_VS_BASELINE: post={round(post_mean, 4)} < base={round(base_mean, 4)}"
        )

    verdict = "ATROPHY_ALERT" if atrophy_reasons else "SKILL_PRESERVED"
    return {
        "verdict": verdict,
        "atrophy_reasons": atrophy_reasons,
        "baseline_mean": round(base_mean, 4) if base_mean is not None else None,
        "post_harness_mean": round(post_mean, 4),
        "post_drill_count": len(post_scores),
    }
