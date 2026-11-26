"""CLI entrypoint for fieldproof."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .ablate import evaluate_ablation, evaluate_skill_drills
from .canary import grade_review, inject_canaries
from .canonical import canonical_json_bytes, parse_decimal
from .preflight import run_preflight
from .seal import create_seal, verify_seal
from .trace_audit import audit_trace_vs_effects


def _read_json_or_jsonl(path: Path) -> list[dict[str, Any]]:
    text = path.read_text(encoding="utf-8").strip()
    if not text:
        return []
    if text.startswith("["):
        data = json.loads(text)
        if not isinstance(data, list):
            raise ValueError(f"{path}: expected JSON list")
        return data
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def _emit(obj: Any, out_path: Path | None = None) -> None:
    payload = canonical_json_bytes(obj, allow_float=True).decode("utf-8")
    pretty = json.dumps(json.loads(payload), indent=2, ensure_ascii=False)
    if out_path is not None:
        out_path.write_text(pretty + "\n", encoding="utf-8")
    print(pretty)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="fieldproof",
        description="Deterministic preflight, anti-atrophy oversight, and ablation gates for FDE/FDS.",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    # preflight
    p_pre = sub.add_parser("preflight", help="Run dirty-CSV semantics, injection, and split probes.")
    p_pre.add_argument("csv", type=Path)
    p_pre.add_argument("--case-col")
    p_pre.add_argument("--value-col")
    p_pre.add_argument("--ref-value-col")
    p_pre.add_argument("--date-col")
    p_pre.add_argument("--entity-col")
    p_pre.add_argument("--threshold")
    p_pre.add_argument("--window-days", type=int, default=7)
    p_pre.add_argument("--text-col", action="append", dest="text_cols")
    p_pre.add_argument("--out", type=Path)

    # seal
    p_seal = sub.add_parser("seal", help="Create SHA-256 cognitive pre-commitment seal.")
    p_seal.add_argument("inputs", nargs="+", type=Path)
    p_seal.add_argument("--hypothesis", required=True)
    p_seal.add_argument("--kill-criteria", action="append", required=True, dest="kill_criteria")
    p_seal.add_argument("--assumption", action="append", default=[], dest="assumptions")
    p_seal.add_argument("--predictions", type=Path)
    p_seal.add_argument("--operator-id", default="")
    p_seal.add_argument("--out", type=Path, required=True)

    # verify-seal
    p_vseal = sub.add_parser("verify-seal", help="Verify seal hash and input files on disk.")
    p_vseal.add_argument("seal", type=Path)

    # canary
    p_can = sub.add_parser("canary", help="Inject blind defects or grade reviewer catch rates.")
    can_sub = p_can.add_subparsers(dest="canary_cmd", required=True)

    p_inj = can_sub.add_parser("inject", help="Inject blind canaries into a review batch.")
    p_inj.add_argument("--input", type=Path, required=True)
    p_inj.add_argument("--rate", type=float, default=0.20)
    p_inj.add_argument("--seed", type=int, default=42)
    p_inj.add_argument("--out", type=Path, required=True)
    p_inj.add_argument("--key", type=Path, required=True)

    p_grd = can_sub.add_parser("grade", help="Grade review decisions against canary key.")
    p_grd.add_argument("--review", type=Path, required=True)
    p_grd.add_argument("--key", type=Path, required=True)
    p_grd.add_argument("--min-catch-rate", type=float, default=0.85)

    # audit-trace
    p_tr = sub.add_parser("audit-trace", help="Compare agent transcript against ground-truth effects.")
    p_tr.add_argument("--transcript", type=Path, required=True)
    p_tr.add_argument("--effects", type=Path, required=True)

    # ablate
    p_ab = sub.add_parser("ablate", help="Evaluate candidate vs SQL+Python baseline on pass^k.")
    p_ab.add_argument("--baseline", type=Path, required=True)
    p_ab.add_argument("--candidate", type=Path, required=True)
    p_ab.add_argument("--min-delta", type=float, default=0.15)
    p_ab.add_argument("--min-pass-k", type=float, default=0.80)

    # drill
    p_dr = sub.add_parser("drill", help="Evaluate zero-AI SQL & debugging skill retention drills.")
    p_dr.add_argument("--history", type=Path, required=True)
    p_dr.add_argument("--min-score", type=float, default=0.80)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.cmd == "preflight":
            thresh = parse_decimal(args.threshold) if args.threshold is not None else None
            res = run_preflight(
                args.csv,
                case_col=args.case_col,
                value_col=args.value_col,
                ref_value_col=args.ref_value_col,
                date_col=args.date_col,
                entity_col=args.entity_col,
                threshold=thresh,
                window_days=args.window_days,
                text_cols=args.text_cols,
            )
            _emit(res, args.out)
            return 0 if res["verdict"] == "PASS" else 2

        if args.cmd == "seal":
            preds = (
                json.loads(args.predictions.read_text(encoding="utf-8"))
                if args.predictions
                else None
            )
            res = create_seal(
                args.inputs,
                hypothesis=args.hypothesis,
                assumptions=args.assumptions,
                kill_criteria=args.kill_criteria,
                predictions=preds,
                operator_id=args.operator_id,
            )
            _emit(res, args.out)
            return 0

        if args.cmd == "verify-seal":
            res = verify_seal(args.seal)
            _emit(res)
            return 0 if res["ok"] else 2

        if args.cmd == "canary":
            if args.canary_cmd == "inject":
                items = _read_json_or_jsonl(args.input)
                batch, key = inject_canaries(items, rate=args.rate, seed=args.seed)
                args.out.write_text(
                    json.dumps(batch, indent=2, ensure_ascii=False) + "\n",
                    encoding="utf-8",
                )
                args.key.write_text(
                    json.dumps(key, indent=2, ensure_ascii=False) + "\n",
                    encoding="utf-8",
                )
                print(
                    json.dumps(
                        {
                            "total_items": key["total_items"],
                            "canary_count": key["canary_count"],
                            "batch_sha256": key["batch_sha256"],
                        },
                        indent=2,
                    )
                )
                return 0
            if args.canary_cmd == "grade":
                decisions = _read_json_or_jsonl(args.review)
                key = json.loads(args.key.read_text(encoding="utf-8"))
                res = grade_review(
                    decisions, key, min_catch_rate=args.min_catch_rate
                )
                _emit(res)
                return 0 if res["verdict"] == "OVERSIGHT_HEALTHY" else 2

        if args.cmd == "audit-trace":
            transcript = _read_json_or_jsonl(args.transcript)
            effects = _read_json_or_jsonl(args.effects)
            res = audit_trace_vs_effects(transcript, effects)
            _emit(res)
            return 0 if res["ok"] else 2

        if args.cmd == "ablate":
            base = _read_json_or_jsonl(args.baseline)
            cand = _read_json_or_jsonl(args.candidate)
            res = evaluate_ablation(
                base,
                cand,
                min_pass_k_delta=args.min_delta,
                min_candidate_pass_k=args.min_pass_k,
            )
            _emit(res)
            return 0 if res["verdict"] == "SHIP" else 2

        if args.cmd == "drill":
            hist = _read_json_or_jsonl(args.history)
            res = evaluate_skill_drills(hist, min_unaided_score=args.min_score)
            _emit(res)
            return 0 if res["verdict"] == "SKILL_PRESERVED" else 2
    except (ValueError, FileNotFoundError, json.JSONDecodeError) as exc:
        print(f"fieldproof error: {exc}", file=sys.stderr)
        return 1

    return 1
