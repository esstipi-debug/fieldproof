"""fieldproof: deterministic forensic intake, oversight, and ablation gates for FDE/FDS."""

from .ablate import evaluate_ablation, evaluate_skill_drills, wilson_lower_95
from .canary import grade_review, inject_canaries
from .canonical import (
    canonical_json_bytes,
    detect_delimiter,
    format_decimal,
    normalize_key_token,
    parse_date_strict,
    parse_decimal,
    sha256_bytes,
    sha256_file,
)
from .intake import render_dossier_md, run_intake, verify_pack
from .preflight import read_tabular_file, run_preflight
from .seal import create_seal, verify_seal
from .trace_audit import audit_trace_vs_effects

__version__ = "0.2.0"

__all__ = [
    "__version__",
    "audit_trace_vs_effects",
    "canonical_json_bytes",
    "create_seal",
    "detect_delimiter",
    "evaluate_ablation",
    "evaluate_skill_drills",
    "format_decimal",
    "grade_review",
    "inject_canaries",
    "normalize_key_token",
    "parse_date_strict",
    "parse_decimal",
    "read_tabular_file",
    "render_dossier_md",
    "run_intake",
    "run_preflight",
    "sha256_bytes",
    "sha256_file",
    "verify_pack",
    "verify_seal",
    "wilson_lower_95",
]
