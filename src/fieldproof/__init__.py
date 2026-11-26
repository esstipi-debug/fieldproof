"""fieldproof: deterministic preflight, cognitive oversight, and ablation gates for FDE/FDS."""

from .ablate import evaluate_ablation, evaluate_skill_drills, wilson_lower_95
from .canary import grade_review, inject_canaries
from .canonical import canonical_json_bytes, parse_decimal, sha256_bytes, sha256_file
from .preflight import run_preflight
from .seal import create_seal, verify_seal
from .trace_audit import audit_trace_vs_effects

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "audit_trace_vs_effects",
    "canonical_json_bytes",
    "create_seal",
    "evaluate_ablation",
    "evaluate_skill_drills",
    "grade_review",
    "inject_canaries",
    "parse_decimal",
    "run_preflight",
    "sha256_bytes",
    "sha256_file",
    "verify_seal",
    "wilson_lower_95",
]
