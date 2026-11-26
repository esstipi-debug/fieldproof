"""Pre-commitment SHA-256 seals to prevent anchoring bias and label leaking."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .canonical import canonical_json_bytes, sha256_bytes, sha256_file


def create_seal(
    inputs: Sequence[Path],
    *,
    hypothesis: str,
    assumptions: Sequence[str] = (),
    kill_criteria: Sequence[str] = (),
    predictions: Mapping[str, Any] | None = None,
    operator_id: str = "",
) -> dict[str, Any]:
    """Create a tamper-evident pre-commitment seal before viewing model output."""
    hyp = hypothesis.strip()
    if not hyp:
        raise ValueError("hypothesis cannot be empty (cognitive pre-commitment required)")
    kills = [k.strip() for k in kill_criteria if k.strip()]
    if not kills:
        raise ValueError("at least one explicit kill_criteria is required")

    file_hashes: list[dict[str, str]] = []
    for raw_path in inputs:
        p = Path(raw_path)
        if not p.is_file():
            raise FileNotFoundError(f"input file not found: {p}")
        file_hashes.append({"path": str(p), "sha256": sha256_file(p)})

    body: dict[str, Any] = {
        "schema": "fieldproof-seal/1",
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "operator_id": operator_id.strip(),
        "hypothesis": hyp,
        "assumptions": [a.strip() for a in assumptions if a.strip()],
        "kill_criteria": kills,
        "predictions": dict(predictions) if predictions is not None else {},
        "inputs": file_hashes,
    }
    body["seal_sha256"] = sha256_bytes(canonical_json_bytes(body, allow_float=True))
    return body


def verify_seal(seal_path: Path, *, base_dir: Path | None = None) -> dict[str, Any]:
    """Verify seal JSON integrity AND re-hash every referenced input file."""
    p = Path(seal_path)
    data = json.loads(p.read_text(encoding="utf-8"))
    errors: list[str] = []

    recorded_hash = data.get("seal_sha256")
    if not isinstance(recorded_hash, str) or len(recorded_hash) != 64:
        errors.append("MISSING_OR_INVALID_SEAL_HASH")
    else:
        unsigned = {k: v for k, v in data.items() if k != "seal_sha256"}
        expected_hash = sha256_bytes(canonical_json_bytes(unsigned, allow_float=True))
        if recorded_hash != expected_hash:
            errors.append("SEAL_TAMPERED_HASH_MISMATCH")

    root = Path(base_dir) if base_dir is not None else p.parent
    for entry in data.get("inputs", []):
        raw_item_path = Path(entry["path"])
        candidate = raw_item_path if raw_item_path.is_file() else (root / raw_item_path)
        if not candidate.is_file():
            errors.append(f"MISSING_INPUT:{entry['path']}")
            continue
        actual_sha = sha256_file(candidate)
        if actual_sha != entry["sha256"]:
            errors.append(f"INPUT_MODIFIED:{entry['path']}")

    return {
        "ok": len(errors) == 0,
        "seal_file": str(p),
        "checked_inputs": len(data.get("inputs", [])),
        "errors": errors,
    }
