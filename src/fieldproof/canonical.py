"""Canonical JSON serialization, SHA-256 hashing, and strict Decimal parsing."""

from __future__ import annotations

import hashlib
import json
import math
from collections.abc import Mapping
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any


def _normalize_for_json(value: Any, path: str = "$", *, allow_float: bool = False) -> Any:
    if isinstance(value, bool) or value is None or isinstance(value, (int, str)):
        return value
    if isinstance(value, Decimal):
        if not value.is_finite():
            raise ValueError(f"{path}: non-finite Decimal {value!r} rejected")
        text = format(value.normalize(), "f")
        if "." in text:
            text = text.rstrip("0").rstrip(".")
        return text or "0"
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"{path}: non-finite float {value!r} rejected")
        if not allow_float:
            raise ValueError(f"{path}: float {value!r} rejected in strict canonical JSON")
        return value
    if isinstance(value, Mapping):
        return {
            str(k): _normalize_for_json(v, f"{path}.{k}", allow_float=allow_float)
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [
            _normalize_for_json(item, f"{path}[{idx}]", allow_float=allow_float)
            for idx, item in enumerate(value)
        ]
    raise TypeError(f"{path}: unsupported canonical type {type(value).__name__}")


def canonical_json_bytes(obj: Any, *, allow_float: bool = False) -> bytes:
    """Serialize `obj` deterministically as compact UTF-8 JSON."""
    clean = _normalize_for_json(obj, allow_float=allow_float)
    return json.dumps(
        clean,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def sha256_bytes(data: bytes) -> str:
    """Return lowercase hex SHA-256 digest of raw bytes."""
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    """Stream-hash a file on disk using SHA-256."""
    h = hashlib.sha256()
    with Path(path).open("rb") as handle:
        while chunk := handle.read(65536):
            h.update(chunk)
    return h.hexdigest()


def parse_decimal(raw: Any) -> Decimal:
    """Parse finite numeric input into Decimal, rejecting booleans, blanks, NaN, and Inf."""
    if raw is None or isinstance(raw, bool):
        raise ValueError(f"invalid numeric value: {raw!r}")
    if isinstance(raw, Decimal):
        if not raw.is_finite():
            raise ValueError(f"non-finite Decimal: {raw!r}")
        return raw
    if isinstance(raw, int):
        return Decimal(raw)
    if isinstance(raw, float):
        if not math.isfinite(raw):
            raise ValueError(f"non-finite float: {raw!r}")
        return Decimal(str(raw))
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            raise ValueError("blank numeric string")
        try:
            d = Decimal(text)
        except InvalidOperation as exc:
            raise ValueError(f"unparseable decimal: {raw!r}") from exc
        if not d.is_finite():
            raise ValueError(f"non-finite decimal: {raw!r}")
        return d
    raise ValueError(f"unsupported numeric type {type(raw).__name__}")
