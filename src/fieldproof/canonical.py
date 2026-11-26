"""Canonical JSON serialization, SHA-256 hashing, and fail-closed parsing."""

from __future__ import annotations

import csv
import hashlib
import json
import math
import re
from collections import Counter
from collections.abc import Mapping
from datetime import date, datetime
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any

NUMBER_FORMATS = ("strict", "us", "eu")
DATE_FORMATS = ("iso", "dmy", "mdy")
_DELIMITER_ALIASES: dict[str, str] = {
    ",": ",",
    "comma": ",",
    ";": ";",
    "semicolon": ";",
    "\t": "\t",
    "\\t": "\t",
    "tab": "\t",
}

_US_NUM_RE = re.compile(r"^\s*[-+]?(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?\s*$")
_EU_NUM_RE = re.compile(r"^\s*[-+]?(?:\d{1,3}(?:\.\d{3})+|\d+)(?:,\d+)?\s*$")
_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}(?:[T\s].*)?$")
_SLASH_OR_DASH_DATE_RE = re.compile(r"^(\d{1,2})[/-](\d{1,2})[/-](\d{4})(?:\s+.*)?$")
_NON_ALNUM_RE = re.compile(r"[^A-Z0-9]+")
_LEADING_ZERO_TAIL_RE = re.compile(r"^([A-Z]*)0+(\d+)$")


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


def format_decimal(value: Decimal, *, places: int | None = None) -> str:
    """Format a finite Decimal deterministically without scientific notation."""
    if not value.is_finite():
        raise ValueError(f"non-finite Decimal: {value!r}")
    if places is not None:
        quant = Decimal(1).scaleb(-places)
        return format(value.quantize(quant), "f")
    if value == 0:
        return "0"
    text = format(value.normalize(), "f")
    if "." in text:
        text = text.rstrip("0").rstrip(".")
    return text or "0"


def parse_decimal(raw: Any, *, number_format: str = "strict") -> Decimal:
    """Parse finite numeric input into Decimal under an explicit format contract."""
    if number_format not in NUMBER_FORMATS:
        raise ValueError(f"unsupported number_format {number_format!r}; expected {NUMBER_FORMATS}")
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
        if number_format == "strict":
            normalized = text
        elif number_format == "us":
            if not _US_NUM_RE.match(text):
                raise ValueError(f"invalid US-format decimal: {raw!r}")
            normalized = text.replace(",", "")
        else:  # "eu"
            if not _EU_NUM_RE.match(text):
                raise ValueError(f"invalid EU-format decimal: {raw!r}")
            normalized = text.replace(".", "").replace(",", ".")
        try:
            d = Decimal(normalized)
        except InvalidOperation as exc:
            raise ValueError(f"unparseable decimal: {raw!r}") from exc
        if not d.is_finite():
            raise ValueError(f"non-finite decimal: {raw!r}")
        return d
    raise ValueError(f"unsupported numeric type {type(raw).__name__}")


def parse_date_strict(raw: Any, *, date_format: str = "iso") -> date:
    """Parse dates under an explicit contract, rejecting ambiguous unrequested formats."""
    if date_format not in DATE_FORMATS:
        raise ValueError(f"unsupported date_format {date_format!r}; expected {DATE_FORMATS}")
    if isinstance(raw, datetime):
        return raw.date()
    if isinstance(raw, date):
        return raw
    if not isinstance(raw, str):
        raise ValueError(f"unsupported date type: {type(raw).__name__}")

    text = raw.strip()
    if not text:
        raise ValueError("blank date string")
    if _ISO_DATE_RE.match(text):
        return date.fromisoformat(text[:10])
    if date_format == "iso":
        raise ValueError(f"DATE_FORMAT_MISMATCH: expected ISO YYYY-MM-DD, got {raw!r}")

    match = _SLASH_OR_DASH_DATE_RE.match(text)
    if not match:
        raise ValueError(f"DATE_FORMAT_MISMATCH: expected {date_format}, got {raw!r}")
    p1, p2, year_s = match.groups()
    year = int(year_s)
    if date_format == "dmy":
        day, month = int(p1), int(p2)
    else:  # "mdy"
        month, day = int(p1), int(p2)
    return date(year, month, day)


def detect_delimiter(sample_text: str, *, explicit: str | None = None) -> str:
    """Resolve explicit delimiter or auto-detect among comma, tab, and semicolon."""
    if explicit is not None:
        key = explicit if explicit == "\t" else explicit.strip().lower()
        if key not in _DELIMITER_ALIASES:
            raise ValueError(f"unsupported delimiter {explicit!r}; use ',', ';', or 'tab'")
        return _DELIMITER_ALIASES[key]

    clean = sample_text.lstrip("\ufeff")
    lines = [line for line in clean.splitlines() if line.strip()][:20]
    if not lines:
        return ","

    best_delim = ","
    best_score = (0, 0)
    for cand in (",", "\t", ";"):
        widths = [len(next(csv.reader([line], delimiter=cand))) for line in lines]
        if not widths:
            continue
        counts = Counter(widths)
        mode_width, mode_freq = counts.most_common(1)[0]
        if mode_width > 1 and mode_freq == len(widths):
            score = (2, mode_width)
        elif mode_width > 1 and mode_freq >= max(1, len(widths) // 2):
            score = (1, mode_width)
        else:
            score = (0, 0)
        if score > best_score:
            best_score = score
            best_delim = cand

    if best_score[0] > 0:
        return best_delim

    header_line = lines[0]
    for cand in ("\t", ";", ","):
        if len(next(csv.reader([header_line], delimiter=cand))) > 1:
            return cand
    return ","


def normalize_key_token(raw: Any) -> str:
    """Normalize dirty identifier tokens (case, spaces, punctuation, leading zeros)."""
    compact = _NON_ALNUM_RE.sub("", str(raw or "").upper())
    return _LEADING_ZERO_TAIL_RE.sub(r"\1\2", compact)
