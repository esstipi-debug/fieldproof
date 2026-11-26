"""Mutation suite verifying that v0.2.0 tests kill all 5 seeded 1-line defects."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT / "src"
TARGET_TESTS = ROOT / "tests" / "test_intake_v02.py"

MUTANTS: tuple[tuple[str, str, str, str], ...] = (
    (
        "M1_merge_currencies",
        "fieldproof/intake.py",
        '                (row.get(currency_col) or "").strip().upper() or "__MISSING__"',
        '                "__ALL__"',
    ),
    (
        "M2_include_excluded_status",
        "fieldproof/intake.py",
        "            if st in excluded_set:",
        "            if False:",
    ),
    (
        "M3_drop_quarantine_row",
        "fieldproof/intake.py",
        '    _write_csv(quar_path, ["_row_number", "_quarantine_reasons", *headers], quarantine_rows)',
        '    _write_csv(quar_path, ["_row_number", "_quarantine_reasons", *headers], quarantine_rows[:-1])',
    ),
    (
        "M4_weak_dedup_norm",
        "fieldproof/canonical.py",
        '    compact = _NON_ALNUM_RE.sub("", str(raw or "").upper())',
        '    compact = str(raw or "").strip()',
    ),
    (
        "M5_skip_pack_hash_check",
        "fieldproof/intake.py",
        '        if actual_sha != meta.get("sha256"):',
        "        if False:",
    ),
)


@pytest.mark.parametrize("mutant_id,rel_path,old_line,new_line", MUTANTS, ids=[m[0] for m in MUTANTS])
def test_v02_suite_kills_seeded_mutant(
    tmp_path: Path, mutant_id: str, rel_path: str, old_line: str, new_line: str
):
    mutated_src = tmp_path / "src"
    shutil.copytree(SRC_DIR, mutated_src)
    copied_test = tmp_path / "test_intake_v02.py"
    shutil.copy2(TARGET_TESTS, copied_test)
    (tmp_path / "pytest.ini").write_text("[pytest]\npythonpath = src\n", encoding="utf-8")

    target_file = mutated_src / rel_path
    content = target_file.read_text(encoding="utf-8")
    assert content.count(old_line) == 1, f"{mutant_id}: expected unique target line in {rel_path}"
    target_file.write_text(content.replace(old_line, new_line, 1), encoding="utf-8")

    env = {**os.environ, "PYTHONPATH": str(mutated_src)}
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", str(copied_test), "-q"],
        cwd=str(tmp_path),
        check=False,
        capture_output=True,
        text=True,
        env=env,
    )
    assert proc.returncode != 0, (
        f"Mutant {mutant_id} SURVIVED against {TARGET_TESTS}!\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
    )
