"""v0.2.0 tests: synthetic dirty-ERP fixtures, SQLite cross-reconciliation, and verify-pack tamper checks."""

from __future__ import annotations

import csv
import json
import sqlite3
from decimal import Decimal

from fieldproof import (
    detect_delimiter,
    normalize_key_token,
    parse_date_strict,
    parse_decimal,
    run_intake,
    run_preflight,
    verify_pack,
)
from fieldproof.cli import main as cli_main


def test_hardened_parsers_fail_closed():
    assert parse_decimal("4,000.00", number_format="us") == Decimal("4000.00")
    assert parse_decimal("1.250,50", number_format="eu") == Decimal("1250.50")

    # Strict rejects US commas; US rejects EU commas
    for bad, fmt in (("4,000.00", "strict"), ("1.250,50", "us"), ("1,250.50", "eu")):
        try:
            parse_decimal(bad, number_format=fmt)
            raise AssertionError(f"Expected ValueError for {bad!r} under {fmt}")
        except ValueError:
            pass

    assert str(parse_date_strict("13/11/2026", date_format="dmy")) == "2026-11-13"
    assert str(parse_date_strict("11/13/2026", date_format="mdy")) == "2026-11-13"
    assert str(parse_date_strict("2026-11-13", date_format="dmy")) == "2026-11-13"

    # ISO mode rejects DD/MM/YYYY instead of silently guessing
    try:
        parse_date_strict("13/11/2026", date_format="iso")
        raise AssertionError("Expected ValueError for DMY under strict iso")
    except ValueError:
        pass

    assert detect_delimiter("a\tb\tc\n1\t2\t3\n") == "\t"
    assert detect_delimiter("\ufeffa;b;c\n1;2;3\n") == ";"
    assert normalize_key_token("  ACME  SUPPLIES PTY LTD ") == "ACMESUPPLIESPTYLTD"
    assert normalize_key_token("inv-001002") == normalize_key_token("INV1002")


def test_intake_xero_style_dirty_fixture_and_sqlite_reconciliation(tmp_path):
    raw_csv = tmp_path / "dirty_bills.csv"
    raw_csv.write_text(
        "Vendor,DocNo,BillDate,Amount,Total,Currency,Status,Notes\n"
        "Acme Ltd,INV-1001,10/11/2026,100.00,100.00,AUD,Open,ok\n"
        "Acme Ltd,INV-1001,11/11/2026,100.00,100.00,AUD,Open,exact duplicate\n"
        "Acme Ltd,INV1002,11/11/2026,105.00,105.00,AUD,Open,first 1002\n"
        '"  ACME  LTD ",inv-1002,12/11/2026,105.00,105.00,AUD,Paid,dirty duplicate\n'
        "Acme Ltd,INV-2001,03/11/2026,20.00,20.00,AUD,Voided,excluded status\n"
        "Acme Ltd,INV-2001,03/11/2026,20.00,20.00,AUD,Open,valid after void\n"
        "Beta Co,INV-3001,2026-11-13,10.00,10.00,AUD,Open,iso date mixed in\n"
        "Beta Co,INV-3003,13/11/2026,10.00,10.00,,Open,blank currency\n"
        "Gamma Co,INV-4001,14/11/2026,10.00,30.00,AUD,Draft,mixed doc aud\n"
        "Gamma Co,INV-4001,14/11/2026,20.00,30.00,USD,Draft,mixed doc usd\n"
        'Delta Co,INV-5001,16/11/2026,"1,050.00","1,050.00",AUD,Open,us thousands\n',
        encoding="utf-8",
    )

    pack_dir = tmp_path / "pack"
    manifest = run_intake(
        raw_csv,
        pack_dir,
        number_format="us",
        date_format="dmy",
        case_col="DocNo",
        value_col="Amount",
        currency_col="Currency",
        status_col="Status",
        exclude_statuses=("Voided",),
        dedup_cols=("Vendor", "DocNo"),
    )

    cons = manifest["conservation"]
    assert cons["raw_rows"] == 11
    assert cons["row_conservation_ok"] is True
    assert cons["all_currencies_conserved"] is True
    # Clean rows: INV-1001(first), INV1002(first), INV-2001(Open), INV-3001, INV-5001 => 5 rows
    assert cons["clean_rows"] == 5
    assert cons["quarantine_rows"] == 6
    assert manifest["quarantine_summary"].get("EXCLUDED_STATUS") == 1
    assert cons["currencies"]["AUD"]["clean"] == "1285.0000"
    assert cons["currencies"]["USD"]["clean"] == "0.0000"
    assert cons["currencies"]["USD"]["quarantine_parseable"] == "20.0000"
    assert cons["currencies"]["__MISSING__"]["quarantine_parseable"] == "10.0000"

    # Independent SQLite cross-reconciliation
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE clean_rows (cur TEXT, amt TEXT)")
    conn.execute("CREATE TABLE quar_rows (cur TEXT, amt TEXT)")

    with (pack_dir / "clean.csv").open("r", encoding="utf-8", newline="") as handle:
        for row in csv.DictReader(handle):
            assert row["Status"] != "Voided"
            conn.execute("INSERT INTO clean_rows VALUES (?, ?)", (row["Currency"] or "__MISSING__", row["Amount"]))

    with (pack_dir / "quarantine.csv").open("r", encoding="utf-8", newline="") as handle:
        for row in csv.DictReader(handle):
            conn.execute("INSERT INTO quar_rows VALUES (?, ?)", (row["Currency"] or "__MISSING__", row["Amount"]))

    for cur, ledger in cons["currencies"].items():
        sql_clean = sum(
            (parse_decimal(r[0], number_format="us") for r in conn.execute("SELECT amt FROM clean_rows WHERE cur = ?", (cur,))),
            Decimal(0),
        )
        sql_quar = sum(
            (parse_decimal(r[0], number_format="us") for r in conn.execute("SELECT amt FROM quar_rows WHERE cur = ?", (cur,))),
            Decimal(0),
        )
        assert f"{sql_clean:.4f}" == ledger["clean"]
        assert f"{sql_quar:.4f}" == ledger["quarantine_parseable"]
        assert (sql_clean + sql_quar) == Decimal(ledger["raw_parseable"])

    dossier = (pack_dir / "DOSSIER.md").read_text(encoding="utf-8")
    assert "What CANNOT Be Claimed Yet" in dossier
    assert "1285.0000" in dossier
    assert verify_pack(pack_dir)["ok"] is True


def test_intake_catches_business_central_split_mixed_currency_and_tampering(tmp_path):
    bc_csv = tmp_path / "po_lines.csv"
    bc_csv.write_text(
        "DocNo,VendorNo,ItemNo,Amount,Currency,OrderDate,Status\n"
        "PO-1001,V1,S1,100.00,GBP,02/11/2026,Released\n"
        'PO-1003,V2,S1,"4,000.00",GBP,05/11/2026,Released\n'
        'PO-1004,V2,S1,"4,000.00",GBP,08/11/2026,Released\n'
        'PO-1005,V2,S1,"4,000.00",GBP,12/11/2026,Released\n'
        "PO-1006,V3,S1,10.00,GBP,12/11/2026,Released\n"
        "PO-1006,V3,S2,20.00,EUR,12/11/2026,Released\n",
        encoding="utf-8",
    )

    pack_dir = tmp_path / "bc_pack"
    manifest = run_intake(
        bc_csv,
        pack_dir,
        number_format="us",
        date_format="dmy",
        case_col="DocNo",
        value_col="Amount",
        entity_col="VendorNo",
        date_col="OrderDate",
        currency_col="Currency",
        threshold=Decimal(5000),
        window_days=14,
    )
    assert manifest["verdict"] == "FAIL"
    assert manifest["conservation"]["clean_rows"] == 4
    assert manifest["conservation"]["quarantine_rows"] == 2
    assert len(manifest["split_probe"]["alerts"]) == 1
    assert manifest["split_probe"]["alerts"][0]["entity_id"] == "V2"
    assert manifest["split_probe"]["alerts"][0]["rolling_sum"] == Decimal(12000)

    assert verify_pack(pack_dir)["ok"] is True

    # Byte-level tamper on each artifact must fail verify-pack (and CLI returns 2)
    for target in ("clean.csv", "quarantine.csv", "DOSSIER.md", "manifest.json"):
        p = pack_dir / target
        orig = p.read_bytes()
        p.write_bytes(orig[:-1] + (b"X" if orig[-1:] != b"X" else b"Y"))
        res = verify_pack(pack_dir)
        assert res["ok"] is False
        assert cli_main(["verify-pack", str(pack_dir)]) == 2
        p.write_bytes(orig)
        assert verify_pack(pack_dir)["ok"] is True

    # Valid JSON tamper on manifest field must also trigger MANIFEST_TAMPERED_HASH_MISMATCH
    m_path = pack_dir / "manifest.json"
    orig_m = m_path.read_bytes()
    tampered_obj = json.loads(orig_m.decode("utf-8"))
    tampered_obj["verdict"] = "PASS"
    m_path.write_text(json.dumps(tampered_obj, indent=2), encoding="utf-8")
    res_m = verify_pack(pack_dir)
    assert res_m["ok"] is False
    assert "MANIFEST_TAMPERED_HASH_MISMATCH" in res_m["errors"]
    assert cli_main(["verify-pack", str(pack_dir)]) == 2
    m_path.write_bytes(orig_m)
    assert verify_pack(pack_dir)["ok"] is True


def test_bom_tsv_eu_numbers_and_multiline_additive_pos(tmp_path):
    # 1. UTF-8 BOM + TSV auto-detection
    tsv_path = tmp_path / "panel.tsv"
    tsv_bytes = "\ufeffid\tname\tscore\n1\tAlpha\t98\n2\tBeta\t95\n".encode()
    tsv_path.write_bytes(tsv_bytes)
    pre = run_preflight(tsv_path)
    assert pre["verdict"] == "PASS"
    assert pre["delimiter"] == "\t"
    assert pre["had_utf8_bom"] is True
    assert pre["headers"] == ["id", "name", "score"]

    # 2. EU semicolon CSV with BOM and "1.250,50"
    eu_csv = tmp_path / "eu.csv"
    eu_bytes = (
        "\ufeffcase_id;amount;day\n"
        "C1;1.250,50;05/11/2026\n"
        "C1;400,00;06/11/2026\n"
        "C2;900,00;07/11/2026\n"
        "C2;200,00;08/11/2026\n"
    ).encode()
    eu_csv.write_bytes(eu_bytes)
    eu_pack = tmp_path / "eu_pack"
    m_eu = run_intake(
        eu_csv,
        eu_pack,
        number_format="eu",
        date_format="dmy",
        case_col="case_id",
        value_col="amount",
        date_col="day",
    )
    assert m_eu["verdict"] == "PASS"
    assert m_eu["semantics"]["status"] == "INCREMENTAL_ADDITIVE"
    assert m_eu["conservation"]["currencies"]["__UNSPECIFIED__"]["clean"] == "2750.5000"

    # 3. 30 multi-line POs (including 3-line non-monotonic POs) must NOT trigger AMBIGUOUS_DO_NOT_SUM
    po_csv = tmp_path / "po_additive.csv"
    lines = ["oc,precio_unitario"]
    for i in range(1, 31):
        lines.append(f"OC-{i:03d},500")
        lines.append(f"OC-{i:03d},300")
        if i % 2 == 0:
            lines.append(f"OC-{i:03d},700")
    po_csv.write_text("\n".join(lines) + "\n", encoding="utf-8")
    po_pre = run_preflight(po_csv, case_col="oc", value_col="precio_unitario")
    assert po_pre["verdict"] == "PASS"
    assert po_pre["semantics"]["status"] == "INCREMENTAL_ADDITIVE"

    # CLI smoke for intake
    cli_pack = tmp_path / "cli_pack"
    rc_in = cli_main(
        [
            "intake",
            str(eu_csv),
            "--out-dir",
            str(cli_pack),
            "--number-format",
            "eu",
            "--date-format",
            "dmy",
            "--case-col",
            "case_id",
            "--value-col",
            "amount",
            "--date-col",
            "day",
            "--dedup-cols",
            "case_id,day",
        ]
    )
    assert rc_in == 0
    assert cli_main(["verify-pack", str(cli_pack)]) == 0
    (cli_pack / "manifest.json").write_text(
        json.dumps({"tampered": True}), encoding="utf-8"
    )
    assert cli_main(["verify-pack", str(cli_pack)]) == 2


def test_intake_dossier_quotes_spaced_sql_identifiers_and_executes_in_sqlite(tmp_path):
    ns_csv = tmp_path / "netsuite_spaced.csv"
    ns_csv.write_text(
        "Reference No.,Line Amount,Currency Code,Status\n"
        "INV-1001,100.00,USD,Open\n"
        "INV-1002,200.00,USD,Open\n"
        "INV-1003,50.00,USD,Cancelled\n"
        "INV-1004,10.00,,Open\n",
        encoding="utf-8",
    )
    pack_dir = tmp_path / "ns_pack"
    manifest = run_intake(
        ns_csv,
        pack_dir,
        number_format="us",
        case_col="Reference No.",
        value_col="Line Amount",
        currency_col="Currency Code",
        status_col="Status",
        exclude_statuses=("Cancelled",),
    )
    assert manifest["verdict"] == "PASS_WITH_QUARANTINE"
    dossier = (pack_dir / "DOSSIER.md").read_text(encoding="utf-8")
    sql_start = dossier.index("```sql\n") + len("```sql\n")
    sql_end = dossier.index("\n```", sql_start)
    sql_block = dossier[sql_start:sql_end]
    assert '"Reference No."' in sql_block
    assert '"Currency Code"' in sql_block

    conn = sqlite3.connect(":memory:")
    conn.execute(
        'CREATE TABLE clean_rows ("Reference No." TEXT, "Line Amount" TEXT, "Currency Code" TEXT, Status TEXT)'
    )
    with (pack_dir / "clean.csv").open("r", encoding="utf-8", newline="") as handle:
        for row in csv.DictReader(handle):
            conn.execute(
                'INSERT INTO clean_rows VALUES (?, ?, ?, ?)',
                (row["Reference No."], row["Line Amount"], row["Currency Code"], row["Status"]),
            )
    rows_out = conn.execute(sql_block).fetchall()
    assert rows_out == [("USD", 2, 2)]
