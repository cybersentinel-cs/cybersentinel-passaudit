import json

import pytest

from cybersentinel_passaudit.cli import main


def test_cli_writes_report_without_plaintext(monkeypatch, tmp_path):
    source = tmp_path / "authorized.txt"
    source.write_text("tiny!5\nR4ndom!Phrase#2026\n")
    output = tmp_path / "report.json"
    monkeypatch.setattr(
        "sys.argv",
        ["cs-passaudit", "audit", "--input", str(source), "--output", str(output)],
    )
    assert main() == 1
    rendered = output.read_text()
    report = json.loads(rendered)
    assert report["records_checked"] == 2
    assert "tiny!5" not in rendered


def test_cli_clean_policy_returns_zero(monkeypatch, tmp_path, capsys):
    source = tmp_path / "authorized.txt"
    source.write_text("R4ndom!Phrase#2026\n")
    monkeypatch.setattr(
        "sys.argv", ["cs-passaudit", "audit", "--input", str(source)]
    )
    assert main() == 0
    assert json.loads(capsys.readouterr().out)["summary"]["strong"] == 1


def test_cli_reports_invalid_policy(monkeypatch, tmp_path, capsys):
    source = tmp_path / "authorized.txt"
    source.write_text("some-password\n")
    monkeypatch.setattr(
        "sys.argv",
        ["cs-passaudit", "audit", "--input", str(source), "--min-length", "4"],
    )
    assert main() == 2
    assert "Minimum length" in capsys.readouterr().err


def test_cli_module_entrypoint(monkeypatch):
    import runpy

    monkeypatch.setattr("cybersentinel_passaudit.cli.main", lambda: 6)
    with pytest.raises(SystemExit) as exc_info:
        runpy.run_module("cybersentinel_passaudit.__main__", run_name="__main__")
    assert exc_info.value.code == 6



def test_cli_applies_profile_and_custom_blocklist(monkeypatch, tmp_path, capsys):
    source = tmp_path / "authorized.txt"
    source.write_text("InternalOnly!Password2026\n")
    blocklist = tmp_path / "private-blocklist.txt"
    blocklist.write_text("internalonly!password2026\n")
    monkeypatch.setattr(
        "sys.argv",
        [
            "cs-passaudit", "audit", "--input", str(source),
            "--profile", "strict", "--blocklist", str(blocklist),
        ],
    )
    assert main() == 1
    rendered = capsys.readouterr().out
    report = json.loads(rendered)
    assert report["policy_profile"] == "strict"
    assert report["minimum_length"] == 16
    assert report["minimum_classes"] == 4
    assert report["custom_blocklist_entries"] == 1
    assert "InternalOnly!Password2026" not in rendered



def test_cli_writes_opt_in_integration_report_without_credential_material(
    monkeypatch, tmp_path
):
    source = tmp_path / "authorized-passwords.txt"
    secret = "InternalOnly!Password2026"
    source.write_text(f"tiny!5\n{secret}\n{secret}\n", encoding="utf-8")
    native_output = tmp_path / "native.json"
    integration_output = tmp_path / "integration.json"
    monkeypatch.setattr(
        "sys.argv",
        [
            "cs-passaudit", "audit", "--input", str(source), "--profile", "strict",
            "--output", str(native_output), "--integration-output", str(integration_output),
            "--case-id", "CASE-PASS-001",
        ],
    )
    assert main() == 1
    native_text = native_output.read_text(encoding="utf-8")
    integration_text = integration_output.read_text(encoding="utf-8")
    native = json.loads(native_text)
    normalized = json.loads(integration_text)
    assert native["report_schema_version"] == "1.0"
    assert "schema_version" not in native
    assert normalized["schema_version"] == "1.0"
    assert normalized["report_type"] == "password_audit"
    assert normalized["case_id"] == "CASE-PASS-001"
    assert normalized["summary"]["records_checked"] == 3
    assert normalized["findings"][0]["rule_id"].startswith("passaudit.")
    assert normalized["artifacts"] == [
        {"reference": "authorized-passwords.txt", "role": "source"}
    ]
    assert normalized["provenance"]["credential_material_included"] is False
    assert secret not in native_text
    assert secret not in integration_text
    assert "password_hash" not in integration_text


def test_cli_requires_integration_output_for_case_id(monkeypatch, tmp_path):
    source = tmp_path / "authorized.txt"
    source.write_text("some-password\n", encoding="utf-8")
    monkeypatch.setattr(
        "sys.argv",
        ["cs-passaudit", "audit", "--input", str(source), "--case-id", "CASE-001"],
    )
    with pytest.raises(SystemExit) as exc_info:
        main()
    assert exc_info.value.code == 2


def test_cli_rejects_integration_output_overwriting_input(monkeypatch, tmp_path):
    source = tmp_path / "authorized.txt"
    source.write_text("some-password\n", encoding="utf-8")
    monkeypatch.setattr(
        "sys.argv",
        [
            "cs-passaudit", "audit", "--input", str(source),
            "--integration-output", str(source),
        ],
    )
    with pytest.raises(SystemExit) as exc_info:
        main()
    assert exc_info.value.code == 2
