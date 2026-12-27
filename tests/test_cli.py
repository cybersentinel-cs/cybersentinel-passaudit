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
