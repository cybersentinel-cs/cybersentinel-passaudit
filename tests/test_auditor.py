import pytest

from cybersentinel_passaudit.auditor import PasswordAuditError, audit_passwords


def test_common_and_short_passwords_are_weak():
    report = audit_passwords(["password", "123456"], minimum_length=14)
    assert report.summary["weak"] == 2
    assert any(item.code == "common-password" for item in report.findings)
    assert any(item.code == "very-short" for item in report.findings)


def test_long_diverse_password_is_strong():
    report = audit_passwords(["R4ndom!Phrase#2026"], minimum_length=14, minimum_classes=3)
    assert report.records[0].strength == "strong"
    assert report.records[0].character_classes == 4


def test_detect_reused_passwords_without_exposing_values():
    secret = "Unique!LongPhrase-2026"
    report = audit_passwords([secret, secret])
    payload = str(report.to_dict())
    assert report.summary["reused_records"] == 2
    assert "reused-password" in report.records[0].findings
    assert secret not in payload


def test_detect_sequential_pattern():
    report = audit_passwords(["LongPassword123456!"])
    assert "sequential-pattern" in report.records[0].findings


def test_character_space_bits_are_an_upper_bound():
    report = audit_passwords(["Abc123!LongPhrase"])
    assert report.records[0].character_space_bits > 0


@pytest.mark.parametrize(
    ("minimum_length", "minimum_classes"),
    [(7, 3), (129, 3), (14, 0), (14, 5), (True, 3), (14, True)],
)
def test_reject_invalid_policy(minimum_length, minimum_classes):
    with pytest.raises(PasswordAuditError):
        audit_passwords(["some-password"], minimum_length, minimum_classes)


def test_reject_empty_or_oversized_record_list():
    with pytest.raises(PasswordAuditError):
        audit_passwords([])
    with pytest.raises(PasswordAuditError):
        audit_passwords(["x"] * 100_001)



def test_custom_blocklist_is_case_insensitive_and_never_disclosed():
    from cybersentinel_passaudit.auditor import audit_passwords

    secret = "InternalOnly!Password2026"
    report = audit_passwords(
        [secret],
        custom_blocklist={secret.casefold()},
        policy_profile="strict",
        minimum_length=8,
        minimum_classes=1,
    )
    assert "common-password" in report.records[0].findings
    assert report.custom_blocklist_entries == 1
    assert report.policy_profile == "strict"
    assert secret not in str(report.to_dict())


def test_policy_profiles_return_expected_thresholds():
    from cybersentinel_passaudit.auditor import get_policy_profile

    assert get_policy_profile("baseline") == {
        "minimum_length": 14, "minimum_classes": 3
    }
    assert get_policy_profile("strict") == {
        "minimum_length": 16, "minimum_classes": 4
    }
    assert get_policy_profile("passphrase") == {
        "minimum_length": 20, "minimum_classes": 2
    }


def test_unknown_policy_profile_is_rejected():
    from cybersentinel_passaudit.auditor import get_policy_profile

    with pytest.raises(PasswordAuditError, match="Unknown policy profile"):
        get_policy_profile("unknown")


def test_detect_long_repeated_character_runs_without_exposing_password():
    secret = "VeryStrongPhrase!!!!2026"
    report = audit_passwords([secret], minimum_length=8, minimum_classes=1)
    assert "repeated-character-run" in report.records[0].findings
    assert any(item.code == "repeated-character-run" for item in report.findings)
    assert secret not in str(report.to_dict())


def test_short_repeated_runs_are_not_flagged():
    report = audit_passwords(["Good!Phrase2026"], minimum_length=8, minimum_classes=1)
    assert "repeated-character-run" not in report.records[0].findings


def test_password_report_uses_common_cybersentinel_envelope():
    from cybersentinel_passaudit.models import PasswordAuditReport

    payload = PasswordAuditReport(
        input_file="authorized-sample.txt", records_checked=0,
        minimum_length=14, minimum_classes=3,
    ).to_dict()
    assert payload["report_schema_version"] == "1.0"
    assert payload["report_type"] == "password_audit"
    assert payload["tool"] == "CyberSentinel PassAudit"
    assert payload["generated_at"]
