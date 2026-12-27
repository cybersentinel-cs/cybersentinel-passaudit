"""Offline password policy evaluation without credential attacks."""

import math
import re
from collections import Counter

from cybersentinel_passaudit.models import (
    PasswordAuditReport,
    PasswordFinding,
    PasswordRecord,
)

_COMMON_PASSWORDS = {
    "123456", "123456789", "12345678", "password", "password1",
    "qwerty", "qwerty123", "admin", "admin123", "welcome",
    "letmein", "iloveyou", "abc123", "111111", "000000",
    "passw0rd", "p@ssw0rd", "changeme", "monkey", "dragon",
}
_SEQUENTIAL_PATTERNS = (
    "123456", "654321", "abcdef", "qwerty", "asdfgh",
)
_REPEATED_CHARACTER_PATTERN = re.compile(r"(.)\\1{3,}")
_POLICY_PROFILES = {
    "baseline": {"minimum_length": 14, "minimum_classes": 3},
    "strict": {"minimum_length": 16, "minimum_classes": 4},
    "passphrase": {"minimum_length": 20, "minimum_classes": 2},
}


def get_policy_profile(name: str) -> dict[str, int]:
    """Return a copy of a built-in policy profile."""
    try:
        return dict(_POLICY_PROFILES[name])
    except KeyError as exc:
        raise PasswordAuditError(
            f"Unknown policy profile: {name}. Choose baseline, strict, or passphrase."
        ) from exc


class PasswordAuditError(ValueError):
    """Raised when password audit input or policy settings are invalid."""


def _character_classes(password: str) -> tuple[int, int]:
    classes = 0
    pool = 0
    if any(char.islower() for char in password):
        classes += 1
        pool += 26
    if any(char.isupper() for char in password):
        classes += 1
        pool += 26
    if any(char.isdigit() for char in password):
        classes += 1
        pool += 10
    if any(not char.isalnum() for char in password):
        classes += 1
        pool += 32
    return classes, pool


def audit_passwords(
    passwords: list[str],
    input_file: str = "<memory>",
    minimum_length: int = 14,
    minimum_classes: int = 3,
    custom_blocklist: set[str] | None = None,
    policy_profile: str = "custom",
) -> PasswordAuditReport:
    """Evaluate password records and return metadata only."""
    if not isinstance(minimum_length, int) or isinstance(minimum_length, bool):
        raise PasswordAuditError("Minimum length must be an integer.")
    if not 8 <= minimum_length <= 128:
        raise PasswordAuditError("Minimum length must be between 8 and 128.")
    if not isinstance(minimum_classes, int) or isinstance(minimum_classes, bool):
        raise PasswordAuditError("Minimum character classes must be an integer.")
    if not 1 <= minimum_classes <= 4:
        raise PasswordAuditError("Minimum character classes must be between 1 and 4.")
    if not passwords:
        raise PasswordAuditError("No password records were provided.")
    if len(passwords) > 100_000:
        raise PasswordAuditError("Password input exceeds the 100,000-record limit.")
    if any(not isinstance(item, str) for item in passwords):
        raise PasswordAuditError("Every password record must be a string.")

    if custom_blocklist is not None and any(
        not isinstance(item, str) or not item for item in custom_blocklist
    ):
        raise PasswordAuditError("Custom blocklist entries must be non-empty strings.")
    blocked_passwords = _COMMON_PASSWORDS | {
        item.casefold() for item in (custom_blocklist or set())
    }
    counts = Counter(passwords)
    report = PasswordAuditReport(
        input_file=input_file,
        records_checked=len(passwords),
        minimum_length=minimum_length,
        minimum_classes=minimum_classes,
        policy_profile=policy_profile,
        custom_blocklist_entries=len(custom_blocklist or set()),
    )

    for index, password in enumerate(passwords, start=1):
        classes, pool = _character_classes(password)
        bits = round(len(password) * math.log2(pool), 2) if pool else 0.0
        normalized = password.casefold()
        findings: list[str] = []
        strength = "strong"

        if normalized in blocked_passwords:
            findings.append("common-password")
            report.findings.append(
                PasswordFinding(index, "high", "common-password",
                                "Password matches a built-in weak-password entry.")
            )
            strength = "weak"
        if len(password) < 8:
            findings.append("very-short")
            report.findings.append(
                PasswordFinding(index, "high", "very-short",
                                "Password is shorter than eight characters.")
            )
            strength = "weak"
        elif len(password) < minimum_length:
            findings.append("below-minimum-length")
            report.findings.append(
                PasswordFinding(
                    index,
                    "medium",
                    "below-minimum-length",
                    f"Password is shorter than the configured "
                    f"{minimum_length}-character minimum.",
                )
            )
            if strength != "weak":
                strength = "moderate"
        if classes < minimum_classes:
            findings.append("low-character-diversity")
            report.findings.append(
                PasswordFinding(index, "medium", "low-character-diversity",
                                f"Password uses {classes} character classes; "
                                f"policy requires {minimum_classes}.")
            )
            if strength == "strong":
                strength = "moderate"
        if _REPEATED_CHARACTER_PATTERN.search(password):
            findings.append("repeated-character-run")
            report.findings.append(
                PasswordFinding(
                    index,
                    "medium",
                    "repeated-character-run",
                    "Password contains a run of at least four identical characters.",
                )
            )
            if strength == "strong":
                strength = "moderate"
        if any(pattern in normalized for pattern in _SEQUENTIAL_PATTERNS):
            findings.append("sequential-pattern")
            report.findings.append(
                PasswordFinding(
                    index,
                    "medium",
                    "sequential-pattern",
                    "Password contains a common sequential keyboard "
                    "or character pattern.",
                )
            )
            if strength == "strong":
                strength = "moderate"
        if counts[password] > 1:
            findings.append("reused-password")
            report.findings.append(
                PasswordFinding(
                    index,
                    "high",
                    "reused-password",
                    "The same password appears more than once in the supplied audit set.",
                )
            )
            if strength == "strong":
                strength = "moderate"

        report.records.append(
            PasswordRecord(
                record_index=index,
                length=len(password),
                character_classes=classes,
                character_space_bits=bits,
                strength=strength,
                duplicate_count=counts[password],
                findings=findings,
            )
        )
    return report
