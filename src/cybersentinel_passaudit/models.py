"""Structured password audit report models."""

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone


@dataclass
class PasswordFinding:
    """One password policy observation without exposing the password."""

    record_index: int
    severity: str
    code: str
    detail: str


@dataclass
class PasswordRecord:
    """Non-secret metadata for one audited password record."""

    record_index: int
    length: int
    character_classes: int
    character_space_bits: float
    strength: str
    duplicate_count: int
    findings: list[str] = field(default_factory=list)


@dataclass
class PasswordAuditReport:
    """Aggregate password audit results without plaintext or password hashes."""

    input_file: str
    records_checked: int
    minimum_length: int
    minimum_classes: int
    policy_profile: str = "custom"
    custom_blocklist_entries: int = 0
    records: list[PasswordRecord] = field(default_factory=list)
    findings: list[PasswordFinding] = field(default_factory=list)
    generated_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    tool: str = "CyberSentinel PassAudit"
    version: str = "0.1.0"

    @property
    def summary(self) -> dict[str, int]:
        return {
            "weak": sum(item.strength == "weak" for item in self.records),
            "moderate": sum(item.strength == "moderate" for item in self.records),
            "strong": sum(item.strength == "strong" for item in self.records),
            "reused_records": sum(item.duplicate_count > 1 for item in self.records),
            "findings": len(self.findings),
        }

    def to_dict(self) -> dict:
        payload = asdict(self)
        payload["report_schema_version"] = "1.0"
        payload["report_type"] = "password_audit"
        payload["summary"] = self.summary
        return payload
