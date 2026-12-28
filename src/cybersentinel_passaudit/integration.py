"""Normalize PassAudit metadata without exposing credential material."""

from pathlib import Path
from typing import Any


def to_integration_report(
    native_report: dict[str, Any], case_id: str | None = None
) -> dict[str, Any]:
    """Convert a metadata-only PassAudit report into Integration Report v1.0."""
    findings: list[dict[str, Any]] = []
    for item in native_report.get("findings", []):
        code = str(item.get("code", "unknown"))
        record_index = int(item.get("record_index", 0))
        findings.append(
            {
                "rule_id": f"passaudit.{code}",
                "title": f"Password policy finding: {code.replace('-', ' ')}",
                "description": f"Record {record_index}: {item.get('detail', '')}",
                "severity": str(item.get("severity", "unknown")).lower(),
                "evidence_refs": [Path(str(native_report.get("input_file", "input"))).name],
                "record_index": record_index,
                "finding_code": code,
            }
        )

    input_reference = Path(str(native_report.get("input_file", "input"))).name
    report: dict[str, Any] = {
        "schema_version": "1.0",
        "report_type": "password_audit",
        "tool": "CyberSentinel PassAudit",
        "tool_version": str(native_report.get("version", "0.1.0")),
        "generated_at": native_report["generated_at"],
        "summary": {
            **native_report.get("summary", {}),
            "records_checked": native_report.get("records_checked", 0),
            "finding_count": len(findings),
            "policy_profile": native_report.get("policy_profile", "custom"),
            "custom_blocklist_entries": native_report.get("custom_blocklist_entries", 0),
        },
        "findings": findings,
        "artifacts": [{"reference": input_reference, "role": "source"}],
        "provenance": {
            "input_reference": input_reference,
            "policy_profile": native_report.get("policy_profile", "custom"),
            "minimum_length": native_report.get("minimum_length"),
            "minimum_classes": native_report.get("minimum_classes"),
            "custom_blocklist_entries": native_report.get("custom_blocklist_entries", 0),
            "credential_material_included": False,
        },
        "data": native_report,
    }
    if case_id:
        report["case_id"] = case_id
    return report
