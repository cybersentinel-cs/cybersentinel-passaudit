# CyberSentinel PassAudit

**CyberSentinel PassAudit** is an offline password policy and reuse auditing toolkit for authorized defensive assessments.

## Features

- Evaluate password length and character-class diversity.
- Detect a small built-in set of widely used weak passwords, sequential patterns, and runs of four or more identical characters.
- Identify password reuse within the supplied audit set.
- Produce per-record findings without including plaintext passwords or password hashes.
- Apply built-in baseline, strict, and passphrase policy profiles with optional threshold overrides.
- Load an additional protected local weak-password blocklist without disclosing its entries in reports.
- Export structured JSON reports.

## Installation

```bash
python -m pip install .
```

For development:

```bash
python -m pip install -e ".[dev]"
pytest
ruff check .
```

## Usage

Prepare a protected UTF-8 text file with one password per line:

```bash
cs-passaudit audit --input authorized-password-sample.txt
cs-passaudit audit --input authorized-password-sample.txt --profile strict
cs-passaudit audit --input authorized-password-sample.txt --profile passphrase
cs-passaudit audit --input authorized-password-sample.txt --min-length 16 --min-classes 3
cs-passaudit audit --input authorized-password-sample.txt --blocklist protected-weak-passwords.txt
cs-passaudit audit --input authorized-password-sample.txt --output password-audit.json
cs-passaudit audit --input authorized-password-sample.txt --output native-audit.json --integration-output case-audit.json --case-id CASE-2026-001
```

The output identifies records by line index only. It never includes the supplied password, custom blocklist entries, or a derived password hash. The selected profile and effective thresholds are recorded in the report. Add `--integration-output` to export a second JSON report using CyberSentinel Integration Report v1.0; `--case-id` associates it with an analyst-assigned case. The native report remains unchanged. The normalized export contains only record indices, policy findings, thresholds, and non-secret source references—never credential values or password hashes.

## Privacy and safety

- PassAudit is offline and does not attempt logins.
- It does not brute-force, crack password hashes, or contact authentication services.
- Password values are processed in memory and are not written to reports.
- Input files may contain highly sensitive credentials. Restrict access and securely handle or destroy them according to your organization's procedures.
- Do not collect or audit passwords without explicit authorization.

## Limitations

The built-in weak-password list is intentionally small. Character-space estimates are theoretical upper bounds and do not model real-world guessing behavior, leaked-password corpora, or modern password crackers. A "strong" result is not a guarantee of safety.

## Project status

Version 0.1.0 — Alpha.

## License

MIT. See [LICENSE](LICENSE).
