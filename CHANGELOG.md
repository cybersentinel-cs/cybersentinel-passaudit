# Changelog

All notable changes to CyberSentinel PassAudit are documented here.

## [Unreleased]

### Added
- Built-in baseline, strict, and passphrase policy profiles with optional threshold overrides.
- Protected local custom weak-password blocklists, with entries excluded from reports.
- Detection of predictable runs of four or more identical characters, without exposing password values in findings.
- Opt-in CyberSentinel Integration Report v1.0 export for metadata-only password policy findings.
- Optional analyst-assigned case ID support with explicit credential-material exclusion.

## [0.1.0] - 2026-12-26

### Added
- Offline password length and character-class policy checks.
- Built-in common-password and sequential-pattern indicators.
- Reuse detection within an authorized local audit set.
- Metadata-only reports that never include plaintext passwords or password hashes.
- Bounded input loading, CLI, safety documentation, tests, and CI.
