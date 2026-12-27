# Privacy and Safety Model

PassAudit is an offline policy evaluator, not a password attack tool.

## Processing guarantees

- Password values are read from a local UTF-8 file.
- Values are processed in memory only.
- Reports contain record indexes, lengths, character-class counts, heuristic labels, and findings.
- Reports never contain plaintext passwords, custom blocklist entries, or password hashes.
- Custom weak-password blocklists are read from protected local files and processed in memory.
- Reports record only the selected policy profile, thresholds, and number of custom blocklist entries.
- No network requests, login attempts, brute-force operations, or hash cracking are performed.

## Heuristic limitations

- The built-in common-password set is intentionally small.
- Character-space bits are a theoretical upper bound based on character classes, not a real-world guessability estimate.
- Pattern checks are simple and do not replace breached-password screening.
- Reuse detection only compares records in the supplied file.

## Operational handling

Password input files are sensitive credential material. Restrict access, use approved secure transfer and storage methods, avoid committing samples to source control, and securely remove temporary copies after authorized analysis. Do not use this tool on passwords collected without permission.
