# Issue 002: Evidence registrar and audit log

## Goal
Implement case creation, evidence registration, SHA-256 hashing, evidence ledger writing, and append-only JSONL audit logging.

## Acceptance criteria
- Registering evidence creates an evidence ledger record.
- Ledger includes ID, path, size, SHA-256, timestamp, and read-only intent.
- Execution log includes a registration event.
- Tests cover registration and non-modification of evidence.
