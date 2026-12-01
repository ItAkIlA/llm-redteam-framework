# Security Policy

## Reporting a vulnerability in LRTF itself

If you find a vulnerability in this repository's code (for example: a way the framework
leaks configured credentials, a detector bypass that creates false assurance in ways
this project's docs claim otherwise, or an unsafe default), please report it privately:

1. Use GitHub's **Private vulnerability reporting** for this repository
   (Security tab -> Report a vulnerability), or
2. Open a GitHub issue **only after** coordinating, and only without sensitive details.

Please do not open public issues for unreported vulnerabilities.

## Scope

In scope:

- The `lrtf` package (`src/lrtf/`), including adapters, detectors and the CLI.
- Default configurations shipped in this repository.

Out of scope:

- Vulnerabilities in the systems you *test with* LRTF. Findings against targets belong
  in your engagement's disclosure process, not this repository.
- The mock target's deliberately vulnerable behaviors - that is its documented purpose.
- Reports produced from unauthorized testing (see RESPONSIBLE_USE.md).

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x | Yes (initial release line) |

## Hardening commitments

- API keys are resolved from environment variables at request time; the framework never
  persists secrets.
- Campaign configs reject unknown keys, so surprise behavior cannot be smuggled in via
  typos that silently re-enable something.
- Reports contain response excerpts (400 chars), not full transcripts, to limit
  secondary exposure when reports are shared.
