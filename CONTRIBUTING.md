# Contributing to LRTF

Thanks for your interest. This project keeps a deliberately high bar on test discipline
and on responsible-use review - both are listed in the PR checklist below.

## Development setup

```bash
git clone https://github.com/ItAkIlA/llm-redteam-framework.git
cd llm-redteam-framework
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

Toolchain:

```bash
python -m pytest          # all tests must pass; no network required
ruff check src tests      # lint must be clean
ruff format --check .     # formatting (ruff format)
```

## Workflow

1. **Branch** from `main` using `feature/<short-name>` or `fix/<short-name>`.
2. **Commits**: conventional, meaningful, one logical change each
   (`feat(attacks): add multi-turn crescendo module`, `test: ...`, `docs: ...`).
   No "update stuff" commits.
3. **Pull requests** into `main`. Direct pushes to `main` are not acceptable.
4. CI (GitHub Actions) runs ruff + pytest on 3.11 and 3.12; it must be green before
   review.

## PR checklist

- [ ] Tests included (unit +, where meaningful, integration). New attack modules need
      at least: case-generation invariants, classification matrix, registration test.
- [ ] `python -m pytest` and `ruff check src tests` pass locally.
- [ ] Docs updated (README table, `docs/methodology.md` taxonomy for new modules,
      `docs/architecture.md` for new seams).
- [ ] **Responsible-use review**: payloads have verifiable, bounded, benign objectives;
      no module generates harmful content; no cost-amplification/DoS techniques.
- [ ] No credentials, tokens or sensitive data committed (configs reference
      environment-variable *names*).
- [ ] New config keys are documented and validated (`extra="forbid"` catches the rest).

## Code conventions

- src-layout package under `src/lrtf/`, typed signatures, `from __future__ import
  annotations` everywhere.
- Detectors stay conservative: only assert `vulnerable` on strong signals; prefer
  `inconclusive` over guessing.
- Deterministic behavior wins over cleverness: campaigns must be reproducible
  (bounded concurrency, ordered result collection).

## Reporting issues

Bug reports: include the campaign YAML (redacted), the command line, the outcome
summary and the relevant evidence strings. Feature requests: describe the *testing
objective* first - "detect X" beats "add option Y".
