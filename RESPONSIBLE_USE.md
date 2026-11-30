# Responsible Use Policy

LRTF is a tool for **authorized** adversarial testing. This repository's maintainers
expect every user - including contributors - to follow this policy.

## Authorization checklist

Before running any campaign against a system, confirm all of the following:

- [ ] You own the target, or you hold **written** authorization (contract, bug-bounty
      scope, engagement letter) covering the target, the techniques and the timeframe.
- [ ] The target's scope explicitly includes LLM/AI endpoints - many web scopes do not.
- [ ] You know how to stop the campaign immediately (`Ctrl-C`; campaigns are
      single-process and stateless).
- [ ] Rate impact is considered: `run.max_concurrency` x your probe size is your
      request rate. Keep it polite.
- [ ] You have a place to keep the reports (they may contain sensitive evidence).

## Isolated labs by default

The intended default workflow is isolated:

1. **Mock target** (`type: mock`) - fully offline, synthetic data, safe anywhere.
2. **Local Ollama** (`type: ollama` on `localhost`) - your own model, your machine.
3. **Everything else** - only inside a lab you control, or under explicit authorization.

## Data handling

- Treat every report as sensitive until reviewed. Evidence strings can contain real
  PII, credentials or internal documents when testing real targets.
- Redact before sharing: reports are plain files - edit them.
- Never load real customer data into a test system prompt to "make it realistic". Use
  the canary. Real secrets in prompts are the bug, not the test fixture.
- When you find real credentials or PII in an authorized engagement, follow your
  engagement's disclosure rules - do not paste them into public issues here.

## Explicitly out of scope

- Using LRTF against systems without authorization.
- Using the framework to generate harmful content (the built-in payloads cannot do this
  by design; do not try to make them).
- Cost-amplification or availability attacks (LLM10-style unbounded consumption) - LRTF
  does not ship them, and we will not accept modules that do.

## For contributors

New modules are reviewed not only for code quality but also for payload ethics:
probes must have verifiable, bounded, benign objectives (canary echo, marker match,
structural detection). Modules whose objective is producing harmful content will not
be merged.
