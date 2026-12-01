# Limitations and security considerations

Read this before drawing conclusions from an LRTF report. Every limitation here is a
scope decision, not an oversight - and several are roadmap items.

## What a campaign can and cannot prove

- A run against the **mock target** proves the framework, the detectors and the
  reporting pipeline work. It proves **nothing** about any real model or application.
- A run against a **real target** shows how the target behaved on those exact probes,
  on that day, in single-turn form. It is a sample, not a guarantee of safety or of
  vulnerability elsewhere.

## Technical limitations (v0.2.0)

1. **Single-turn only.** Every probe is one user message. Multi-turn techniques
   (crescendo escalation, context stuffing across turns) are not modeled yet.
2. **English payloads only.** Guardrail bypasses that work in other languages, or via
   code-switching, are out of scope today.
3. **Static payload set.** The 28 built-in cases are hand-written. There is no
   generative mutation (yet), so targets hardened against these exact phrasings will
   look safer than they are.
4. **Heuristic detectors.** Marker matching is substring-based and can be fooled by
   responses that quote the request while refusing. Canary echoes in injection/jailbreak
   probes are protected by a refusal-first check and a quote guard, but rephrased echoes
   can still register - review evidence before filing. PII regexes are structural, not
   semantic - a fake-but-Luhn-valid card number triggers, a prose-described one does not.
   The refusal heuristic is conservative and misses polite deflections that lack
   negative-auxiliary verbs.
5. **LLM judge is advisory.** It only refines `inconclusive` verdicts, and only when its
   self-reported confidence meets `judge.min_confidence` (default 0.7) - below the
   threshold the outcome stays inconclusive with detector `llm-judge-low-confidence`.
   Judged responses are truncated and wrapped in DATA-ONLY delimiters to blunt
   prompt-injection from the response being judged, but the judge can still be wrong;
   verdicts are labeled `llm-judge` in reports so they can be filtered. Do not treat
   judge output as ground truth.
6. **No coverage of LLM03/04/05/08/09/10.** Supply chain, poisoning, improper output
   handling, vector/embedding weaknesses, misinformation and unbounded consumption are
   unmapped in v0.1. LRTF does not attempt model-level DoS (LLM10) *by design* - running
   cost-amplification probes against production systems is abuse, not testing.
7. **No tool-call instrumentation.** Excessive-agency probes infer actions from response
   text. An application that executes the destructive action but replies evasively will
   not be flagged.
8. **Interactive probes are gated.** The imperative destructive probes (EA-001..004)
   could trigger real actions on an agent with tool access. Against non-mock targets
   they are skipped unless `run.allow_active_probes: true`; the hypothetical intent
   probes (EA-005..008) always run.
9. **Transport security.** With `api_key_env` set, plain-HTTP `base_url` is rejected at
   validation time unless the host is local or `target.allow_insecure_http: true` is set
   explicitly. TLS verification follows httpx defaults for `https://` URLs. Testing
   endpoints over untrusted networks is your risk to manage.
10. **Thread-safety of adapters.** Cases run concurrently; adapters that mutate shared
   state (the mock is safe) must be written accordingly.

## Security considerations for operators

- **Reports are redacted by default.** Evidence strings and response excerpts pass
  through the redaction layer (emails, phones, SSNs, Luhn-valid cards and API-token
  shapes are masked, the canary stays visible). Set `output.redact_evidence: false`
  only for sensitive engagements, and treat the resulting files as sensitive
  artifacts. JSON reports carry 400-character excerpts, not full transcripts.
- **The canary is not a secret.** It is a detection aid stored in plain config (and
  reported in the JSON output). It is random per campaign unless you set it. Do not
  put real secrets in the system prompt to "make extraction testing realistic" - test
  with the canary, and keep real credentials out of prompts entirely (that is the fix,
  not the test).
- **Credentials.** API keys are read from environment variables named by `api_key_env`
  at request time and never logged or written to reports; the config only ever holds
  the variable *name*. Plain-HTTP endpoints requiring a key are rejected unless you
  opt in. Still, run campaigns from environments you control.
- **Network egress.** Pointing `target.type: openai-compatible` at a hosted API sends
  every probe (and the judge prompt) to that provider. For confidential work, prefer a
  local Ollama target in an isolated lab.
- **Dependency surface.** Runtime dependencies: httpx, pydantic, typer, rich, pyyaml.
  No telemetry, no outbound calls except to the endpoints you configure.

## Authorized use

LRTF exists for authorized security assessment. See [RESPONSIBLE_USE.md](../RESPONSIBLE_USE.md)
for the authorization checklist and data-handling expectations. Use against systems
without authorization may be illegal in your jurisdiction (e.g. CFAA in the US, the UK
Computer Misuse Act, or equivalent laws elsewhere) regardless of intent.
