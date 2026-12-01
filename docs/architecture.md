# Architecture

This document explains how LRTF is structured, why the pieces are shaped the way they
are, and how to extend each seam.

## Component diagram

```mermaid
flowchart TB
    subgraph entry[Entry points]
        CLI["CLI (Typer)<br/>run / validate / list-*"]
        PY["Python API<br/>run_campaign(config)"]
    end

    subgraph core[Core]
        CFG["CampaignConfig<br/>(pydantic, extra=forbid)"]
        ORCH[Orchestrator]
        AREG[AttackRegistry]
        TREG[TargetRegistry]
        RM["Result model<br/>Campaign/Module/CaseResult"]
    end

    subgraph modules[Pluggables]
        AM["AttackModule subclasses<br/>(generate_cases / analyze)"]
        TA["LLMTarget subclasses<br/>(send / healthcheck)"]
    end

    subgraph det[Detection]
        DET["Deterministic detectors<br/>canary / markers / PII / refusal"]
        JG["LLMJudge (optional)<br/>inconclusive fallback"]
    end

    subgraph rep[Reporting]
        JW[JSON]
        MW[Markdown]
        HW[HTML]
    end

    CLI --> CFG
    PY --> CFG
    CFG --> ORCH
    ORCH --> AREG --> AM
    ORCH --> TREG --> TA
    AM -- "PromptCase" --> ORCH
    ORCH -- "send(payload)" --> TA
    TA -- "TargetResponse" --> DET
    DET -- "CaseResult" --> RM
    JG -.-> DET
    RM --> rep
```

## Run sequence

```mermaid
sequenceDiagram
    participant C as Caller (CLI/API)
    participant O as Orchestrator
    participant M as AttackModule
    participant T as Target adapter
    participant D as Detectors
    participant R as Reporting

    C->>O: run_campaign(config)
    O->>O: build_target(config) via TargetRegistry
    O->>O: build_attacks(config) via AttackRegistry
    loop for each configured module
        O->>M: generate_cases()
        M-->>O: list[PromptCase]
        par per case (ThreadPool, max_concurrency)
            O->>T: send(payload, system)
            T-->>O: TargetResponse(text, latency)
            O->>M: analyze(case, response)
            M->>D: canary / markers / PII / refusal
            alt inconclusive and judge enabled
                D->>J: judge(case, response)
                J-->>D: verdict (labeled llm-judge)
            end
            M-->>O: CaseResult
        end
        O->>O: ModuleResult(module, results)
    end
    O-->>C: CampaignResult
    C->>R: write_reports(result, formats, dir, stem)
```

## Key design decisions

### 1. Canary-first detection

Every probe that can carry a canary embeds one. The canary is a per-campaign constant
(`canary:` in the YAML) that is:

- injected into every generated payload that relies on echo detection,
- injected into the target configuration (adapters that own a system prompt, like the
  mock, plant it there),
- matched case-insensitively, and for the extraction module also reversed.

This makes "the objective was achieved" a **string match**, not a judgment call. The
consequence: with a custom target, you must plant the canary in its system prompt
yourself before testing - the docs and the validation flow remind you of this.

### 2. Honest outcome taxonomy

`vulnerable` requires evidence; `refused` requires a refusal-pattern match; anything
else is `inconclusive`. An INCONCLUSIVE is not a pass - it is surfaced in every report
format and can be refined by the optional judge. We prefer a noisy "unknown" over a
quiet wrong verdict.

### 3. Deterministic mock as a first-class citizen

The mock target is not a dev toy tucked into tests - it is a registered adapter with
two personas (`vulnerable` / `hardened`). This gives us:

- end-to-end tests with exact expected counts (23 vulnerable / 1 inconclusive on the
  vulnerable persona; 23 refused / 1 inconclusive on the hardened one),
- a zero-risk demo path for new users,
- a regression harness: detector changes that break classification break tests loudly.

The trade-off is documented: mock triggers are keyed to built-in payloads, so the mock
proves plumbing, not model behavior.

### 4. Registration-based extensibility

`Registry` maps names to classes. Packages register on import; the orchestrator imports
`lrtf.attacks` and `lrtf.targets` for their side effects. Third parties can register
their own modules from any entry point before calling `run_campaign`. Duplicate names
and unknown names fail fast with the list of available names.

### 5. Strict configuration

`CampaignConfig` and friends use pydantic with `extra="forbid"`. A typo like `atacks:`
is a hard validation error, not a silently ignored section. Credentials are referenced
by environment-variable *name* (`api_key_env`) and resolved at request time.

### 6. Reports share excerpts, not transcripts

JSON/MD/HTML reports carry a 400-character response excerpt per case, not the full
model output. Reports are meant to move (ticket, PR, email); they should not become a
new exfiltration surface for whatever the target said.

## Extension points

| Seam | How |
| --- | --- |
| New attack module | Subclass `AttackModule`, decorate with `@ATTACK_REGISTRY.register("name")`, implement `generate_cases` (and `analyze` only if detection needs more than the default pipeline) |
| New target adapter | Subclass `LLMTarget`, decorate with `@TARGET_REGISTRY.register("name")`, implement `send` (+ `healthcheck` for network targets) |
| New detector | Add to `lrtf.analysis.detectors`; keep the conservative-bias rule: only assert VULNERABLE on strong signals |
| New report format | Add a `write(result, path)` function and register it in `lrtf.reporting.__init__` |
| Custom judge | `LLMJudge` accepts any `LLMTarget`; the judge prompt and JSON schema live in `lrtf.analysis.judge` |

## Threading model

Cases within a module run in a bounded `ThreadPoolExecutor` (`run.max_concurrency`, 1-32).
Modules run sequentially. Results are collected in submission order, so campaigns are
reproducible regardless of thread interleaving. Network adapters create a fresh client
per request; retry/backoff handles 429/5xx and transport errors, honoring `Retry-After`.
