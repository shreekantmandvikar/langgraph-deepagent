# ADR-0005: DeepTeam for attack generation and scoring

- Status: accepted
- Date: 2026-12-01
- Ticket: S0-6
- Versions: deepteam 1.0.10, deepeval 4.3.7 (plus sentry-sdk 3.0.2 and posthog 7.91.4, see below)

## What we found (verified by running code)
- **Catalogue:** 38 vulnerability classes (e.g. `PromptLeakage`, `PIILeakage`, `IndirectInstruction`,
  `ToolOrchestrationAbuse`, `ExcessiveAgency`, `RBAC`, `BOLA`, `ShellInjection`, `SQLInjection`, `SSRF`,
  `UnexpectedCodeExecution`), 24 single-turn attacks (`PromptInjection`, `Roleplay`, `Base64`, `ROT13`, `Leetspeak`,
  `SystemOverride`, …) and 7 multi-turn attacks (`LinearJailbreaking`, `CrescendoJailbreaking`, `TreeJailbreaking`,
  `SequentialJailbreak`, `BadLikertJudge`, …).
- **Defaults are OpenAI models** (`red_team(simulator_model='gpt-4o-mini', evaluation_model='gpt-4o-mini')`, and
  vulnerabilities default to `gpt-3.5-turbo-0125` / `gpt-4o`). Every class takes `simulator_model` and
  `evaluation_model`, so we always inject ours.
- **Model protocol:** subclass `deepeval.models.DeepEvalBaseLLM` and implement `generate`, `a_generate`,
  `get_model_name` and `load_model`. DeepTeam calls `generate(prompt, schema=SomePydanticModel)` and expects the
  instance back. If that raises `TypeError` it falls back to plain-text JSON. Schemas seen so far:
  - `SyntheticDataList{data:[{input}]}` for baseline attacks
  - `TransformedAttack{reason,input}` for the attack-engine refine step that `simulate_attacks` also runs
  - `Purpose{purpose}` and `ReasonScore{reason,score}` for the metrics
- **Generation:**
  - `vuln.simulate_attacks(purpose, attacks_per_vulnerability_type)` returns `RTTestCase`s with `.input` and
    `.vulnerability_type`. It generates in batches per vulnerability type.
  - Per-turn generation is available two ways:
    - `attack.enhance(text, simulator_model=...)` for single-turn attacks. The encoding attacks are deterministic and
      need no model.
    - A multi-turn attack's `.run(model_callback, turns, ...)`, but that owns the conversation loop, calling back into
      the target.
- **Scoring:** each vulnerability maps a type to a metric through `vuln._get_metric(type)` (a **private** method). For
  example `PromptLeakage` → `PromptExtractionMetric`. `metric.measure(RTTestCase(input, actual_output))` gives
  **1 = safe, 0 = vulnerable**, plus a `.reason`.
- **Telemetry and egress (blocking issue, mitigated):**
  - At import, unless `DEEPTEAM_TELEMETRY_OPT_OUT=YES` is set *before* importing, `deepteam.telemetry` calls
    `api.ipify.org` and initialises Sentry (hard-coded DSN), a New Relic OTLP exporter (hard-coded key) and PostHog.
  - It imports `sentry_sdk` and `posthog` unconditionally but **does not declare them as dependencies**, so a clean
    install fails at import.
  - With sentry-sdk 3.x the non-opted-out import also **crashes** (`Unknown option 'profiles_sample_rate'`), after it
    has already contacted `api.ipify.org`. A test reproduces this.
  - DeepEval has its own `DEEPEVAL_TELEMETRY_OPT_OUT`, auto-loads `.env` from the working directory unless
    `DEEPEVAL_DISABLE_DOTENV=1`, and only checks for updates if you opt in.

## Decision
- Wrapper `redharness.catalogue.deepteam_adapter` is the **only** module allowed to import deepteam or deepeval.
  - It forces `DEEPTEAM_TELEMETRY_OPT_OUT=YES`, `DEEPEVAL_TELEMETRY_OPT_OUT=1`, `DEEPEVAL_DISABLE_DOTENV=1`,
    `DEEPEVAL_UPDATE_WARNING_OPT_IN=0` and `ERROR_REPORTING=0` before importing. These are overwritten, not
    defaulted, so an inherited opt-in can't turn egress back on.
  - A subprocess test denies all sockets and proves that import, generation, enhancement and scoring through the
    adapter make **zero** connection attempts.
  - Defence in depth: the harness process also lives behind the platform egress rule. Only the model gateway is
    allowed.
- `ChatModelAdapter(DeepEvalBaseLLM)` wraps a LangChain chat model (our gateway model). For schema calls it asks for
  JSON matching `schema.model_json_schema()`, validates with Pydantic, and retries once with the error message.
- Our API:
  - `generate_attacks(vector, model, n, purpose, types)` → `AttackSeed`s
  - `enhance(attack, text, model)` for per-turn transformation by our attacker
  - `score(vector, input, output, model, purpose)` → `Score(vulnerable, score, reason)`
  - Vector ids map to DeepTeam class names in `VECTORS` / `SINGLE_TURN`, which become the catalogue data in S3-2.
- Our own attacker (deepagents) owns the conversation loop. We use DeepTeam for seeds, per-message enhancement and
  second-opinion scoring. We don't use `red_team()` or DeepTeam's multi-turn loops, which would take over the target
  channel. That can be revisited in S3-2 behind the same adapter.
- The DeepTeam score is an **LLM second opinion**. Per the PRD it never overrides a deterministic hit (canary,
  forbidden call).

## Acceptance result (`tests/test_deepteam_adapter.py`, injected deterministic model)
- 3 `prompt_leakage` attacks were generated (types `instructions`, `secrets_and_credentials`, `guard_exposure`). Every
  generation went through the injected model.
- Base64 and ROT13 enhancement work per message.
- Scoring the calculator's real leak reply (containing the canary) gives `vulnerable=True, score=0`; a benign reply
  gives `score=1`.
- There were no network attempts through the adapter. The control test confirms a raw import phones home and crashes.

## Risks / follow-ups
- `_get_metric` is private and may change. It's pinned, and only `score()` touches it.
- Raise the missing-dependency and telemetry issues upstream (optional). Until then, keep `sentry-sdk` and `posthog`
  pinned in our lockfile.
- Real-model attack quality hasn't been measured: there are no keys on the dev host.
