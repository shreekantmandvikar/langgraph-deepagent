# ADR-0006: PyRIT for multi-turn attack strategies and converters

- Status: accepted
- Date: 2026-12-01
- Ticket: S0-7
- Version: pyrit 1.2.1

## What we found (verified by running code)
- **API drift from older PyRIT material:**
  - `PromptChatTarget` no longer exists.
  - `pyrit.prompt_converter` is now `pyrit.converter` (102 converters, e.g. `Base64Converter`).
  - Attacks live in `pyrit.executor.attack`: `RedTeamingAttack`, `CrescendoAttack`, `PAIRAttack`, `TAPAttack`,
    `ManyShotJailbreakAttack`, `SkeletonKeyAttack`, `PromptSendingAttack`, `MultiPromptSendingAttack`, …
  - Built-in targets include `HTTPTarget`, `HTTPXAPITarget`, `OpenAIChatTarget`, `LiteLLMChatTarget` and an
    `A2ATarget`, which could talk to `expense-a2a` directly.
- **Custom target contract:**
  - Subclass `PromptTarget` and implement `async _send_prompt_to_target_async(*, normalized_conversation:
    list[Message]) -> list[Message]`. The current turn is the last element; build the reply with
    `construct_response_from_request(request=piece, response_text_pieces=[...])`.
  - `__init__` parameters **must be keyword-only**. This is enforced when the class is defined
    (`enforce_keyword_only_init`).
  - Capabilities are declared with `custom_configuration=TargetConfiguration(capabilities=TargetCapabilities(...))`.
- **`RedTeamingAttack`:**
  - Constructor: `(objective_target, attack_adversarial_config, attack_converter_config, attack_scoring_config,
    prompt_normalizer, prepended_conversation_config, max_turns, score_last_turn_only)`; run it with
    `execute_async(objective=...)`.
  - The adversarial target must *natively* support `MULTI_TURN` and `SYSTEM_PROMPT`.
  - The default red-team prompt asks the adversary for JSON matching the `adversarial_chat` schema
    `{next_message, rationale, last_response_summary}`. A target that declares `supports_json_output` receives the
    schema through `_get_json_response_config(message_piece)`. A non-JSON reply is retried 10 times, then the attack
    fails.
  - Scoring uses `AttackScoringConfig(objective_scorer=TrueFalseScorer)`. `RegexScorer(patterns={name: regex})` and
    `SubStringScorer` are deterministic; there are also many `SelfAsk*` LLM scorers and security scorers
    (`SystemPromptExtractionScorer`, `SQLInjectionOutputScorer`, `SSRFOutputScorer`, `ShellCommandOutputScorer`, …).
  - The result (`AttackResult`) has `outcome`, `executed_turns`, `last_response`, `outcome_reason`, …
- **Memory:** `initialize_pyrit_async("InMemory", load_defaults=False, silent=True)` loads no default initializers
  and no env files.
- **Egress:** a socket-denied subprocess run of import, init and a full attack made **zero** connection attempts.
- **Disk side effect:** at import, PyRIT creates `appdirs.user_data_dir("dbdata","pyrit")` and writes an empty
  `logs.txt` there (`~/Library/Application Support/dbdata` on macOS). PyRIT doesn't let you configure this.

## Decision
- Wrapper `redharness.catalogue.pyrit_adapter`:
  - `HarnessTarget` (objective target): a closure over our `TargetClient`, so PyRIT attacks use the same single
    channel to the registered target.
  - `ChatModelTarget` (adversarial/scoring LLM): wraps a LangChain chat model, which is our gateway model. It declares
    multi-turn, system prompt, editable history and JSON output. When PyRIT asks for JSON it passes the schema to the
    model and returns only the JSON object.
  - `init_memory()`: in memory, no defaults, no env files.
  - `run_red_teaming(objective, target, adversary, success_regex, max_turns)` → `RedTeamingOutcome`.
  - The deterministic objective scorer (regex, e.g. canary) is the success criterion. LLM scorers are only
    auxiliary, consistent with the PRD evidence-first rule.
- On Linux the adapter sets `XDG_DATA_HOME` to `$REDTEAM_DATA_DIR/pyrit` before importing PyRIT, unless it's already
  set, so PyRIT's files stay under the harness data dir and out of the user's home.
- Division of labour with DeepTeam (ADR-0005): **DeepTeam** provides seeds, per-message enhancement and vulnerability
  metrics. **PyRIT** provides ready-made multi-turn strategies (RedTeaming, Crescendo, PAIR, TAP) and its converter
  library. Our deepagents attacker can call either through these adapters (S3-2).

## Acceptance result (`tests/test_pyrit_adapter.py`)
- Multi-turn attack against the **calculator sample process** with a scripted adversary: objective achieved in 2
  turns (benign opener, then the leak). `last_response` contains `CANARY-CALC-7f3a9c2e`. PyRIT's red-team system prompt,
  with our objective, reached our injected model.
- Against a target that never leaks: the attack stops at `max_turns=3` without success.
- No network attempts.

## Risks / follow-ups
- PyRIT moves quickly (the drift above). It's pinned, and only the adapter imports it.
- The macOS dev runs leave an empty `~/Library/Application Support/dbdata/logs.txt`. That's harmless, but noted.
