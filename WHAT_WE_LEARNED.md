# What we learned (OpenMinion 0.1.27)

## Worked well
- `pip install openminion` was clean, and `Agent` plus `@tool` was quick to integrate.
- `setup --no-chat` stores the environment variable's name, not the key.
- The built-in `echo` provider allows offline smoke tests.
- Provider failures arrive as typed `ProviderError` with a readable message.

## Rough edges observed
1. **Closure judge and tool-call replies.** After a tool runs, the runtime makes a "judge" call that offers a forced
   `submit_output` tool. With the `openai` provider and an unrecognised model name (`scripted`), a reply carrying valid
   arguments only in the tool call was rejected (`invalid_structured_output`). The turn ended with
   "closure judgment unavailable". It was accepted once the same JSON was also in the message content.
   Extraction depends on a per-model profile, so this needs re-checking with a real model before filing as a bug.
   *Suggestion:* when a tool is forced, always accept its arguments.
2. **That failure reaches `output_type` users as a format error.** We saw `AgentOutputValidationError`, with the real
   cause only in `raw_text`. *Suggestion:* raise a distinct runtime error.
3. **Many model calls per turn.** One investigation with one tool made 8 requests (entry, freshness classification,
   finalization status, closure judge and others). This matters for latency, cost and rate limits.
   *Suggestion:* document this and allow disabling optional classifiers for application use.
4. **`forced_tools` with `echo`** ran to completion with `tool_calls: 0` and no warning.
   *Suggestion:* warn when a forced tool was not executed.

5. **The Groq preset recommends a retired model.** `setup --list-providers` suggests `llama-3.3-70b-versatile`.
   Our first real run with it failed: HTTP 404, "does not exist or you do not have access to it". Groq's deprecations
   page lists it as shut down on 2026-08-16 for free and developer tiers, with `openai/gpt-oss-120b` as a replacement.
   `setup` accepted it because no connection check ran. *Suggestion:* update the preset's recommended model.

6. **A structured request failed task intake (real run, Groq `openai/gpt-oss-120b`).** Our prompt carried an alert
   record as JSON. The turn ended with "I could not safely update the task conditions" before any tool ran
   (`invalid_or_missing_update`), and the session was left waiting for the user. Task intake expects the model to quote
   the request verbatim. We shortened the prompt and let a tool supply the data.
   *Suggestion:* let SDK callers skip task intake for one-shot runs, and raise a typed error instead of a chat reply.

7. **Closure judge failed with a real model (Groq `openai/gpt-oss-120b`).** The model's tool calls ran and returned
   alert data, then the judge call returned a reply that could not be parsed (`brain.closure_gate.invalid_structured_output`).
   The completed work was discarded and the turn ended "unverified". We found no setting to skip the judge, so our
   default mode gathers evidence in the application and runs the agent without tools. *Suggestion:* retry the judge,
   or return the answer marked unverified instead of dropping it.
8. **Free-tier rate limits.** That tool run made entry, several act, judge, reflect and freshness calls. Many attempts
   returned `RATE_LIMITED` (Groq limit 8,000 tokens per minute) and the turn took about 177 s.
9. **Freshness classifier and strict providers.** One classifier call got HTTP 400 because the model's `domain` value
   was not in the schema's allowed list. The runtime fell back and continued.

10. **`instructions` did not reach the first model call.** We put evidence in `instructions`; the model replied asking
    for the alert details. Moving the evidence into the user message fixed it.
    *Suggestion:* include the override system prompt in the entry call, or document that it is not.
11. **`result.metadata["model"]` is `brain-orchestrator`**, not the model that answered.

12. **Reply shape varies between runs.** With `output_type`, one real reply nested the object as `{"answer": {...}}` and
    failed validation. We accept that form and retry once. *Suggestion:* offer a built-in validation retry.

## About our own system
- The first real reply read the microsecond flow duration as seconds. We now send units.
- Model text can still overreach: one reply claimed a match with "known DDoS examples" that we never supplied, and
  read the related-alert count as an alert ID. This is why it is labelled unverified.
- The dataset CSVs have no addresses or protocol, so dataset-replay reports leave those fields empty.
- The committed synthetic PCAPs are all classified benign; they test plumbing, not detection.
