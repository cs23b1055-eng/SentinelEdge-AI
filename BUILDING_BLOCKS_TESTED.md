# Building blocks tested (OpenMinion 0.1.27, Python 3.12, Linux)

"Stand-in" means a local scripted OpenAI-compatible server. It tests wiring, not model quality.
**Real-model run:** succeeded on 2026-12-17 with Groq `openai/gpt-oss-120b` in direct mode (no tool calls):
2 model calls, 23 s, 4,514 input and 1,813 output tokens. Tool mode failed with the same model (see WHAT_WE_LEARNED.md).

| Building block | How we used it | Result |
|---|---|---|
| Agent execution | `Agent.run` with a timeout | Works (stand-in, echo) |
| Models | `groq` preset; `openai` provider with a custom `base_url`; `echo` | Groq `openai/gpt-oss-120b` works in direct mode |
| Tools | Three `@tool(min_scope="READ_ONLY")` functions (`--tools` mode) | Executed with the stand-in and with Groq `openai/gpt-oss-120b`; the real turn then failed at the closure judge |
| Structured output | Pydantic `output_type` | Valid reply parsed; prose reply raised `AgentOutputValidationError` |
| Sessions | A new session per investigation | Reusing one carried a failed turn's pending clarification forward; continuity not used |
| Permissions | `approval_callback` that always denies | Passed in; no approval was triggered, so denial is untested |
| Diagnostics | `result.metadata`, `result.stats` | Used to record provider, model, call counts and tokens |
| Errors | `ProviderError`, `TurnTimeoutError` | Refused connection, HTTP 500 and missing key reported cleanly; timeout not forced |
| Memory, tasks, delegation, skills | Not used by our code | Not tested |

Reports are cached per alert by our application, so the same alert is not analysed twice. That is not OpenMinion memory.

Reproduce: `./run.sh setup-agent && ./run.sh agent-test`
