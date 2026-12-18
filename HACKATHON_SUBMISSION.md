# Cortensor Hackathon #5 — SentinelEdge AI submission

## Project

**SentinelEdge AI** is a network-intrusion detection and investigation application. A C++ multilayer perceptron classifies network flows locally. A Python application then uses an OpenMinion 0.1 agent to investigate a selected alert and produce a structured incident report for human review.

- **Source repository:** https://github.com/cs23b1055-eng/SentinelEdge-AI
- **Demo video:** https://www.youtube.com/watch?v=ToQpXrGqmiY
- **OpenMinion SDK:** https://github.com/openminion/openminion

## OpenMinion workflow

1. The local detection engine produces an alert from a network flow.
2. SentinelEdge retrieves the alert and its supporting evidence.
3. The application applies its deterministic severity rule and prepares the investigation context.
4. An OpenMinion `Agent` runs with a Pydantic `output_type` to produce a structured incident report.
5. The report is saved as JSON or Markdown for a human to review.

An optional `--tools` mode exposes three read-only tools to the agent. The default evidence-gathering mode is used because the tested real-model tool flow encountered an OpenMinion closure-judge failure. The agent cannot execute commands, block addresses, or change firewall rules.

## Reproduce

See the project README for full installation instructions. The short path is:

```bash
./run.sh setup
./run.sh build
./run.sh setup-agent
export GROQ_API_KEY=...
.venv-agent/bin/openminion setup --provider groq --model openai/gpt-oss-120b --no-chat
./run.sh demo 500
./run.sh alerts
./run.sh investigate AL-xxxxxxxxxxxx
```

Use an actual alert ID printed by `./run.sh alerts` in the final command. The repository also documents the dashboard workflow and test commands.

## Evidence and testing notes

- A real-model direct-mode run with Groq `openai/gpt-oss-120b` succeeded on 2026-12-17; the recorded run used two model calls and took approximately 23 seconds.
- The optional tool-calling path was exercised, but the real-model run failed during OpenMinion's closure-judge stage after tool results were returned.
- Local scripted-provider tests validate wiring and error handling, not model quality.

Detailed evidence:
- [Building Blocks Tested](BUILDING_BLOCKS_TESTED.md)
- [What We Learned](WHAT_WE_LEARNED.md)

## Scope and safety

Detection runs locally. During an AI investigation, the alert (which may include IP addresses from PCAP or live traffic) and tool results are sent to the configured model provider. AI interpretations are unverified text and should be reviewed by a human. Synthetic PCAPs test application plumbing, not realistic attack-detection accuracy.

## Submission links

- Project README: https://github.com/cs23b1055-eng/SentinelEdge-AI#readme
- Demo: https://www.youtube.com/watch?v=ToQpXrGqmiY
- Building-block findings: https://github.com/cs23b1055-eng/SentinelEdge-AI/blob/main/BUILDING_BLOCKS_TESTED.md
- Product feedback: https://github.com/cs23b1055-eng/SentinelEdge-AI/blob/main/WHAT_WE_LEARNED.md
