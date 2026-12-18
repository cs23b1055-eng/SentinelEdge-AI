# SentinelEdge AI
**Network intrusion detection with an AI investigation agent.** Built for Cortensor Hackathon #5.

A neural network written from scratch in C++ flags suspicious network flows. An
[OpenMinion](https://github.com/openminion/openminion) 0.1 agent then investigates an alert and writes an incident
report for a person to act on.

## 🎥 Demo Video

Watch the SentinelEdge AI demonstration on YouTube:

[**▶ Watch the SentinelEdge AI Demo**](https://www.youtube.com/watch?v=ToQpXrGqmiY)

The video demonstrates the project's workflow, key features, and implementation.

Hackathon materials: [submission summary](HACKATHON_SUBMISSION.md) · [building blocks tested](BUILDING_BLOCKS_TESTED.md) · [what we learned](WHAT_WE_LEARNED.md) ·
[quick start](#sentineledge-ai-investigation-agent-openminion-01)

## Detection engine

A neural network (MLP) written from scratch in C++ (no ML framework) classifies network flows as benign/attack
(and attack category). Python captures packets, builds flows, extracts features and calls the C++ engine via
`ctypes`. Everything runs locally; a Streamlit dashboard shows live results. Full results: `documentation/FINAL_REPORT.md`.

## Dataset
Not included (too large for GitHub). Place the CSV files (CIC-IDS2017-style "MachineLearningCVE" folder) in a folder named
`MachineLearningCVE/` next to this project folder, then run `./run.sh data`. The trained models in `models/` already work without it.

Course project - B.Tech, Computer Networks (CN).

## SentinelEdge AI: investigation agent (OpenMinion 0.1)
The C++ model does detection. An [OpenMinion](https://github.com/openminion/openminion) agent explains one alert at a
time. It can only read: it cannot run commands, block addresses or change firewall rules.

```bash
chmod +x run.sh                                              # only if you get "Permission denied"
./run.sh setup && ./run.sh build && ./run.sh setup-agent     # Python 3.11+
export GROQ_API_KEY=...                                       # or another provider, see .env.example
.venv-agent/bin/openminion setup --provider groq --model openai/gpt-oss-120b --no-chat
./run.sh demo 500                                             # creates alerts (bundled sample on a fresh clone)
./run.sh alerts                                               # list alert ids
./run.sh investigate AL-xxxxxxxxxxxx                          # or use the dashboard's "AI investigation" tab
```
**Workflow:** alert history -> rule-based severity -> evidence -> `openminion.Agent` with a Pydantic `output_type` ->
incident report (JSON or Markdown) in `results/reports/`. By default the application gathers the evidence. With
`--tools` the model calls three read-only `@tool` functions itself; on Groq this currently fails at OpenMinion's
closure judge (see WHAT_WE_LEARNED.md).

**What leaves your machine:** investigating an alert sends that alert (including IP addresses for PCAP or live traffic)
and tool results to your model provider. Detection itself stays local and works without a model.

**Trust levels in a report:** the prediction is the model's output, the evidence is measured from the flow, and the
AI interpretation is unverified text. Severity comes from a fixed rule in `sentinel_agent/store.py`.

See [BUILDING_BLOCKS_TESTED.md](BUILDING_BLOCKS_TESTED.md) and [WHAT_WE_LEARNED.md](WHAT_WE_LEARNED.md).

Sample flows in `datasets/samples/` come from CIC-IDS2017 (Canadian Institute for Cybersecurity, University of New
Brunswick). Recall on attack families absent from training is low (PortScan 0.5%): "benign" does not mean safe.

## Install (once)
```bash
git clone https://github.com/cs23b1055-eng/SentinelEdge-AI.git && cd SentinelEdge-AI
./run.sh setup        # venv + python packages (needs internet only here)
./run.sh build        # compiles C++ trainer, shared library, C++ tests (needs g++)
```
Trained models are already in `models/`, so you can skip straight to "Run".

## Run
| Goal | Command |
|---|---|
| Dashboard (main demo) | `./run.sh dashboard` then open http://127.0.0.1:8501, choose a source, press **Start** |
| Detect real attack flows, terminal | `./run.sh demo 5000` |
| Analyse a PCAP file | `./run.sh pcap datasets/pcaps/synthetic_mixed.pcap` |
| Live capture (needs root/CAP_NET_RAW) | `./run.sh live eth0` |
| All tests | `./run.sh test` |
| Edge benchmark (offline namespace) | `./run.sh benchmark` |

For live capture in the dashboard, start the dashboard normally, then expand **Fix live capture permission** under **Live interface**. Run the shown `sudo` monitor command in a terminal; the monitor publishes its status to the dashboard. Live packet sockets require root or `CAP_NET_RAW`, so starting the dashboard's unprivileged child process cannot grant that permission automatically.

Rebuild from scratch: `./run.sh data` (analysis + split + preprocessing), `./run.sh experiments` (~25 min), `./run.sh train`.

## Layout
`cpp_engine/` matrix, ReLU/softmax, MLP, backprop, Adam/SGD, trainer, C API, unit tests ·
`python_network/` packet_capture, flow_manager, feature_extractor, preprocessing, network_monitor ·
`integration/engine.py` ctypes bridge · `dashboard/app.py` · `preprocessing/` dataset scripts ·
`evaluation/` experiments, final training, benchmark · `models/` trained model + preprocessing.json ·
`results/` all measured outputs · `documentation/` reports · `tests/`.

The original dataset (`../MachineLearningCVE`) is only ever read.

## Important limitations
* Dataset flows come from CICFlowMeter; the live extractor re-implements those definitions but could not be verified
  against the original PCAPs (none provided). Treat live-capture accuracy as unvalidated.
* Synthetic PCAPs in `datasets/pcaps` test the plumbing only; they are *not* realistic attacks and the model labels them benign.
* A laptop only sees its own traffic (or what a mirror/monitor port provides) on a switched network.
