# Demo video script (about 3 minutes; the rules allow 1 to 5)

Before recording: start the dashboard, run one investigation to check it works, and close any window showing your API key.

| Time | Show | Say |
|---|---|---|
| 0:00 | README title | "This is SentinelEdge AI. Intrusion detectors raise many alerts, but someone still has to investigate each one. This project does the first investigation with an AI agent." |
| 0:20 | README workflow section | "Detection is a neural network written from scratch in C++. The investigation agent is built on the OpenMinion 0.1 Python SDK. The agent only reads and advises. It cannot block or change anything." |
| 0:40 | Dashboard sidebar: Dataset replay, 500 flows, press Start | "I am replaying 500 labelled flows from the CIC-IDS2017 test set. This is recorded data, not live traffic. The C++ model classifies each flow locally." |
| 1:05 | Live monitoring tab | "Here are the normal and suspicious counts, the attack categories and the time per flow." |
| 1:25 | AI investigation tab: Refresh alert list, pick an alert | "I pick one alert. The severity comes from a fixed rule, not from the AI, and these are the measured flow values." |
| 1:45 | Press Investigate alert (leave the tools box unticked) | "The application collects the evidence and related alerts, and the OpenMinion agent analyses it using a real model, gpt-oss-120b on Groq." |
| 2:10 | Result, model name, export buttons | "It explains why the flow was flagged, gives other possible explanations and suggests steps for a person. It is labelled unverified. The dataset has no IP addresses, so the report leaves them empty." |
| 2:35 | WHAT_WE_LEARNED.md | "We also tested OpenMinion itself. With the model calling tools, the calls worked but the final closure judge failed. We also found a retired model in the Groq preset. These findings are documented here." |
| 2:55 | Dashboard | "Limits: a prediction is not a confirmed attack, and attack types unseen in training are often missed. Thank you." |

If the video runs long, shorten the README parts. Waiting time for the agent (20 to 45 seconds) can be cut in editing.
