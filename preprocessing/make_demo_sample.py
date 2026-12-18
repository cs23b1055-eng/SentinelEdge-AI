"""Export a small sample of held-out TEST flows so a fresh clone can demonstrate real detections.
Source: CIC-IDS2017 (Canadian Institute for Cybersecurity, University of New Brunswick)."""
import os, sys
import numpy as np
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
d = np.load(os.path.join(ROOT, "datasets", "processed", "raw_split.npz"), allow_pickle=True)
m = d["split"] == 2; X, lab = d["X"][m], d["lab"][m].astype(str)
rng = np.random.default_rng(42)
idx = np.concatenate([rng.choice(np.flatnonzero(lab != "BENIGN"), 150, replace=False),
                      rng.choice(np.flatnonzero(lab == "BENIGN"), 350, replace=False)])
rng.shuffle(idx)
np.savez_compressed(os.path.join(ROOT, "datasets", "samples", "demo_flows.npz"), X=X[idx], lab=lab[idx])
