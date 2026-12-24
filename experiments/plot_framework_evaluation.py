#!/usr/bin/env python3
"""Draw the framework-evaluation figure from experiments/results/framework_evaluation.json.

One panel, two series (port-scan threshold 1 = shipped default, 10 = ablation),
one row per rate. Points are the mean over seeds, whiskers the min-max range.
"""
import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT = Path(__file__).resolve().parents[1]
data = json.loads((ROOT / "experiments/results/framework_evaluation.json").read_text())
S = data["summary"]

ROWS = [
    ("Attack stages detected", "detection.stage_detection_rate", "higher"),
    ("Attackers escalated to own incident", "incidents.attacker_escalation_rate", "higher"),
    ("Multi-stage attacks linked in one incident", "incidents.multi_stage_linked_rate", "higher"),
    ("Correlation V-measure", "correlation_quality.v_measure", "higher"),
    ("Mean incident purity", "incidents.mean_incident_purity", "higher"),
    ("Benign hosts falsely flagged", "detection.benign_host_false_alarm_rate", "lower"),
]
SERIES = [("1", "Threshold 1 port (shipped)", "#257de0"), ("10", "Threshold 10 ports", "#f47230")]

fig, ax = plt.subplots(figsize=(7.2, 3.9), dpi=200)
n = len(ROWS)
offs = {"1": 0.16, "10": -0.16}
for key, label, color in SERIES:
    for i, (_, metric, _) in enumerate(ROWS):
        st = S[key][metric]
        y = n - 1 - i + offs[key]
        ax.hlines(y, st["min"], st["max"], color=color, linewidth=2)
        ax.plot(st["mean"], y, "o", color=color, markersize=7, markeredgecolor="white",
                markeredgewidth=1.5, label=label if i == 0 else None, zorder=3)
        right = st["mean"] < 0.9
        ax.text(st["max"] + 0.015 if right else st["min"] - 0.015, y, f"{st['mean']:.2f}",
                va="center", ha="left" if right else "right", fontsize=7.5, color="#191919")

ax.set_yticks(range(n))
ax.set_yticklabels([f"{r[0]}\n({r[2]} is better)" for r in ROWS][::-1], fontsize=8, color="#191919")
ax.set_xlim(-0.02, 1.05)
ax.set_xlabel("Rate (mean over 5 seeds; line = min-max)", fontsize=8.5, color="#666666")
ax.tick_params(axis="x", labelsize=8, colors="#666666")
ax.tick_params(axis="y", length=0)
ax.grid(axis="x", color="#e6e6e6", linewidth=0.8)
ax.set_axisbelow(True)
for side in ("top", "right", "left"):
    ax.spines[side].set_visible(False)
ax.spines["bottom"].set_color("#bdbdbd")
ax.legend(loc="lower center", bbox_to_anchor=(0.5, 1.0), ncol=2, frameon=False, fontsize=8.5)
fig.tight_layout()
out = ROOT / "paper/figures/framework_evaluation.png"
out.parent.mkdir(parents=True, exist_ok=True)
fig.savefig(out, bbox_inches="tight", facecolor="white")
print("wrote", out)
