"""Builds the report figures into graphs/ (run in a NORMAL terminal, needs matplotlib):
    python3 scripts/make_graphs.py

Data sources:
  - Case A / B numbers: measured runs (scripts/case_a4.py, scripts/case_b.py)
  - Case D timeline: results/case_d_timeline.csv if present, otherwise the
    per-second output of scripts/case_d2.py from the 2 Dec 2026 run (embedded below)
  - Detector ratios: Case C run (scripts/case_c.py, 2 Dec 2026 15:54, screenshot)
  - Zero Trust decisions: logs/zt_decisions.log
  - Normal traffic: results/normal_*.csv
"""
import os, csv
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.ticker import FuncFormatter

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "graphs")
os.makedirs(OUT, exist_ok=True)

# palette (validated reference palette, light mode)
BLUE, ORANGE, AQUA, RED, VIOLET = "#2a78d6", "#eb6834", "#1baf7a", "#e34948", "#6250d6"
GRAY, INK, INK2, GRID = "#8f8d87", "#0b0b0b", "#52514e", "#e6e5e1"

plt.rcParams.update({
    "font.family": "DejaVu Sans", "font.size": 10, "axes.edgecolor": INK2,
    "axes.labelcolor": INK2, "xtick.color": INK2, "ytick.color": INK2,
    "axes.spines.top": False, "axes.spines.right": False, "axes.grid": True,
    "grid.color": GRID, "grid.linewidth": 0.8, "axes.axisbelow": True,
    "axes.titleweight": "bold", "axes.titlesize": 12, "axes.titlecolor": INK,
    "savefig.dpi": 200, "savefig.bbox": "tight", "figure.facecolor": "white",
})
fmt_int = FuncFormatter(lambda v, _: "{:,.0f}".format(v) if v >= 1 else "{:g}".format(v))


def save(fig, name):
    p = os.path.join(OUT, name)
    fig.savefig(p); plt.close(fig); print("wrote", p)


# ---------------------------------------------------------------- Case D timeline
def load_timeline():
    p = os.path.join(ROOT, "results", "case_d_timeline.csv")
    if os.path.exists(p):
        rows = [r for r in csv.reader(open(p)) if r and not r[0].startswith(("#", "t_rel"))]
        normal = [float(r[1]) for r in rows if r[2] == "normal"]
        attack = [(float(r[0]), float(r[1])) for r in rows if r[2] != "normal"]
        return sum(normal) / len(normal), attack
    # case_d2.py console output, 2 Dec 2026 (sample end time, pkt/sec)
    ends = [1.4, 2.9, 3.0] + [float(s) for s in range(4, 33)]
    pps = [77689.0, 116804.4, 7.4, 10.0, 8.0, 8.9, 10.0, 9.0, 9.0, 10.0, 9.0, 9.0, 10.0,
           9.0, 9.0, 10.0, 10.0, 9.0, 10.0, 9.0, 9.0, 11.0, 9.0, 9.0, 10.0, 9.0, 9.0,
           10.0, 9.0, 9.0, 10.0, 9.0]
    starts = [0.0] + ends[:-1]
    return 9.5, [((s + e) / 2, v) for s, e, v in zip(starts, ends, pps)]


NORMAL, TIMELINE = load_timeline()
# weighted average over the seconds the flood was still reaching the PLC
prev, pk, dur, cut_off = 0.0, 0.0, 0.0, None
for t, v in TIMELINE:
    end = 2 * t - prev
    if v > 100 * NORMAL:
        pk += v * (end - prev); dur += end - prev; cut_off = end
    prev = end
D_PEAK = pk / dur if dur else 0.0
after = [v for t, v in TIMELINE if cut_off and cut_off + 0.5 <= t <= 25]
D_AFTER = sum(after) / len(after) if after else 0.0

CASE_A, CASE_B = 735492.8, 185370.8

# ---------------------------------------------------------------- Fig 1: comparison
fig, ax = plt.subplots(figsize=(8, 4.4))
labels = ["Normal\n(no attack)", "Case A\nNo protection", "Case B\nZero Trust only",
          "Case D\nfirst %.1f s of flood" % (cut_off or 0), "Case D\nrest of flood"]
vals = [NORMAL, CASE_A, CASE_B, D_PEAK, D_AFTER]
cols = [GRAY, RED, ORANGE, BLUE, AQUA]
bars = ax.bar(labels, vals, color=cols, width=0.6, edgecolor="white", linewidth=2)
ax.set_yscale("log"); ax.set_ylim(1, 5e6); ax.yaxis.set_major_formatter(fmt_int)
ax.set_ylabel("Packets per second delivered to the PLC (log scale)")
ax.set_title("Traffic reaching the PLC under the same 3-attacker flood", loc="left")
for b, v in zip(bars, vals):
    ax.text(b.get_x() + b.get_width() / 2, v * 1.35, "{:,.1f}".format(v),
            ha="center", va="bottom", fontsize=9, color=INK)
ax.grid(axis="x", visible=False)
save(fig, "fig1_case_comparison.png")

# ---------------------------------------------------------------- Fig 2: Case D timeline
fig, ax = plt.subplots(figsize=(8, 4.2))
ax.axvspan(0, 25, color=RED, alpha=0.06, lw=0)
ax.text(0.4, 2.2e6, "flood running (h6 insider + h7, h8 outsiders), 25 s", color=INK2, fontsize=9)
ts, vs = [t for t, _ in TIMELINE], [v for _, v in TIMELINE]
ax.plot(ts, vs, color=BLUE, lw=2, marker="o", ms=4, label="Case D (Zero Trust + detector + mitigation)")
ax.axhline(NORMAL, color=GRAY, lw=1.5, ls="--", label="Normal traffic (%.1f pkt/s)" % NORMAL)
ax.axhline(CASE_A, color=RED, lw=1.2, ls=":", label="Case A average (no protection)")
ax.axhline(CASE_B, color=ORANGE, lw=1.2, ls=":", label="Case B average (Zero Trust only)")
if cut_off:
    ax.axvline(cut_off, color=INK2, lw=1)
    ax.annotate("flood stops reaching PLC\nat ~%.1f s" % cut_off, xy=(cut_off, 3000),
                xytext=(cut_off + 3, 3000), color=INK, fontsize=9,
                arrowprops=dict(arrowstyle="->", color=INK2))
ax.set_yscale("log"); ax.set_ylim(1, 5e6); ax.set_xlim(0, 32)
ax.yaxis.set_major_formatter(fmt_int)
ax.set_xlabel("Seconds since attack started"); ax.set_ylabel("Packets/sec to PLC (log scale)")
ax.set_title("Case D: packets delivered to the PLC, second by second", loc="left")
ax.legend(loc="center right", fontsize=8.5, frameon=False)
save(fig, "fig2_case_d_timeline.png")

# ---------------------------------------------------------------- Fig 3: detector
# Case C run, 2 Dec 2026 15:54 (screenshot); t = seconds from the first flagged window
h6 = [(14.765, 31508.2, "SUSPICIOUS"), (16.886, 74507.4, "ATTACK"), (18.959, 55233.5, "ATTACK"),
      (21.036, 50187.5, "ATTACK"), (23.121, 52383.2, "ATTACK"), (25.150, 60759.7, "ATTACK")]
h1 = [(10.653, 4.0), (14.765, 4.0), (21.036, 4.0), (25.150, 4.0)]
t0 = 10.653
fig, ax = plt.subplots(figsize=(8, 4.2))
ax.axhspan(3, 8, color="#eda100", alpha=0.12, lw=0)
ax.axhspan(8, 1e6, color=RED, alpha=0.06, lw=0)
ax.axhline(3, color="#b07800", lw=1, ls="--"); ax.axhline(8, color=RED, lw=1, ls="--")
ax.text(4.6, 4.3, "SUSPICIOUS band (3x-8x)", fontsize=8.5, color=INK2)
ax.text(4.6, 11, "ATTACK level (>=8x, 2 windows in a row)", fontsize=8.5, color=INK2)
ax.plot([t - t0 for t, _, _ in h6], [r for _, r, _ in h6], color=RED, lw=2, marker="o", ms=6,
        label="h6 Sensor-2 (insider flood)")
ax.plot([t - t0 for t, _ in h1], [r for _, r in h1], color=VIOLET, lw=0, marker="s", ms=6,
        label="h1 Operator (normal, sparse traffic)")
for t, r, lvl in h6:
    ax.text(t - t0, r * 1.5, lvl if lvl == "SUSPICIOUS" else "", ha="center", fontsize=8, color=INK2)
ax.annotate("ATTACK confirmed\n~2 s after first flag", xy=(16.886 - t0, 74507.4),
            xytext=(7.0, 3000), fontsize=9, color=INK, arrowprops=dict(arrowstyle="->", color=INK2))
ax.set_yscale("log"); ax.set_ylim(1, 1e6); ax.yaxis.set_major_formatter(fmt_int)
ax.set_xlabel("Seconds (Case C test run)"); ax.set_ylabel("Rate / device's own baseline (log)")
ax.set_title("Case C: anomaly detector ratio vs. each device's own baseline", loc="left")
ax.legend(loc="upper left", fontsize=8.5, frameon=False)
save(fig, "fig3_detector_ratio.png")

# ---------------------------------------------------------------- Fig 4: ZT decisions
reasons = {}
allow = deny = 0
for line in open(os.path.join(ROOT, "logs", "zt_decisions.log"), errors="ignore"):
    p = line.rstrip("\n").split(",")
    if len(p) < 11:
        continue
    if p[9] == "DENY":
        deny += 1; reasons[p[10]] = reasons.get(p[10], 0) + 1
    elif p[9] == "ALLOW":
        allow += 1
items = sorted(reasons.items(), key=lambda kv: kv[1])
fig, ax = plt.subplots(figsize=(8, 3.2))
b = ax.barh([k for k, _ in items], [v for _, v in items], color=RED, height=0.55)
for rect, (_, v) in zip(b, items):
    ax.text(v + 2, rect.get_y() + rect.get_height() / 2, str(v), va="center", fontsize=9, color=INK)
ax.set_xlabel("Number of DENY decisions in logs/zt_decisions.log")
ax.set_title("Zero Trust: why traffic was denied (%d DENY vs %d ALLOW decisions)" % (deny, allow),
             loc="left")
ax.grid(axis="y", visible=False)
save(fig, "fig4_zero_trust_denials.png")

# ---------------------------------------------------------------- Fig 5: normal traffic
def rtts(name):
    vals = []
    for r in csv.DictReader(open(os.path.join(ROOT, "results", name))):
        v = float(r["rtt_ms"])
        if v >= 0:
            vals.append(v)
    return vals[1:]                                  # first sample includes connection setup

series = [("HMI -> PLC\n(tcp/502, every 1 s)", rtts("normal_hmi_plc_rtt.csv")),
          ("PLC -> Robot\n(tcp/502, every 3 s)", rtts("normal_plc_robot_rtt.csv")),
          ("Operator -> HMI\n(tcp/443, every 5 s)", rtts("normal_operator_hmi_rtt.csv"))]
fig, ax = plt.subplots(figsize=(8, 3.8))
bp = ax.boxplot([s for _, s in series], vert=False, widths=0.5, showfliers=False,
                patch_artist=True, medianprops=dict(color=INK, lw=2))
for patch, c in zip(bp["boxes"], [BLUE, AQUA, VIOLET]):
    patch.set_facecolor(c); patch.set_alpha(0.35); patch.set_edgecolor(c)
ax.set_yticks([1, 2, 3], [n for n, _ in series])
for i, (_, s) in enumerate(series, 1):
    med = sorted(s)[len(s) // 2]
    ax.text(1.55, i, "median %.2f ms  (n=%d)" % (med, len(s)),
            ha="right", va="center", fontsize=8.5, color=INK2)
ax.set_xlim(0.2, 1.6)
ax.set_xlabel("Round-trip time (ms), outliers hidden")
ax.set_title("Normal industrial traffic: request/response times", loc="left")
ax.grid(axis="y", visible=False)
save(fig, "fig5_normal_rtt.png")

print("\nCase D summary: first %.1fs avg %.1f pkt/s, rest of flood avg %.1f pkt/s, normal %.1f"
      % (cut_off or 0, D_PEAK, D_AFTER, NORMAL))
