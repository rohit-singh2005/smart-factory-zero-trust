"""Draws the two architecture figures for the report into graphs/:
    fig0a_topology.png        -- 8 hosts, 5 switches, controller
    fig0b_defence_flow.png    -- Zero Trust -> detector -> mitigation pipeline
Run: python3 scripts/make_diagrams.py   (needs matplotlib)"""
import os
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "graphs")
os.makedirs(OUT, exist_ok=True)
INK, INK2, LINE = "#0b0b0b", "#52514e", "#8f8d87"
ZONE = {"IT": "#2a78d6", "Supervisory": "#6250d6", "Control": "#e34948",
        "Field": "#1baf7a", "Untrusted": "#eda100"}


def box(ax, x, y, w, h, text, fc="white", ec=INK2, fs=9, bold=False, tc=INK):
    ax.add_patch(FancyBboxPatch((x - w / 2, y - h / 2), w, h, boxstyle="round,pad=0.02,rounding_size=0.08",
                                fc=fc, ec=ec, lw=1.4))
    ax.text(x, y, text, ha="center", va="center", fontsize=fs, color=tc,
            fontweight="bold" if bold else "normal")


def line(ax, a, b, **kw):
    ax.plot([a[0], b[0]], [a[1], b[1]], color=kw.get("c", LINE), lw=kw.get("lw", 1.5),
            ls=kw.get("ls", "-"), zorder=0)


# ------------------------------------------------------------------ topology
fig, ax = plt.subplots(figsize=(9, 5.6))
ax.set_xlim(0, 10); ax.set_ylim(0, 6.4); ax.axis("off")
box(ax, 5, 5.9, 6.4, 0.6, "OS-Ken SDN controller  (Zero Trust + detector + mitigation)",
    fc="#f3f2ee", fs=9.5, bold=True)
box(ax, 5, 4.4, 1.4, 0.55, "s1  (core)", fc="#f3f2ee", bold=True)
line(ax, (5, 5.6), (5, 4.7), ls="--", c=INK2)
ax.text(5.1, 5.15, "OpenFlow 1.3", fontsize=8, color=INK2)
edges = {"s2": 1.4, "s3": 3.8, "s4": 6.2, "s5": 8.6}
for s, x in edges.items():
    box(ax, x, 3.0, 1.1, 0.5, s, fc="#f3f2ee", bold=True)
    line(ax, (5, 4.12), (x, 3.25))
hosts = [("h1", "Operator", "10.0.0.1", "IT", "s2", 0.55), ("h7", "Guest", "10.0.0.7", "Untrusted", "s2", 1.4),
         ("h8", "Rogue", "10.0.0.8", "Untrusted", "s2", 2.25), ("h2", "HMI", "10.0.0.2", "Supervisory", "s3", 3.8),
         ("h3", "PLC", "10.0.0.3", "Control", "s4", 5.75), ("h4", "Robot", "10.0.0.4", "Control", "s4", 6.65),
         ("h5", "Sensor-1", "10.0.0.5", "Field", "s5", 8.15), ("h6", "Sensor-2", "10.0.0.6", "Field", "s5", 9.05)]
for name, role, ip, zone, sw, x in hosts:
    c = ZONE[zone]
    box(ax, x, 1.35, 0.82, 0.95, "%s\n%s\n%s" % (name, role, ip), ec=c, fs=7.6)
    line(ax, (edges[sw], 2.75), (x, 1.83))
for i, (z, c) in enumerate(ZONE.items()):
    ax.add_patch(FancyBboxPatch((0.4 + i * 1.9, 0.18), 0.25, 0.22, boxstyle="round,pad=0.01", fc="white", ec=c, lw=1.8))
    ax.text(0.75 + i * 1.9, 0.29, z + " zone", va="center", fontsize=8.5, color=INK2)
fig.savefig(os.path.join(OUT, "fig0a_topology.png"), dpi=200, bbox_inches="tight", facecolor="white")
plt.close(fig)

# ------------------------------------------------------------------ defence flow
fig, ax = plt.subplots(figsize=(9.5, 4.6))
ax.set_xlim(0, 10.5); ax.set_ylim(0, 5); ax.axis("off")


def arrow(a, b, text=None, c=INK2, dy=0.12):
    ax.annotate("", xy=b, xytext=a, arrowprops=dict(arrowstyle="-|>", color=c, lw=1.4))
    if text:
        ax.text((a[0] + b[0]) / 2, (a[1] + b[1]) / 2 + dy, text, ha="center", fontsize=8, color=c)


box(ax, 1.0, 3.8, 1.6, 0.8, "New flow\n(packet-in)", fc="#f3f2ee")
box(ax, 3.4, 3.8, 2.0, 0.8, "Identity check\nMAC + IP + switch port", ec="#2a78d6", fs=8.2)
box(ax, 6.1, 3.8, 2.0, 0.8, "Policy check\nrole -> role, proto, port", ec="#2a78d6", fs=8.2)
box(ax, 9.0, 3.8, 2.0, 0.8, "ALLOW\ninstall flow (prio 200)", ec="#1baf7a", fs=8.2)
box(ax, 4.75, 2.25, 2.4, 0.7, "DENY + drop rule (prio 50)\nlogged in zt_decisions.log", ec="#e34948", fs=8.5)
arrow((1.8, 3.8), (2.4, 3.8))
arrow((4.4, 3.8), (5.1, 3.8), "verified", dy=0.15)
arrow((7.1, 3.8), (8.0, 3.8), "rule\nmatches", dy=0.12)
arrow((3.4, 3.4), (4.3, 2.6), "spoofed /\nunknown", c="#e34948", dy=-0.05)
arrow((6.1, 3.4), (5.2, 2.6), "default\ndeny", c="#e34948", dy=-0.05)
box(ax, 9.0, 2.25, 2.0, 0.7, "Flow counters\n(every 2 s)", fc="#f3f2ee")
arrow((9.0, 3.4), (9.0, 2.6))
box(ax, 9.0, 0.7, 2.0, 0.8, "Anomaly detector\nrate vs own baseline", ec="#6250d6")
arrow((9.0, 1.9), (9.0, 1.1))
box(ax, 5.6, 0.7, 2.6, 0.8, "ATTACK (>=8x for 2 windows)\n-> mitigation", ec="#6250d6", fs=8.5)
arrow((8.0, 0.7), (6.9, 0.7))
box(ax, 1.85, 0.7, 3.1, 0.8, "PLC/HMI: log only (never blocked)\nOthers: quarantine 20 s (prio 300)", ec="#e34948", fs=8)
arrow((4.3, 0.7), (3.4, 0.7))
ax.text(0.05, 4.95, "Three-layer defence pipeline", fontsize=10.5, fontweight="bold", color=INK, va="top")
fig.savefig(os.path.join(OUT, "fig0b_defence_flow.png"), dpi=200, bbox_inches="tight", facecolor="white")
plt.close(fig)
print("wrote graphs/fig0a_topology.png, graphs/fig0b_defence_flow.png")
