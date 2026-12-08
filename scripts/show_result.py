"""Run in a NORMAL terminal (not Mininet) after case_a.py finishes."""
import csv

rows = list(csv.DictReader(open("results/normal_hmi_plc_rtt.csv")))
times = [float(r["time"]) for r in rows]
rtts  = [float(r["rtt_ms"]) for r in rows]

t_end = times[-1]
before = [r for t, r in zip(times, rtts) if t < t_end - 30]
during = [r for t, r in zip(times, rtts) if t_end - 30 <= t < t_end - 10]
after  = [r for t, r in zip(times, rtts) if t >= t_end - 10]

def summary(name, vals):
    if not vals:
        print("%-10s no data" % name); return
    fails = sum(1 for v in vals if v < 0)
    ok = [v for v in vals if v >= 0]
    avg = sum(ok)/len(ok) if ok else 0
    print("%-10s samples=%-4d timeouts=%-3d avg_rtt=%.2fms" % (name, len(vals), fails, avg))

print("HMI -> PLC response time (lower is better, timeout = failed request)\n")
summary("BEFORE", before)
summary("DURING", during)
summary("AFTER", after)
