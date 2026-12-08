"""Run INSIDE Mininet: mininet> py exec(open('scripts/case_d2.py').read())

Case D, re-measured second by second. The old case_d.py used two fixed windows
(0-6s and 6-16s after the attack started), so the "after mitigation" window could
still contain several seconds of unblocked flood. This version:
  - samples packets delivered to the PLC (s4 port 2 tx) every 1 second,
  - reads the exact quarantine time from logs/mitigation.log,
  - splits the timeline at that moment (before / after the block),
  - saves the whole timeline to results/case_d_timeline.csv for graphing.

Namespace rule (see PROGRESS.md): helper functions don't call each other and
take everything they need as arguments.
"""
import time


def plc_tx_packets():
    import subprocess, re
    out = subprocess.run(["ovs-ofctl", "-O", "OpenFlow13", "dump-ports", "s4"],
                         capture_output=True, text=True).stdout
    m = re.search(r'port\s+2:.*?tx pkts=(\d+)', out, re.S)
    return int(m.group(1)) if m else -1


def quarantine_time(start_pos, log_path, ip):
    """Epoch time of the first QUARANTINED entry for ip written after start_pos, else None."""
    import datetime
    f = open(log_path); f.seek(start_pos); lines = f.read().splitlines(); f.close()
    for line in lines:
        parts = line.split(",")
        # format: "YYYY-mm-dd HH:MM:SS,mmm,ip,QUARANTINED,20s"
        if len(parts) >= 4 and parts[2] == ip and parts[3] == "QUARANTINED":
            t = datetime.datetime.strptime(parts[0], "%Y-%m-%d %H:%M:%S")
            return t.timestamp() + int(parts[1]) / 1000.0
    return None


def avg(vals):
    return sum(vals) / len(vals) if vals else 0.0


MIT_LOG = "logs/mitigation.log"
OUT_CSV = "results/case_d_timeline.csv"
FLOOD_SECONDS = 25
SAMPLE_SECONDS = 32          # flood + a few seconds of recovery
BASELINE_SECONDS = 10

f0 = open(MIT_LOG, "a"); f0.close()                      # make sure it exists
f0 = open(MIT_LOG); f0.seek(0, 2); mit_pos = f0.tell(); f0.close()

print("Warming up detector on normal traffic (15s)...")
time.sleep(15)

print("Measuring normal traffic, 1s samples for %ds..." % BASELINE_SECONDS)
rows = []                                                # (t_rel, pps, phase)
t0 = time.time(); prev_c, prev_t = plc_tx_packets(), t0
for i in range(1, BASELINE_SECONDS + 1):
    time.sleep(max(0, t0 + i - time.time()))
    c, t = plc_tx_packets(), time.time()
    rows.append((t - BASELINE_SECONDS - t0, (c - prev_c) / (t - prev_t), "normal"))
    prev_c, prev_t = c, t
normal_pps = avg([r[1] for r in rows])
print("Normal: %.1f pkt/sec" % normal_pps)

print("\nLaunching flood from h7, h8 (outsiders) + h6 (insider) for %ds..." % FLOOD_SECONDS)
h7.cmd('python3 attacks/flood.py udp --dst 10.0.0.3 --port 5020 --duration %d &' % FLOOD_SECONDS)
h8.cmd('python3 attacks/flood.py udp --dst 10.0.0.3 --port 5020 --duration %d &' % FLOOD_SECONDS)
h6.cmd('python3 attacks/flood.py insider --dst 10.0.0.3 --port 5020 --duration %d &' % FLOOD_SECONDS)
attack_start = time.time()

print("  t(s)      pkt/sec")
samples = []                                             # (t_mid_rel, pps)
prev_c, prev_t = plc_tx_packets(), time.time()
for i in range(1, SAMPLE_SECONDS + 1):
    time.sleep(max(0, attack_start + i - time.time()))
    c, t = plc_tx_packets(), time.time()
    pps = (c - prev_c) / (t - prev_t)
    samples.append(((prev_t + t) / 2 - attack_start, pps))
    print("  %4.1f  %12.1f" % (t - attack_start, pps))
    prev_c, prev_t = c, t

q_abs = quarantine_time(mit_pos, MIT_LOG, "10.0.0.6")
q_rel = (q_abs - attack_start) if q_abs is not None else None

# Split samples: a 1s sample counts as "before" if it ended before the block,
# "after" only if it started at least 1s after the block (skip the boundary second)
# and before the flood ended.
before, after, transition, post = [], [], [], []
for (tm, pps) in samples:
    s_start, s_end = tm - 0.5, tm + 0.5
    if q_rel is None or s_end <= q_rel:
        phase = "attack_unblocked"; before.append(pps)
    elif s_start < q_rel + 1.0:
        phase = "transition"; transition.append(pps)
    elif s_end <= FLOOD_SECONDS:
        phase = "attack_quarantined"; after.append(pps)
    else:
        phase = "flood_ended"; post.append(pps)
    rows.append((tm, pps, phase))

with open(OUT_CSV, "w") as f:
    f.write("t_rel_s,pkt_per_sec,phase\n")
    for (tm, pps, phase) in rows:
        f.write("%.2f,%.1f,%s\n" % (tm, pps, phase))
    if q_rel is not None:
        f.write("# quarantine_at_s=%.2f\n" % q_rel)

print("\n=== CASE D TIMELINE RESULT ===")
print("Normal:                            %12.1f pkt/sec" % normal_pps)
if q_rel is None:
    print("No QUARANTINED entry for 10.0.0.6 in %s -- mitigation did not fire!" % MIT_LOG)
    print("Average over whole flood:          %12.1f pkt/sec" % avg(before))
else:
    print("Quarantine fired at:               %12.1f s after attack start" % q_rel)
    print("Before block (attack unblocked):   %12.1f pkt/sec  (%d samples)" % (avg(before), len(before)))
    print("After block  (attack quarantined): %12.1f pkt/sec  (%d samples)" % (avg(after), len(after)))
    if avg(before) > 0:
        print("Reduction after block:             %11.1f%%" % (100 * (1 - avg(after) / avg(before))))
    if normal_pps > 0:
        print("After block vs normal:             %12.1fx" % (avg(after) / normal_pps))
print("\nReference: Case A %.1f, Case B %.1f pkt/sec" % (735492.8, 185370.8))
print("Timeline saved to %s" % OUT_CSV)
