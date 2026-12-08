"""Run INSIDE Mininet: mininet> py exec(open('scripts/case_d.py').read())"""
import time

def plc_tx_packets():
    import subprocess, re
    out = subprocess.run(["ovs-ofctl", "-O", "OpenFlow13", "dump-ports", "s4"],
                         capture_output=True, text=True).stdout
    m = re.search(r'port\s+2:.*?tx pkts=(\d+)', out, re.S)
    return int(m.group(1)) if m else -1

print("Warming up detector on normal traffic (15s)...")
time.sleep(15)

print("Measuring normal traffic for 10 seconds...")
b1 = plc_tx_packets()
time.sleep(10)
b2 = plc_tx_packets()
normal_pps = (b2 - b1) / 10.0
print("Normal: %.1f pkt/sec" % normal_pps)

print("\nLaunching flood from h7, h8 (outsiders) + h6 (insider) for 25s...")
h7.cmd('python3 attacks/flood.py udp --dst 10.0.0.3 --port 5020 --duration 25 &')
h8.cmd('python3 attacks/flood.py udp --dst 10.0.0.3 --port 5020 --duration 25 &')
h6.cmd('python3 attacks/flood.py insider --dst 10.0.0.3 --port 5020 --duration 25 &')

print("First 6s (detection window, h6 not yet quarantined)...")
a1 = plc_tx_packets()
time.sleep(6)
a2 = plc_tx_packets()
early_pps = (a2 - a1) / 6.0
print("During first 6s: %.1f pkt/sec" % early_pps)

print("\nNext 10s (after mitigation should have kicked in)...")
a3 = plc_tx_packets()
time.sleep(10)
a4 = plc_tx_packets()
late_pps = (a4 - a3) / 10.0
print("After mitigation: %.1f pkt/sec" % late_pps)

print("\n=== FULL COMPARISON ===")
print("Normal:                         %12.1f pkt/sec" % normal_pps)
print("Case A (no protection):         %12.1f pkt/sec" % 735492.8)
print("Case B (Zero Trust only):       %12.1f pkt/sec" % 185370.8)
print("Case D early (before mitigate): %12.1f pkt/sec" % early_pps)
print("Case D after mitigation:        %12.1f pkt/sec" % late_pps)
time.sleep(12)
