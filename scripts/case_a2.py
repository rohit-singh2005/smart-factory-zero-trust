"""Run INSIDE Mininet: mininet> py exec(open('scripts/case_a2.py').read())"""
import time

def plc_rx_packets():
    import subprocess, re
    out = subprocess.run(["ovs-ofctl", "-O", "OpenFlow13", "dump-ports", "s4"],
                         capture_output=True, text=True).stdout
    m = re.search(r'port\s+2:\s*rx pkts=(\d+)', out)
    return int(m.group(1)) if m else -1

print("Measuring normal traffic for 10 seconds...")
before1 = plc_rx_packets()
time.sleep(10)
before2 = plc_rx_packets()
normal_pps = (before2 - before1) / 10.0
print("Normal: %d packets in 10s  = %.1f packets/sec" % (before2 - before1, normal_pps))

print("\nLaunching flood from h7, h8, h6 for 15 seconds...")
h7.cmd('python3 attacks/flood.py udp --dst 10.0.0.3 --port 5020 --duration 15 &')
h8.cmd('python3 attacks/flood.py udp --dst 10.0.0.3 --port 5020 --duration 15 &')
h6.cmd('python3 attacks/flood.py udp --dst 10.0.0.3 --port 5020 --duration 15 &')

during1 = plc_rx_packets()
time.sleep(10)
during2 = plc_rx_packets()
attack_pps = (during2 - during1) / 10.0
print("During attack: %d packets in 10s = %.1f packets/sec" % (during2 - during1, attack_pps))

print("\n=== RESULT ===")
print("Normal traffic to PLC:         %10.1f packets/sec" % normal_pps)
print("Under attack (no protection):  %10.1f packets/sec" % attack_pps)
if normal_pps > 0:
    print("That is %.0fx more traffic hitting the PLC." % (attack_pps / max(normal_pps, 0.1)))
time.sleep(6)
