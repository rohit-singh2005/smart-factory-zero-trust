"""Run INSIDE Mininet: mininet> py exec(open('scripts/case_b.py').read())"""
import time

def plc_tx_packets():
    import subprocess, re
    out = subprocess.run(["ovs-ofctl", "-O", "OpenFlow13", "dump-ports", "s4"],
                         capture_output=True, text=True).stdout
    m = re.search(r'port\s+2:.*?tx pkts=(\d+)', out, re.S)
    return int(m.group(1)) if m else -1

def new_arp_denies(start_pos, log_path, ip):
    f = open(log_path); f.seek(start_pos)
    lines = [l for l in f.read().strip().splitlines() if ",arp," in l and ip in l and "DENY" in l]
    f.close()
    return len(lines)

LOG = "logs/zt_decisions.log"
f0 = open(LOG); f0.seek(0, 2); pos = f0.tell(); f0.close()

print("Measuring normal traffic delivered to PLC for 10 seconds...")
b1 = plc_tx_packets()
time.sleep(10)
b2 = plc_tx_packets()
normal_pps = (b2 - b1) / 10.0
print("Normal: %d packets in 10s = %.1f pkt/sec" % (b2 - b1, normal_pps))

print("\nLaunching flood from h7 (untrusted), h8 (untrusted), h6 (insider sensor) for 15s...")
h7.cmd('python3 attacks/flood.py udp --dst 10.0.0.3 --port 5020 --duration 15 &')
h8.cmd('python3 attacks/flood.py udp --dst 10.0.0.3 --port 5020 --duration 15 &')
h6.cmd('python3 attacks/flood.py insider --dst 10.0.0.3 --port 5020 --duration 15 &')

a1 = plc_tx_packets()
time.sleep(10)
a2 = plc_tx_packets()
attack_pps = (a2 - a1) / 10.0
print("During attack: %d packets in 10s = %.1f pkt/sec" % (a2 - a1, attack_pps))

print("\n=== Did the outsiders even get an ARP reply? ===")
print("h7 -> PLC DENY count:", new_arp_denies(pos, LOG, "10.0.0.7"))
print("h8 -> PLC DENY count:", new_arp_denies(pos, LOG, "10.0.0.8"))

print("\n=== RESULT: packets delivered to the PLC ===")
print("Normal:                %10.1f pkt/sec" % normal_pps)
print("Case A (no protection): 735,492.8 pkt/sec   (from your earlier test)")
print("Case B (Zero Trust on): %10.1f pkt/sec" % attack_pps)
time.sleep(6)
