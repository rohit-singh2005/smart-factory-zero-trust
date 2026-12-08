"""Run INSIDE Mininet: mininet> py exec(open('scripts/case_a4.py').read())"""
import time

def plc_tx_packets():
    import subprocess, re
    out = subprocess.run(["ovs-ofctl", "-O", "OpenFlow13", "dump-ports", "s4"],
                         capture_output=True, text=True).stdout
    # find the block for port 2, then its tx pkts value
    m = re.search(r'port\s+2:.*?tx pkts=(\d+)', out, re.S)
    return int(m.group(1)) if m else -1

print("Measuring traffic DELIVERED TO the PLC (normal) for 10 seconds...")
b1 = plc_tx_packets()
time.sleep(10)
b2 = plc_tx_packets()
normal_pps = (b2 - b1) / 10.0
print("Normal: %d packets delivered in 10s = %.1f packets/sec" % (b2 - b1, normal_pps))

print("\nLaunching flood from h7, h8, h6 for 15 seconds...")
h7.cmd('python3 attacks/flood.py udp --dst 10.0.0.3 --port 5020 --duration 15 &')
h8.cmd('python3 attacks/flood.py udp --dst 10.0.0.3 --port 5020 --duration 15 &')
h6.cmd('python3 attacks/flood.py udp --dst 10.0.0.3 --port 5020 --duration 15 &')

a1 = plc_tx_packets()
time.sleep(10)
a2 = plc_tx_packets()
attack_pps = (a2 - a1) / 10.0
print("During attack: %d packets delivered in 10s = %.1f packets/sec" % (a2 - a1, attack_pps))

print("\n=== RESULT: packets actually delivered to the PLC ===")
print("Normal:        %12.1f packets/sec" % normal_pps)
print("Under attack:  %12.1f packets/sec" % attack_pps)
if normal_pps > 0:
    print("That is %.0fx more traffic hitting the PLC." % (attack_pps / max(normal_pps, 0.1)))
time.sleep(6)
