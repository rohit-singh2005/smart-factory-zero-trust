"""Run INSIDE Mininet: mininet> py exec(open('scripts/demo_zero_trust.py').read())"""
import time

def show_new_log_lines(start_pos, log_path):
    f = open(log_path)
    f.seek(start_pos)
    lines = f.read().strip().splitlines()
    f.close()
    shown = 0
    for line in lines:
        if ",icmp," in line or ",udp," in line or ",tcp," in line:
            print("   LOG:", line)
            shown += 1
    if shown == 0:
        print("   LOG: (no new L3/L4 decision yet -- ARP-only exchange)")

LOG = "logs/zt_decisions.log"
f0 = open(LOG); f0.seek(0, 2); pos = f0.tell(); f0.close()

print("="*70)
print("TEST 1: Operator (h1) -> HMI (h2)  |  identity OK, policy ALLOWS this")
print("="*70)
print(h1.cmd('ping -c2 10.0.0.2'))
time.sleep(1)
show_new_log_lines(pos, LOG)
f0 = open(LOG); f0.seek(0, 2); pos = f0.tell(); f0.close()

print("\n"+"="*70)
print("TEST 2: Operator (h1) -> PLC (h3)  |  identity OK, policy DENIES this")
print("="*70)
print(h1.cmd('ping -c2 10.0.0.3'))
time.sleep(1)
show_new_log_lines(pos, LOG)
f0 = open(LOG); f0.seek(0, 2); pos = f0.tell(); f0.close()

print("\n"+"="*70)
print("TEST 3: Guest (h7, untrusted) -> Operator (h1)  |  untrusted = denied")
print("="*70)
print(h7.cmd('ping -c2 10.0.0.1'))
time.sleep(1)
show_new_log_lines(pos, LOG)
f0 = open(LOG); f0.seek(0, 2); pos = f0.tell(); f0.close()

print("\n"+"="*70)
print("TEST 4: Sensor-1 (h5) -> PLC (h3) on udp/5020  |  legit, policy ALLOWS")
print("="*70)
print(h5.cmd('hping3 --udp -p 5020 -c 2 10.0.0.3'))
time.sleep(1)
show_new_log_lines(pos, LOG)
f0 = open(LOG); f0.seek(0, 2); pos = f0.tell(); f0.close()

print("\n"+"="*70)
print("TEST 5: Sensor-2 (h6) SPOOFING Sensor-1's IP (10.0.0.5) -> PLC")
print("        identity check FAILS -- MAC/IP/port do not match together")
print("="*70)
print(h6.cmd('hping3 --udp -p 5020 -c 2 -a 10.0.0.5 10.0.0.3'))
time.sleep(1)
show_new_log_lines(pos, LOG)

print("\n"+"="*70)
print("PROOF: actual flow rules installed on the PLC's switch (s4)")
print("="*70)
import subprocess
out = subprocess.run(["ovs-ofctl", "-O", "OpenFlow13", "dump-flows", "s4"],
                     capture_output=True, text=True).stdout
for line in out.splitlines():
    if "priority=200" in line or "priority=50" in line:
        print("  ", line.strip())
