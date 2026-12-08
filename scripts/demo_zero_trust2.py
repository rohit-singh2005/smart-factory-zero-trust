"""Run INSIDE Mininet: mininet> py exec(open('scripts/demo_zero_trust2.py').read())"""
import time

def show_new_log_lines(start_pos, log_path):
    f = open(log_path)
    f.seek(start_pos)
    lines = f.read().strip().splitlines()
    f.close()
    shown = 0
    for line in lines:
        if ",arp," in line or ",icmp," in line or ",udp," in line or ",tcp," in line:
            print("   LOG:", line)
            shown += 1
    if shown == 0:
        print("   LOG: (nothing new)")

LOG = "logs/zt_decisions.log"
f0 = open(LOG); f0.seek(0, 2); pos = f0.tell(); f0.close()

print("="*70)
print("TEST 2: Operator (h1) -> PLC (h3)  |  blocked at ARP stage")
print("="*70)
print(h1.cmd('ping -c2 10.0.0.3'))
show_new_log_lines(pos, LOG)
f0 = open(LOG); f0.seek(0, 2); pos = f0.tell(); f0.close()

print("\n"+"="*70)
print("TEST 3: Guest (h7, untrusted) -> Operator (h1)  |  blocked at ARP stage")
print("="*70)
print(h7.cmd('ping -c2 10.0.0.1'))
show_new_log_lines(pos, LOG)
