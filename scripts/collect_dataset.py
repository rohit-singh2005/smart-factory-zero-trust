"""Run INSIDE Mininet: mininet> py exec(open('scripts/collect_dataset.py').read())"""
import time

LABEL_FILE = "dataset/current_label.txt"

print("Collecting NORMAL traffic (background sensors/HMI only)...")
open(LABEL_FILE, "w").write("normal")
print(">>> LABEL SET: normal")
time.sleep(40)

print("\nCollecting UDP FLOOD (h7, outsider, port 5020)...")
open(LABEL_FILE, "w").write("attack_udp")
print(">>> LABEL SET: attack_udp")
h7.cmd('python3 attacks/flood.py udp --dst 10.0.0.3 --port 5020 --duration 25 &')
time.sleep(28)

print("\nCollecting SYN FLOOD (h8, outsider, port 502)...")
open(LABEL_FILE, "w").write("attack_syn")
print(">>> LABEL SET: attack_syn")
h8.cmd('python3 attacks/flood.py syn --dst 10.0.0.3 --port 502 --duration 25 &')
time.sleep(28)

print("\nCollecting ICMP FLOOD (h7, outsider)...")
open(LABEL_FILE, "w").write("attack_icmp")
print(">>> LABEL SET: attack_icmp")
h7.cmd('python3 attacks/flood.py icmp --dst 10.0.0.3 --duration 25 &')
time.sleep(28)

print("\nCollecting INSIDER FLOOD (h6, authorized sensor, port 5020)...")
open(LABEL_FILE, "w").write("attack_insider")
print(">>> LABEL SET: attack_insider")
h6.cmd('python3 attacks/flood.py insider --dst 10.0.0.3 --port 5020 --duration 25 &')
time.sleep(28)

open(LABEL_FILE, "w").write("idle")
print("\nDone. Dataset saved to dataset/raw/flow_features.csv")
