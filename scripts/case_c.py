"""Run INSIDE Mininet: mininet> py exec(open('scripts/case_c.py').read())"""
import time

LOG = "logs/anomaly_decisions.log"

print("Letting the detector warm up on normal traffic (15s)...")
time.sleep(15)

f0 = open(LOG); f0.seek(0, 2); pos = f0.tell(); f0.close()

print("\nTEST 1: legitimate burst on Sensor-1 (h5) -- should NOT be flagged ATTACK")
h5.cmd('for i in $(seq 1 15); do python3 -c "import socket;s=socket.socket(2,2);s.sendto(b\'x\',(\'10.0.0.3\',5020))"; sleep 0.1; done &')
time.sleep(8)

f1 = open(LOG); f1.seek(pos); test1_lines = f1.read().strip(); f1.close()
print("--- anomaly log during Test 1 ---")
print(test1_lines if test1_lines else "(nothing flagged -- correct, no false alarm)")

pos2 = open(LOG).seek(0, 2) or open(LOG, 'rb').seek(0,2)
f2 = open(LOG); f2.seek(0, 2); pos2 = f2.tell(); f2.close()

print("\nTEST 2: h6 (insider, authorized sensor) floods PLC for 12s -- SHOULD be flagged ATTACK")
h6.cmd('python3 attacks/flood.py insider --dst 10.0.0.3 --port 5020 --duration 12 &')
time.sleep(14)

f3 = open(LOG); f3.seek(pos2); test2_lines = f3.read().strip(); f3.close()
print("--- anomaly log during Test 2 ---")
print(test2_lines if test2_lines else "(nothing flagged -- unexpected)")
