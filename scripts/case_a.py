"""Run INSIDE Mininet: mininet> py exec(open('scripts/case_a.py').read())
Does the whole Case A test automatically: 10s quiet, 20s attack, 10s quiet. Prints a summary."""
import time

def phase(label, seconds):
    print("\n=== %s (%ds) ===" % (label, seconds))
    time.sleep(seconds)

phase("BEFORE attack (normal only)", 10)

h7.cmd('python3 attacks/flood.py syn --dst 10.0.0.3 --port 502 --duration 20 &')
h8.cmd('python3 attacks/flood.py syn --dst 10.0.0.3 --port 502 --duration 20 &')
h6.cmd('python3 attacks/flood.py syn --dst 10.0.0.3 --port 502 --duration 20 &')
phase("DURING attack (SYN flood on PLC port 502)", 20)

phase("AFTER attack (recovering)", 10)

print("\nDone. Now run on your normal terminal:\n  python3 scripts/show_result.py")
