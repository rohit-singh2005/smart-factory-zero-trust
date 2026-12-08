"""Run INSIDE Mininet: mininet> py exec(open('scripts/case_a3.py').read())"""
import time

def totals(sw):
    import subprocess, re
    out = subprocess.run(["ovs-ofctl", "-O", "OpenFlow13", "dump-ports", sw],
                         capture_output=True, text=True).stdout
    return {m.group(1): int(m.group(2)) for m in re.finditer(r'port\s+(\S+):\s*rx pkts=(\d+)', out)}

print("BEFORE attack, rx packet counters:")
for sw in ("s1", "s4", "s5"):
    print(" ", sw, totals(sw))

print("\nLaunching flood from h7, h8, h6 for 15 seconds...")
r7 = h7.cmd('python3 attacks/flood.py udp --dst 10.0.0.3 --port 5020 --duration 15 &')
r8 = h8.cmd('python3 attacks/flood.py udp --dst 10.0.0.3 --port 5020 --duration 15 &')
r6 = h6.cmd('python3 attacks/flood.py udp --dst 10.0.0.3 --port 5020 --duration 15 &')
print("launch output h7:", repr(r7))
print("launch output h8:", repr(r8))
print("launch output h6:", repr(r6))

time.sleep(2)
print("\nCheck processes actually running:")
print(" h7:", h7.cmd('ps aux | grep hping3 | grep -v grep'))
print(" h8:", h8.cmd('ps aux | grep hping3 | grep -v grep'))
print(" h6:", h6.cmd('ps aux | grep hping3 | grep -v grep'))

time.sleep(8)
print("\nDURING attack, rx packet counters:")
for sw in ("s1", "s4", "s5"):
    print(" ", sw, totals(sw))

time.sleep(6)
