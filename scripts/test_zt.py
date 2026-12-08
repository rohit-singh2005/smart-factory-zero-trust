"""Run INSIDE Mininet:  mininet> py exec(open('scripts/test_zt.py').read())"""
import os, time
d = os.path.join(os.getcwd(), 'scripts')
open(d + '/rx.py', 'w').write(
    "import socket\ns=socket.socket(2,2)\ns.bind(('0.0.0.0',5020))\ns.settimeout(30)\n"
    "try:\n    print('RECEIVED:', s.recvfrom(100), flush=True)\n"
    "except socket.timeout:\n    print('NOTHING RECEIVED', flush=True)\n")
open(d + '/tx.py', 'w').write(
    "import socket\ns=socket.socket(2,2)\ns.sendto(b'temp=25',('10.0.0.3',5020))\nprint('sent')\n")
h3.cmd('pkill -f scripts/rx.py')
h3.cmd('python3 %s/rx.py > %s/plc_rx.txt 2>&1 &' % (d, d))
time.sleep(1)
print('h5 -> PLC udp/5020:', h5.cmd('python3 %s/tx.py' % d).strip())
time.sleep(2)
print('PLC got:', h3.cmd('cat %s/plc_rx.txt' % d).strip())
h6.cmd('hping3 --udp -p 5020 -c 3 -a 10.0.0.5 10.0.0.3')
print('spoof attempt sent; check zt_decisions.log')
