import socket
s=socket.socket(2,2)
s.bind(('0.0.0.0',5020))
s.settimeout(30)
try:
    print('RECEIVED:', s.recvfrom(100), flush=True)
except socket.timeout:
    print('NOTHING RECEIVED', flush=True)
