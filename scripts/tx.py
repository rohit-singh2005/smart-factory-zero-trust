import socket
s=socket.socket(2,2)
s.sendto(b'temp=25',('10.0.0.3',5020))
print('sent')
