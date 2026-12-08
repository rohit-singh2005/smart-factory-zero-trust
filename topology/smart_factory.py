#!/usr/bin/env python3
"""Smart factory: 8 hosts, 5 switches, one subnet 10.0.0.0/24 (zones via flow rules).
Usage: sudo /usr/bin/python3 topology/smart_factory.py [--traffic]"""
import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'traffic'))
from mininet.net import Mininet
from mininet.node import RemoteController, OVSSwitch
from mininet.cli import CLI
from mininet.log import setLogLevel, info

# name: (ip, mac, switch, switch_port, role)
HOSTS = {
    'h1': ('10.0.0.1', '00:00:00:00:00:01', 's2', 2, 'Operator'),
    'h2': ('10.0.0.2', '00:00:00:00:00:02', 's3', 2, 'HMI'),
    'h3': ('10.0.0.3', '00:00:00:00:00:03', 's4', 2, 'PLC'),
    'h4': ('10.0.0.4', '00:00:00:00:00:04', 's4', 3, 'Robot'),
    'h5': ('10.0.0.5', '00:00:00:00:00:05', 's5', 2, 'Sensor-1'),
    'h6': ('10.0.0.6', '00:00:00:00:00:06', 's5', 3, 'Sensor-2'),
    'h7': ('10.0.0.7', '00:00:00:00:00:07', 's2', 3, 'Guest (untrusted)'),
    'h8': ('10.0.0.8', '00:00:00:00:00:08', 's2', 4, 'Rogue (untrusted)'),
}
CORE_PORT = {'s2': 1, 's3': 2, 's4': 3, 's5': 4}

def build():
    net = Mininet(controller=None, switch=OVSSwitch, autoSetMacs=False)
    net.addController('c0', controller=RemoteController, ip='127.0.0.1', port=6653)
    sw = {n: net.addSwitch(n, protocols='OpenFlow13') for n in ('s1','s2','s3','s4','s5')}
    for z, p in CORE_PORT.items():
        net.addLink(sw['s1'], sw[z], port1=p, port2=1)
    for name, (ip, mac, swn, port, role) in HOSTS.items():
        h = net.addHost(name, ip=ip + '/24', mac=mac)
        net.addLink(h, sw[swn], port2=port)
    return net

if __name__ == '__main__':
    setLogLevel('info')
    net = build()
    net.start()
    for n, (ip, mac, s, port, role) in HOSTS.items():
        info('  %s %-10s %-18s %s port %d\n' % (n, ip, role, s, port))
    procs = []
    if '--traffic' in sys.argv:
        from normal_traffic import start_normal_traffic, stop_traffic
        procs = start_normal_traffic(net)
        info('*** Normal industrial traffic started\n')
    CLI(net)
    if procs:
        stop_traffic(procs)
    net.stop()
