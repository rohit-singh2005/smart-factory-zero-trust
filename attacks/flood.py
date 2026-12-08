#!/usr/bin/env python3
"""Controlled flood generator using hping3 (reliable ARP via kernel). Lab-only, own Mininet."""
import argparse, subprocess

def run(kind, dst, port, duration, rate):
    cmd = ["timeout", "%ds" % int(duration), "hping3", dst]
    if kind in ("udp", "insider"):
        cmd += ["--udp", "-p", str(port)]
    elif kind == "syn":
        cmd += ["-S", "-p", str(port)]
    elif kind == "icmp":
        cmd += ["--icmp"]
    if rate <= 0:
        cmd += ["--flood"]
    else:
        cmd += ["-i", "u%d" % int(1_000_000 / rate)]
    subprocess.run(cmd)

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("kind", choices=["udp", "syn", "icmp", "insider"])
    ap.add_argument("--dst", required=True)
    ap.add_argument("--port", type=int, default=80)
    ap.add_argument("--duration", type=float, default=20)
    ap.add_argument("--rate", type=float, default=0, help="packets/sec, 0 = flood (max rate)")
    a = ap.parse_args()
    run(a.kind, a.dst, a.port, a.duration, a.rate)
