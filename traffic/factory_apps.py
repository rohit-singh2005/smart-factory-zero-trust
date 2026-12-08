#!/usr/bin/env python3
"""Tiny industrial-style apps run on Mininet hosts (standard library only)."""
import argparse, socket, time, random, threading


def udp_sink(port, out):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", port)); s.settimeout(0.5)
    counts, t0 = {}, int(time.time())
    with open(out, "w") as f:
        f.write("time,src,count\n")
        while True:
            try:
                _, addr = s.recvfrom(2048)
                counts[addr[0]] = counts.get(addr[0], 0) + 1
            except socket.timeout:
                pass
            now = int(time.time())
            if now != t0:
                for src, c in counts.items():
                    f.write("%d,%s,%d\n" % (t0, src, c))
                f.flush(); counts, t0 = {}, now


def udp_sender(dst, port, interval):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); seq = 0
    while True:
        s.sendto(("temp=%.1f,seq=%d" % (20 + random.random() * 5, seq)).encode(), (dst, port))
        seq += 1
        time.sleep(interval * random.uniform(0.95, 1.05))


def tcp_server(port):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", port)); srv.listen(64)

    def handle(c):
        try:
            while True:
                d = c.recv(1024)
                if not d: break
                c.sendall(b"OK:" + d[:20])
        except OSError:
            pass
        finally:
            c.close()
    while True:
        c, _ = srv.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()


def tcp_poller(dst, port, interval, out, timeout=1.0):
    """Request/response polling (Modbus-like). rtt_ms = -1 means timeout or failure."""
    f = open(out, "w"); f.write("time,rtt_ms\n")
    sock = None
    while True:
        t = time.time(); rtt = -1
        try:
            if sock is None:
                sock = socket.create_connection((dst, port), timeout=timeout)
            sock.settimeout(timeout)
            sock.sendall(b"READ")
            if not sock.recv(64): raise OSError("closed")
            rtt = (time.time() - t) * 1000
        except OSError:
            if sock: sock.close()
            sock = None
        f.write("%.3f,%.3f\n" % (t, rtt)); f.flush()
        time.sleep(max(0, interval - (time.time() - t)))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["udp_sink", "udp_sender", "tcp_server", "tcp_poller"])
    ap.add_argument("--dst"); ap.add_argument("--port", type=int)
    ap.add_argument("--interval", type=float, default=1.0); ap.add_argument("--out")
    a = ap.parse_args()
    if a.mode == "udp_sink":     udp_sink(a.port, a.out)
    elif a.mode == "udp_sender": udp_sender(a.dst, a.port, a.interval)
    elif a.mode == "tcp_server": tcp_server(a.port)
    else:                        tcp_poller(a.dst, a.port, a.interval, a.out)
