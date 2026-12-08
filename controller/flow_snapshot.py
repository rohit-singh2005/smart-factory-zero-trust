"""Gets per-source-IP cumulative packet/byte/flow counts by querying the
switch nearest the PLC (s4) directly via ovs-ofctl. Source IP is read from
the installed flow rules themselves (nw_src field)."""
import subprocess, re

SWITCHES = ["s2", "s3", "s4", "s5"]   # edge switches where hosts attach


def get_flow_snapshot():
    result = {}
    for sw in SWITCHES:
        try:
            out = subprocess.run(["ovs-ofctl", "-O", "OpenFlow13", "dump-flows", sw],
                                 capture_output=True, text=True, timeout=2).stdout
        except Exception:
            continue
        for line in out.splitlines():
            m_src = re.search(r'nw_src=(\d+\.\d+\.\d+\.\d+)', line)
            if not m_src:
                continue
            src = m_src.group(1)
            m_pkt = re.search(r'n_packets=(\d+)', line)
            m_byt = re.search(r'n_bytes=(\d+)', line)
            pkts = int(m_pkt.group(1)) if m_pkt else 0
            byts = int(m_byt.group(1)) if m_byt else 0
            proto = "tcp" if ",tcp," in line else ("udp" if ",udp," in line else
                    ("icmp" if ",icmp," in line else "other"))
            r = result.setdefault(src, {"packets": 0, "bytes": 0, "flows": 0,
                                        "tcp": 0, "udp": 0, "icmp": 0})
            r["packets"] += pkts
            r["bytes"] += byts
            r["flows"] += 1
            if proto in ("tcp", "udp", "icmp"):
                r[proto] += pkts
    return result
