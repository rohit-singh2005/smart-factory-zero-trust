"""Zero Trust engine: device registry, anti-spoofing, default-deny policy, decision log."""
import json, logging, os


class ZeroTrust:
    def __init__(self, registry_path, policy_path, log_path):
        with open(registry_path) as f:
            reg = json.load(f)
        with open(policy_path) as f:
            pol = json.load(f)
        self.by_ip = {d["ip"]: d for d in reg["devices"]}
        self.edge = {(d["dpid"], d["port"]): d for d in reg["devices"]}
        self.trunks = {(t["dpid"], t["port"]) for t in reg["trunks"]}
        self.rules = pol["rules"]

        self.log = logging.getLogger("zt_decisions")
        if not self.log.handlers:
            os.makedirs(os.path.dirname(log_path), exist_ok=True)
            h = logging.FileHandler(log_path)
            h.setFormatter(logging.Formatter("%(asctime)s,%(message)s"))
            self.log.addHandler(h)
            self.log.setLevel(logging.INFO)
            self.log.propagate = False

    # ---- identity / anti-spoofing: MAC + IP + switch port must all match ----
    def check_identity(self, dpid, port, eth_src, ip_src):
        if (dpid, port) in self.trunks:
            return True, "trunk port (checked at ingress)"
        dev = self.edge.get((dpid, port))
        if dev is None:
            return False, "unregistered switch port"
        if eth_src.lower() != dev["mac"].lower():
            return False, "MAC not bound to this port"
        if ip_src != dev["ip"]:
            return False, "IP spoofed"
        return True, "identity verified"

    # ---- policy: default deny, explicit allow ----
    def decide(self, src_ip, dst_ip, proto, sport, dport):
        s, d = self.by_ip.get(src_ip), self.by_ip.get(dst_ip)
        if s is None or d is None:
            return False, "unregistered endpoint", {}
        for r in self.rules:
            if r["proto"] != proto:
                continue
            if s["role"] == r["src"] and d["role"] == r["dst"]:
                if proto == "icmp":
                    return True, "rule %s>%s icmp" % (r["src"], r["dst"]), {}
                if dport == r["port"]:
                    return True, "rule %s>%s %s/%d" % (r["src"], r["dst"], proto, r["port"]), {"dst": r["port"]}
            if s["role"] == r["dst"] and d["role"] == r["src"]:      # reply direction
                if proto == "icmp":
                    return True, "reply %s>%s icmp" % (r["dst"], r["src"]), {}
                if sport == r["port"]:
                    return True, "reply %s>%s %s/%d" % (r["dst"], r["src"], proto, r["port"]), {"src": r["port"]}
        return False, "default deny", {}

    def pair_allowed(self, ip_a, ip_b):
        """Used for ARP: allow only if some rule links the two device roles."""
        a, b = self.by_ip.get(ip_a), self.by_ip.get(ip_b)
        if a is None or b is None:
            return False
        for r in self.rules:
            if {a["role"], b["role"]} == {r["src"], r["dst"]} or \
               (a["role"] == b["role"] == r["src"] == r["dst"]):
                return True
        return False

    def record(self, dpid, in_port, src, dst, proto, sport, dport, allow, reason):
        self.log.info("s%s,port%s,%s,%s,%s,%s,%s,%s,%s", dpid, in_port, src, dst,
                      proto, sport, dport, "ALLOW" if allow else "DENY", reason)
