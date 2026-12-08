"""Polls per-source flow statistics from the Zero Trust controller every 2s
and appends labeled feature rows to a CSV. The controller writes these files;
a separate script (dataset_runner.py) tells it what label to use via a
small control file (current_label.txt) that this module reads each cycle."""
import os, csv, time, threading

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LABEL_FILE = os.path.join(ROOT, "dataset", "current_label.txt")
OUT_CSV = os.path.join(ROOT, "dataset", "raw", "flow_features.csv")

FIELDS = ["time", "src_ip", "pkt_rate", "byte_rate", "avg_pkt_size",
          "flow_count", "tcp_ratio", "udp_ratio", "icmp_ratio", "label"]


class StatsCollector:
    def __init__(self, get_flow_snapshot):
        """get_flow_snapshot() must return a dict:
           {src_ip: {"packets": int, "bytes": int, "flows": int,
                      "tcp": int, "udp": int, "icmp": int}}
           as CUMULATIVE counters since the controller started."""
        self.get_flow_snapshot = get_flow_snapshot
        self.prev = {}
        os.makedirs(os.path.dirname(OUT_CSV), exist_ok=True)
        os.makedirs(os.path.dirname(LABEL_FILE), exist_ok=True)
        if not os.path.exists(LABEL_FILE):
            open(LABEL_FILE, "w").write("idle")
        new_file = not os.path.exists(OUT_CSV)
        self.f = open(OUT_CSV, "a", newline="")
        self.w = csv.DictWriter(self.f, fieldnames=FIELDS)
        if new_file:
            self.w.writeheader(); self.f.flush()

    def current_label(self):
        try:
            return open(LABEL_FILE).read().strip()
        except OSError:
            return "idle"

    def tick(self):
        label = self.current_label()
        if label == "idle":
            self.prev = self.get_flow_snapshot()
            return
        now = self.get_flow_snapshot()
        t = time.time()
        for src, cur in now.items():
            p = self.prev.get(src, {"packets": 0, "bytes": 0, "flows": 0,
                                     "tcp": 0, "udp": 0, "icmp": 0})
            dp = max(0, cur["packets"] - p["packets"])
            db = max(0, cur["bytes"] - p["bytes"])
            dflows = cur["flows"]
            dtcp = max(0, cur["tcp"] - p["tcp"])
            dudp = max(0, cur["udp"] - p["udp"])
            dicmp = max(0, cur["icmp"] - p["icmp"])
            total_l4 = dtcp + dudp + dicmp
            if dp == 0 and dflows == 0:
                self.prev[src] = cur
                continue
            row = {
                "time": "%.3f" % t, "src_ip": src,
                "pkt_rate": round(dp / 2.0, 2),
                "byte_rate": round(db / 2.0, 2),
                "avg_pkt_size": round(db / dp, 2) if dp else 0,
                "flow_count": dflows,
                "tcp_ratio": round(dtcp / total_l4, 3) if total_l4 else 0,
                "udp_ratio": round(dudp / total_l4, 3) if total_l4 else 0,
                "icmp_ratio": round(dicmp / total_l4, 3) if total_l4 else 0,
                "label": label,
            }
            self.w.writerow(row); self.f.flush()
        self.prev = now

    def start(self, interval=2.0):
        def loop():
            while True:
                try:
                    self.tick()
                except Exception as e:
                    print("stats_collector error:", e)
                time.sleep(interval)
        threading.Thread(target=loop, daemon=True).start()
