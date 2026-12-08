"""Lightweight statistical anomaly detector. No training data needed:
each device's own recent traffic becomes its baseline (a rolling average),
and sustained large deviations from THAT device's own normal are flagged.
Adapts automatically if a device's normal load shifts over time."""
import os, time, logging, threading

WARMUP_TICKS = 5        # ~10s: just learn this device's normal rate, don't judge yet
ALPHA = 0.2              # how fast the baseline adapts (higher = faster-adapting)
SUSPICIOUS_RATIO = 3.0   # 3x a device's own normal -> flag as suspicious
ATTACK_RATIO = 8.0       # 8x -> candidate attack
ATTACK_CONSECUTIVE = 2   # must stay at attack-level for 2 windows (~4s) running
FLOOR_PPS = 0.5          # minimum baseline so a normally-idle device isn't divide-by-zero


class AnomalyDetector:
    def __init__(self, get_snapshot, log_path, interval=2.0, on_attack=None):
        self.get_snapshot = get_snapshot
        self.interval = interval
        self.on_attack = on_attack
        self.baseline, self.ticks_seen, self.streak, self.prev = {}, {}, {}, {}
        os.makedirs(os.path.dirname(log_path), exist_ok=True)
        self.log = logging.getLogger("anomaly")
        if not self.log.handlers:
            h = logging.FileHandler(log_path)
            h.setFormatter(logging.Formatter("%(asctime)s,%(message)s"))
            self.log.addHandler(h); self.log.setLevel(logging.INFO); self.log.propagate = False

    def tick(self):
        now = self.get_snapshot()
        for src, cur in now.items():
            p = self.prev.get(src, cur)
            dp = max(0, cur["packets"] - p["packets"])
            rate = dp / self.interval
            n = self.ticks_seen.get(src, 0)
            base = self.baseline.get(src, rate)

            if n < WARMUP_TICKS:
                base = rate if n == 0 else (base + rate) / 2.0
                self.baseline[src] = base
                self.ticks_seen[src] = n + 1
                self.prev[src] = cur
                continue

            ratio = rate / max(base, FLOOR_PPS)

            if ratio >= ATTACK_RATIO:
                self.streak[src] = self.streak.get(src, 0) + 1
                level = "ATTACK" if self.streak[src] >= ATTACK_CONSECUTIVE else "SUSPICIOUS"
            elif ratio >= SUSPICIOUS_RATIO:
                self.streak[src] = 0
                level = "SUSPICIOUS"
            else:
                self.streak[src] = 0
                level = "NORMAL"
                base = (1 - ALPHA) * base + ALPHA * rate   # only learn from normal traffic
                self.baseline[src] = base

            if level != "NORMAL":
                self.log.info("%s,rate=%.1f,baseline=%.1f,ratio=%.1fx,%s",
                              src, rate, base, ratio, level)
            if level == "ATTACK" and self.on_attack:
                self.on_attack(src)
            self.ticks_seen[src] = n + 1
            self.prev[src] = cur

    def start(self):
        def loop():
            while True:
                try:
                    self.tick()
                except Exception as e:
                    print("anomaly_detector error:", e)
                time.sleep(self.interval)
        threading.Thread(target=loop, daemon=True).start()
