"""Decides the mitigation action for a source flagged ATTACK, based on its
role. Critical devices (PLC, HMI) are never fully blocked -- a false
positive there could halt production -- they only get logged with a
rate-limit recommendation. Everything else gets quarantined (dropped) for
a fixed window, then automatically re-checked when the rule expires."""
CRITICAL_ROLES = {"plc", "hmi"}
QUARANTINE_SECONDS = 20


def decide_action(zero_trust, src_ip):
    dev = zero_trust.by_ip.get(src_ip)
    if dev is None:
        return "ignore", None
    if dev["role"] in CRITICAL_ROLES:
        return "rate_limit_recommended", dev
    return "quarantine", dev
