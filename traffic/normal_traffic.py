"""Starts normal factory traffic on a running Mininet network."""
import os, time, subprocess

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
APP = os.path.join(ROOT, "traffic", "factory_apps.py")
RES = os.path.join(ROOT, "results")
PY = "/usr/bin/python3"


def start_normal_traffic(net, tag="normal"):
    os.makedirs(RES, exist_ok=True)
    procs = []

    def run(host, args):
        procs.append(net.get(host).popen([PY, APP] + args,
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))

    run("h3", ["udp_sink", "--port", "5020", "--out", "%s/%s_plc_udp_rx.csv" % (RES, tag)])
    run("h3", ["tcp_server", "--port", "502"])
    run("h4", ["tcp_server", "--port", "502"])
    run("h2", ["tcp_server", "--port", "443"])
    time.sleep(1)
    run("h5", ["udp_sender", "--dst", "10.0.0.3", "--port", "5020", "--interval", "0.2"])
    run("h6", ["udp_sender", "--dst", "10.0.0.3", "--port", "5020", "--interval", "0.5"])
    run("h2", ["tcp_poller", "--dst", "10.0.0.3", "--port", "502", "--interval", "1",
               "--out", "%s/%s_hmi_plc_rtt.csv" % (RES, tag)])
    run("h3", ["tcp_poller", "--dst", "10.0.0.4", "--port", "502", "--interval", "3",
               "--out", "%s/%s_plc_robot_rtt.csv" % (RES, tag)])
    run("h1", ["tcp_poller", "--dst", "10.0.0.2", "--port", "443", "--interval", "5",
               "--out", "%s/%s_operator_hmi_rtt.csv" % (RES, tag)])
    return procs


def stop_traffic(procs):
    for p in procs:
        p.terminate()
