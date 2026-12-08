# Zero Trust Smart Factory

**SDN-based Zero Trust security for Industrial IoT / OT networks, with behavioural anomaly detection and graded automatic mitigation.**

![Python](https://img.shields.io/badge/Python-3.12-blue)
![Mininet](https://img.shields.io/badge/Mininet-2.3.0-orange)
![OpenFlow](https://img.shields.io/badge/OpenFlow-1.3-green)
![Controller](https://img.shields.io/badge/Controller-os--ken-lightgrey)
![Platform](https://img.shields.io/badge/Platform-Kali%20Linux-557C94)

A simulated smart factory (operator, HMI, PLC, robot, sensors, plus untrusted devices) built in Mininet and controlled by an OpenFlow 1.3 SDN controller. The controller enforces a **default-deny Zero Trust policy** (identity, anti-spoofing and role-based access), and a **per-device statistical anomaly detector** catches compromised *authorised* devices that Zero Trust on its own cannot stop. Attackers it confirms are **automatically quarantined**, but safety-critical devices are never cut off.

---

## Table of contents
- [Why this project](#why-this-project)
- [Architecture](#architecture)
- [Network topology](#network-topology)
- [Defence layers](#defence-layers)
- [Results](#results)
- [Repository structure](#repository-structure)
- [Setup](#setup)
- [Running the experiments](#running-the-experiments)
- [Logs](#logs)
- [Known gotchas](#known-gotchas)
- [Documentation](#documentation)
- [Disclaimer](#disclaimer)

---

## Why this project

Industrial networks have traditionally relied on a flat, trusted internal network: once a device is "inside" it can talk to anything. This project shows, with measured numbers, three things:

1. **No protection:** a flood against the PLC increases its load by **~88,600×**.
2. **Zero Trust alone** completely blocks *outsider* attackers, but a **compromised insider** with valid identity and policy passes every check. Zero Trust verifies *who* you are, not *how you behave*.
3. **Zero Trust + behavioural detection + graded mitigation** closes that gap. The insider is detected within about 4 seconds and quarantined, and the PLC and HMI are never blocked.

## Architecture

![Defence flow](graphs/fig0b_defence_flow.png)

```
 Packet-In ──► Zero Trust engine ──► ALLOW → install flow (prio 200)
                (identity, MAC/IP     DENY  → install drop (prio 50) + log
                 binding, policy)
                      │
 Flow stats (every 2s) ──► Anomaly detector (per-device EMA baseline)
                              NORMAL / SUSPICIOUS (3×) / ATTACK (8×, 2 windows)
                                      │
                                      ▼
                              Mitigation engine
                     PLC / HMI → log + rate-limit recommendation only
                     others    → quarantine drop rule, hard_timeout = 20 s
```

## Network topology

![Topology](graphs/fig0a_topology.png)

One core switch (`s1`) and four zone switches, all hosts on `10.0.0.0/24`. Zones are separated by flow rules, not subnets.

| Host | IP | Role | Zone | Switch / port |
|------|----|------|------|---------------|
| h1 | 10.0.0.1 | Operator | IT | s2 / 2 |
| h2 | 10.0.0.2 | HMI | Supervisory | s3 / 2 |
| h3 | 10.0.0.3 | PLC | Control | s4 / 2 |
| h4 | 10.0.0.4 | Robot | Control | s4 / 3 |
| h5 | 10.0.0.5 | Sensor-1 | Field | s5 / 2 |
| h6 | 10.0.0.6 | Sensor-2 (compromised insider in tests) | Field | s5 / 3 |
| h7 | 10.0.0.7 | Guest (untrusted) | Untrusted | s2 / 3 |
| h8 | 10.0.0.8 | Rogue (untrusted) | Untrusted | s2 / 4 |

## Defence layers

### 1. Zero Trust engine: `security/zero_trust.py`
- **Default deny:** only flows listed in [`security/policy.json`](security/policy.json) are allowed.
- **Device registry** ([`security/device_registry.json`](security/device_registry.json)) binds each device's MAC, IP, switch and port to a role.
- **Anti-spoofing:** a packet whose IP/MAC/port binding does not match the registry is denied (for example, h6 spoofing h5's IP).
- Enforcement happens at the ARP stage too, so unauthorised hosts never even learn the PLC's MAC.

| Source | Destination | Protocol | Port |
|--------|-------------|----------|------|
| operator | hmi | tcp | 443 |
| hmi | plc | tcp | 502 (Modbus/TCP) |
| plc | robot | tcp | 502 |
| sensor | plc | udp | 5020 |
| operator | hmi | icmp | – |
| hmi | plc | icmp | – |

### 2. Statistical anomaly detector: `security/anomaly_detector.py`
A training-free detector that adapts on its own. Each device's own traffic becomes its baseline.
- Exponential moving average baseline (α = 0.2), with a 10 s warm-up per device.
- **SUSPICIOUS** at ≥ 3× the device's own baseline; **ATTACK** at ≥ 8× sustained for 2 windows (~4 s).
- The baseline only updates on NORMAL windows, so it follows real load changes but attack traffic cannot poison it.
- Chosen over a trained ML classifier on purpose: factory load varies naturally, and blocking legitimate OT traffic that a model never saw in training is dangerous.

### 3. Graded mitigation: `security/mitigation.py`
- **Critical roles (PLC, HMI):** never blocked. The engine only logs a rate-limit recommendation, because a false positive there could halt production.
- **Everyone else:** quarantined with an OpenFlow drop rule on the attacker's own switch. `hard_timeout = 20 s` makes it expire and re-check on its own.

## Results

Same attack in every case: h7 and h8 (outsiders) plus h6 (compromised insider sensor) flood the PLC on `udp/5020` for 15 s. Load is measured as packets actually delivered to the PLC's switch port (`s4` port 2 TX).

| Case | Defence | Packets/s reaching PLC | vs. normal |
|------|---------|-----------------------:|-----------:|
| Normal | – | ~9 | 1× |
| **A** | None (learning switch) | 735,492.8 | ~88,600× |
| **B** | Zero Trust only | 185,370.8 | ~19,900× (all from insider h6) |
| **C** | Zero Trust + detector | h6 flagged ATTACK in ~4 s (ratio up to 74,507×), no false alarm on h5 burst | – |
| **D** | Zero Trust + detector + mitigation | h6 quarantined; outsiders blocked; PLC/HMI untouched | – |

![Case comparison](graphs/fig1_case_comparison.png)

| Case D timeline | Detector ratios |
|---|---|
| ![Case D timeline](graphs/fig2_case_d_timeline.png) | ![Detector ratio](graphs/fig3_detector_ratio.png) |

| Zero Trust denials | Normal-traffic RTT |
|---|---|
| ![ZT denials](graphs/fig4_zero_trust_denials.png) | ![Normal RTT](graphs/fig5_normal_rtt.png) |

More run screenshots are in [`screenshots/`](screenshots/).

## Repository structure

```
smart-factory-zt/
├── topology/        smart_factory.py        Mininet topology (8 hosts, 5 OVS switches)
├── controller/      controller.py           Zero Trust + detector + mitigation controller (os-ken)
│                    baseline_controller.py  Plain learning switch, no security (Case A)
│                    flow_snapshot.py        Per-source flow stats via ovs-ofctl
│                    stats_collector.py      Labelled feature logger (earlier ML experiment)
├── security/        zero_trust.py, anomaly_detector.py, mitigation.py
│                    policy.json, device_registry.json
├── traffic/         Normal industrial traffic (Modbus-style HMI↔PLC, sensor telemetry)
├── attacks/         flood.py                hping3-based UDP / SYN / ICMP / insider floods
├── scripts/         case_a*.py … case_d2.py automated experiment runs
│                    demo_zero_trust*.py     step-by-step Zero Trust proof
│                    make_graphs.py, make_diagrams.py  figure generation
├── results/         Measured CSVs (normal-traffic RTT / rates)
├── logs/            zt_decisions.log, anomaly_decisions.log, mitigation.log
├── graphs/          Report figures
├── screenshots/     Experiment run captures
├── dataset/, models/ Placeholders from the earlier ML approach
└── docs/            Project report (PDF/DOCX), presentation, development log
```

## Setup

Tested on **Kali Linux 2026.3**.

```bash
# System packages
sudo apt install mininet openvswitch-switch hping3 iperf3

# Python environment for the controller and tools
python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Running the experiments

**1. Start a controller** (in terminal 1, from the repo root). It needs root because `ovs-ofctl` does:

```bash
# Zero Trust + detector + mitigation (Cases B, C, D)
sudo -E env "PATH=$PATH" osken-manager controller/controller.py

# or: no security at all (Case A)
sudo -E env "PATH=$PATH" osken-manager controller/baseline_controller.py
```

**2. Start the factory network** (in terminal 2):

```bash
sudo /usr/bin/python3 topology/smart_factory.py --traffic
```

**3. Run an experiment from the Mininet CLI:**

```text
mininet> py exec(open('scripts/case_a4.py').read())          # Case A (baseline controller)
mininet> py exec(open('scripts/case_b.py').read())           # Case B
mininet> py exec(open('scripts/case_c.py').read())           # Case C
mininet> py exec(open('scripts/case_d2.py').read())          # Case D (per-second timeline)
mininet> py exec(open('scripts/demo_zero_trust2.py').read()) # Zero Trust proof
```

Quick manual checks:

```text
mininet> h1 ping -c2 h2     # Operator → HMI: ALLOW
mininet> h1 ping -c2 h3     # Operator → PLC: DENY
mininet> h7 ping -c2 h1     # Guest → anyone: DENY
```

**4. Regenerate figures** (normal terminal, needs matplotlib):

```bash
python3 scripts/make_graphs.py
python3 scripts/make_diagrams.py
```

## Logs

| File | Contents |
|------|----------|
| `logs/zt_decisions.log` | Every Zero Trust ALLOW / DENY with its reason |
| `logs/anomaly_decisions.log` | Per-window detector verdicts and ratios |
| `logs/mitigation.log` | Quarantine / rate-limit actions taken |

## Known gotchas

- Run the controller with `sudo`. Without root, `ovs-ofctl` silently returns no flow stats and the detector sees nothing.
- When measuring the load on the PLC, use the **TX** counter of its switch port (switch → device), not RX.
- In Mininet `py exec(...)` scripts, functions can't see each other or top-level names. Keep each function self-contained and pass values in explicitly.
- `hping3` is used instead of scapy because scapy's ARP resolution is unreliable inside Mininet.
- Remember which controller is running: Case A needs `baseline_controller.py`, Cases B–D need `controller.py`.

## Documentation

- [Project report (PDF)](docs/Zero%20Trust%20Smart%20Factory%20-%20Project%20Report.pdf)
- [Full technical report (PDF)](docs/Zero_Trust_Smart_Factory_Full_Report.pdf)
- [Final presentation (PPTX)](docs/Zero%20Trust%20Smart%20Factory%20-%20Final%20Presentation.pptx)
- [Development log](docs/PROGRESS.md)

## Disclaimer

The attack scripts are for **educational use in an isolated, self-hosted Mininet lab only**. Do not run them against networks you do not own or have permission to test.

## License

[MIT](LICENSE)
