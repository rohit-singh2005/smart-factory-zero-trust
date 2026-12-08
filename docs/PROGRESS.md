# Zero Trust Smart Factory -- Progress Log

## Environment (done)
- Kali 2026.3, Python 3.14 (system) + Python 3.12 venv (.venv) for controller/ML
- Mininet 2.3.0, OVS 4.0.0, os-ken 3.0.1 + eventlet 0.35.2 (osken-manager works)
- scikit-learn, pandas, joblib installed in .venv

## Stage 1-2: Topology + basic controller (done)
- topology/smart_factory.py -- 8 hosts, 5 switches, fixed ports, subnet 10.0.0.0/24
- controller/baseline_controller.py -- plain learning switch, NO security (used for Case A)
- Verified: full pingall, 0% dropped, with baseline controller

## Stage 3: Zero Trust engine (done)
- security/device_registry.json, security/policy.json, security/zero_trust.py
- controller/controller.py -- Zero Trust enforcing controller (default-deny, anti-spoofing)
- Verified:
  - h1(Operator)->h2(HMI) ping: ALLOW
  - h1(Operator)->h3(PLC) ping: DENY ("Host Unreachable")
  - h7(Guest)->h1: DENY
  - h2->h3 iperf3 port 502: works; h1->h3 port 502: fails
  - pingall under ZT: 92% dropped (4/56) -- correct, expected
  - h6 spoofing h5's IP: DENY, "IP spoofed" (logged, confirmed in zt_decisions.log)
  - h5(Sensor-1)->h3(PLC) udp/5020: ALLOW (logged)

## Stage 4: Normal industrial traffic (done)
- traffic/factory_apps.py, traffic/normal_traffic.py
- Run with: sudo /usr/bin/python3 topology/smart_factory.py --traffic
- Baseline measured: HMI->PLC RTT ~0.1-2ms, Sensor-1 ~4-5 pkt/s, Sensor-2 ~1-2 pkt/s

## Stage 5: Attack scripts + Case A (done)
- attacks/flood.py -- udp / syn / icmp / insider flood, built on hping3 (NOT scapy --
  scapy's ARP resolution failed in Mininet; hping3 uses kernel ARP, works reliably)
- scripts/case_a4.py -- automated before/during measurement
- IMPORTANT LESSON: measure PLC's switch port TX (switch->device), not RX
  (RX only counts traffic FROM that device). Use:
  ovs-ofctl -O OpenFlow13 dump-ports s4   -> port 2 "tx pkts" = delivered to PLC

### Case A result (baseline controller, h7+h8+h6 flooding h3 on udp/5020):
  Normal:        8.3 packets/sec
  Under attack:  735,492.8 packets/sec
  Increase:      88,614x

## NEXT: Case B
- Same attack (h7, h8, h6 flood PLC on udp/5020), but with controller/controller.py
  (Zero Trust) running instead of baseline_controller.py
- Expected: h7, h8 (untrusted) blocked entirely; h6 (insider, allowed sensor role)
  still gets through -- this is the gap ML will need to close in Case C/D
- Reuse scripts/case_a4.py pattern, just swap which controller is running

## Known gotchas (don't re-debug these)
1. Mininet's `py exec(open(...).read())`: functions defined in the exec'd script
   CANNOT call each other (namespace quirk). Keep each function self-contained,
   put imports INSIDE functions, not at top of file.
2. `py` CLI command only takes ONE expression per line, no semicolons/multi-statement.
3. /tmp/ files vanish on reboot -- helper scripts should write into the project
   folder (e.g. scripts/), not /tmp.
4. Zero Trust engine and baseline controller are two separate files -- must consciously
   switch which one is running depending on which Case (A/B/C/D) is being tested.

## Stage 6: Case B -- Zero Trust vs. the same attack (done)
- Script: scripts/case_b.py (and scripts/demo_zero_trust2.py for the ARP-level proof)
- Same 3 attackers as Case A (h7, h8 untrusted; h6 "hacked" insider sensor),
  same flood (udp, dst 10.0.0.3, port 5020, 15s), but controller/controller.py
  (Zero Trust) running instead of controller/baseline_controller.py

### Result:
  Normal:                         9.3 pkt/sec
  Case A (no protection):   735,492.8 pkt/sec   (88,614x normal)
  Case B (Zero Trust ON):   185,370.8 pkt/sec   (~19,900x normal)

  h7 -> PLC: BLOCKED at ARP stage (2 DENY, "no policy between devices")
  h8 -> PLC: BLOCKED at ARP stage (2 DENY, "no policy between devices")
  h6 -> PLC: ALLOWED (legitimate sensor->plc udp/5020 rule) -- flood passes through

### Key finding (central argument of the project):
  Zero Trust completely eliminates BOTH outsider attackers (0 packets reached
  the PLC from h7 or h8 -- confirmed they never even got an ARP reply, so they
  couldn't address a single packet to the PLC).
  BUT: the insider (h6) is a legitimate, authorized device by every check
  Zero Trust performs (right MAC, right IP, right port, right policy rule),
  so its flood is NOT blocked. All 185,370.8 pkt/sec traces back to h6 alone.
  This proves Zero Trust's real limitation: it verifies IDENTITY and POLICY,
  not BEHAVIOR. An authorized device that gets compromised is invisible to it.
  This is exactly the gap Case C (ML detector) is built to close.

## Additional proof scripts from this session
- scripts/demo_zero_trust.py / demo_zero_trust2.py -- runs 5 individual checks
  (allow, 2x policy-deny, legit sensor traffic, spoofing-deny) and prints the
  matching zt_decisions.log line after each, plus the live OpenFlow flow table
  on s4 as physical proof (priority=200 allow rules, priority=50 drop rules)
- IMPORTANT LESSON (same namespace quirk as before): functions defined inside
  a `py exec(open(...).read())` script cannot see variables/other functions
  from the top level unless they are passed in as arguments explicitly.

## NEXT: Case C -- add the ML detector
- Goal: catch h6's flood even though Zero Trust correctly allows it
- Plan: controller already polls flow stats; extract features (pkt rate,
  byte rate, flow count per source, protocol ratio) every ~2s window,
  train a classifier (Random Forest) on self-generated normal vs. attack
  traffic, classify live windows, flag h6's flood as anomalous even though
  Zero Trust has no policy reason to block it

## Stage 7: Case C -- Statistical anomaly detector (done, replaces ML plan)
- DECISION: dropped the ML/dataset approach. Reason: factory traffic volume
  varies naturally (shift changes, load changes), and a trained classifier
  risks blocking legitimate traffic it wasn't trained on -- dangerous for OT.
  Chose a lightweight, per-device, self-adapting statistical detector instead.
- security/anomaly_detector.py: each device's own rolling average becomes its
  baseline (EMA, alpha=0.2). A window's rate is compared to THAT device's own
  baseline, not a global threshold. 3x = SUSPICIOUS, 8x sustained 2 windows
  (~4s) = ATTACK. Baseline only updates on NORMAL windows, so it adapts to
  genuine load changes but isn't poisoned by attack traffic.
- controller/controller.py: swapped StatsCollector/ML pipeline for
  AnomalyDetector (controller/flow_snapshot.py unchanged, still feeds it).
- IMPORTANT: controller must run with sudo (or sudo -E env "PATH=$PATH")
  since ovs-ofctl needs root -- without it, flow_snapshot silently returns
  empty data with no error.

### Case C test result (scripts/case_c.py):
  Test 1 -- h5 legitimate burst: NOT flagged (no false alarm) -- correct
  Test 2 -- h6 insider flood: ratio up to 74,507x baseline, flagged ATTACK
            within ~4s, despite Zero Trust correctly ALLOWING this traffic
  Side note -- h1 (Operator, naturally low/sparse traffic) shows occasional
  SUSPICIOUS (ratio ~4x) but never ATTACK (never sustained 2 windows) --
  demonstrates why graded response matters: low-baseline devices produce
  noisy ratios but shouldn't be blocked outright.

## NEXT: Case D -- graded mitigation + full comparison
- Add real OpenFlow meters: SUSPICIOUS -> rate-limit, ATTACK -> quarantine
  (drop rule with timeout, auto-expires and re-checks)
- PLC/HMI never fully blocked, only rate-limited (safety rule)
- Re-run the Case A/B attack scenario with Zero Trust + detector + mitigation
  all active, compare final pkt/sec reaching PLC across all four cases

## Stage 8: Case D -- Statistical detector + graded mitigation (done)
- security/mitigation.py: decide_action() -- PLC/HMI (critical roles) never
  blocked, only logged as "rate_limit_recommended"; everything else gets
  quarantined via a real OpenFlow drop rule with hard_timeout=20s (auto
  re-checks itself once the rule expires).
- controller/controller.py: AnomalyDetector now calls on_attack_detected()
  on every ATTACK verdict, which installs the quarantine flow directly on
  the attacker's own switch (tracked via self.datapaths{dpid: dp}).
- logs/mitigation.log records every action taken.

### Case D result (scripts/case_d.py), same 3-attacker flood as Case A/B:
  Normal:                            9.4 pkt/sec
  Case A (no protection):      735,492.8 pkt/sec
  Case B (Zero Trust only):    185,370.8 pkt/sec
  Case D early (0-6s, detecting):213,890.0 pkt/sec
  Case D after mitigation:       49,108.5 pkt/sec  (-74% from its own peak)

  mitigation.log: "10.0.0.6,QUARANTINED,20s" -- exactly one action, exactly
  the insider, nothing else touched. PLC/HMI never blocked (safety rule held).

## PROJECT STATUS: all four cases (A, B, C, D) now complete with real,
## measured, reproducible numbers. Remaining work: final write-up, the
## side-by-side comparison graph, and the report/viva narrative.

## Stage 9: Case D timing fix (script written, NOT yet run on Kali)
- PROBLEM: scripts/case_d.py measured "after mitigation" in a fixed 6-16s window.
  Detection needs ~2 detector windows + ovs-ofctl polling, so the quarantine can
  fire several seconds INTO that window. The 49,108.5 pkt/sec figure is most likely
  ~2.5s of unblocked flood (~200k pkt/s) averaged over 10s, not a leak through the
  quarantine. (49,108 x 10s / ~200k = ~2.5s -> quarantine fired ~8.5s in.)
- FIX: scripts/case_d2.py -- samples PLC delivery (s4 port 2 tx) every 1s, reads
  the exact quarantine time from logs/mitigation.log, splits the timeline there
  (the 1s sample straddling the block is labelled "transition" and excluded), and
  writes results/case_d_timeline.csv (t_rel_s, pkt_per_sec, phase) for the graph.
- Run (ZT controller with sudo, network with --traffic, then in Mininet):
    py exec(open('scripts/case_d2.py').read())
- Checked off-Mininet with a fake clock/counters only; real numbers still pending.
- Old case_d.py kept unchanged so the earlier numbers stay reproducible.
