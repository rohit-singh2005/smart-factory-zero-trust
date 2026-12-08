"""Stage 3: OpenFlow 1.3 controller with Zero Trust enforcement (default deny)."""
import os, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "security"))
sys.path.insert(0, os.path.join(ROOT, "controller"))

from os_ken.base import app_manager
from os_ken.controller import ofp_event
from os_ken.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from os_ken.ofproto import ofproto_v1_3
from os_ken.lib.packet import packet, ethernet, arp, ipv4, tcp, udp, icmp
from zero_trust import ZeroTrust
from flow_snapshot import get_flow_snapshot
from anomaly_detector import AnomalyDetector
from mitigation import decide_action, QUARANTINE_SECONDS
import logging, time

PRIO_ALLOW, PRIO_DROP, PRIO_IPV6 = 200, 50, 40


class FactoryController(app_manager.OSKenApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.mac_to_port = {}
        self.datapaths = {}
        self.mitigated_until = {}
        self.mit_log = logging.getLogger('mitigation')
        if not self.mit_log.handlers:
            h = logging.FileHandler(os.path.join(ROOT, 'logs', 'mitigation.log'))
            h.setFormatter(logging.Formatter('%(asctime)s,%(message)s'))
            self.mit_log.addHandler(h); self.mit_log.setLevel(logging.INFO)
            self.mit_log.propagate = False
        self.zt = ZeroTrust(os.path.join(ROOT, "security", "device_registry.json"),
                            os.path.join(ROOT, "security", "policy.json"),
                            os.path.join(ROOT, "logs", "zt_decisions.log"))
        self.anomaly = AnomalyDetector(get_flow_snapshot,
                                      os.path.join(ROOT, "logs", "anomaly_decisions.log"),
                                      on_attack=self.on_attack_detected)
        self.anomaly.start()
        self.logger.info("Anomaly detector started (logs/anomaly_decisions.log)")

    # ---------- switch setup ----------
    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def on_switch_connect(self, ev):
        dp = ev.msg.datapath
        ofp, parser = dp.ofproto, dp.ofproto_parser
        self.logger.info("Switch connected: dpid=%s", dp.id)
        self.datapaths[dp.id] = dp
        # table-miss: unknown packets go to the controller for a Zero Trust decision
        self.add_flow(dp, 0, parser.OFPMatch(),
                      [parser.OFPActionOutput(ofp.OFPP_CONTROLLER, ofp.OFPCML_NO_BUFFER)])
        # drop IPv6 noise silently (no IPv6 in this factory)
        self.add_flow(dp, PRIO_IPV6, parser.OFPMatch(eth_type=0x86dd), [])

    def add_flow(self, dp, priority, match, actions, idle=0, hard=0):
        ofp, parser = dp.ofproto, dp.ofproto_parser
        inst = [parser.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, actions)] if actions else []
        dp.send_msg(parser.OFPFlowMod(datapath=dp, priority=priority, match=match,
                                      instructions=inst, idle_timeout=idle, hard_timeout=hard))

    # ---------- packet handling ----------
    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def on_packet_in(self, ev):
        msg = ev.msg
        dp = msg.datapath
        in_port = msg.match['in_port']
        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocol(ethernet.ethernet)
        if eth is None or eth.ethertype in (0x88cc, 0x86dd):
            return
        a = pkt.get_protocol(arp.arp)
        ip4 = pkt.get_protocol(ipv4.ipv4)
        if a:
            self.handle_arp(dp, msg, eth, a, in_port)
        elif ip4:
            self.handle_ip(dp, msg, pkt, eth, ip4, in_port)

    def handle_arp(self, dp, msg, eth, a, in_port):
        parser = dp.ofproto_parser
        ok, why = self.zt.check_identity(dp.id, in_port, eth.src, a.src_ip)
        if ok and a.src_mac.lower() != eth.src.lower():
            ok, why = False, "ARP MAC mismatch"
        if ok and not self.zt.pair_allowed(a.src_ip, a.dst_ip):
            ok, why = False, "no policy between devices (ARP)"
        self.zt.record(dp.id, in_port, a.src_ip, a.dst_ip, "arp", "-", "-", ok, why)
        if ok:
            self.forward(dp, msg, eth, in_port)
        else:
            m = parser.OFPMatch(in_port=in_port, eth_type=0x0806, arp_spa=a.src_ip, arp_tpa=a.dst_ip)
            self.add_flow(dp, PRIO_DROP, m, [], hard=10)

    def handle_ip(self, dp, msg, pkt, eth, ip4, in_port):
        parser = dp.ofproto_parser
        if ip4.dst.startswith(("224.", "239.")) or ip4.dst == "255.255.255.255":
            return                                  # multicast/broadcast noise: ignore
        proto, sport, dport = "other", 0, 0
        t, u, i = pkt.get_protocol(tcp.tcp), pkt.get_protocol(udp.udp), pkt.get_protocol(icmp.icmp)
        if t:   proto, sport, dport = "tcp", t.src_port, t.dst_port
        elif u: proto, sport, dport = "udp", u.src_port, u.dst_port
        elif i: proto = "icmp"

        ok, why = self.zt.check_identity(dp.id, in_port, eth.src, ip4.src)
        l4 = {}
        spoof = not ok
        if ok:
            ok, why, l4 = self.zt.decide(ip4.src, ip4.dst, proto, sport, dport)
        self.zt.record(dp.id, in_port, ip4.src, ip4.dst, proto, sport, dport, ok, why)

        if ok:
            kw = dict(in_port=in_port, eth_type=0x0800, eth_src=eth.src,
                      ipv4_src=ip4.src, ipv4_dst=ip4.dst, ip_proto=ip4.proto)
            for k, v in l4.items():
                kw["%s_%s" % (proto, k)] = v
            self.forward(dp, msg, eth, in_port, match=parser.OFPMatch(**kw))
        else:
            # install a drop rule so repeated denied packets don't flood the controller
            if spoof:
                kw = dict(in_port=in_port, eth_type=0x0800, eth_src=eth.src, ipv4_src=ip4.src)
            else:
                kw = dict(in_port=in_port, eth_type=0x0800, eth_src=eth.src,
                          ipv4_src=ip4.src, ipv4_dst=ip4.dst, ip_proto=ip4.proto)
                if proto in ("tcp", "udp"):
                    kw["%s_dst" % proto] = dport
            self.add_flow(dp, PRIO_DROP, parser.OFPMatch(**kw), [], hard=20)

    def forward(self, dp, msg, eth, in_port, match=None):
        ofp, parser = dp.ofproto, dp.ofproto_parser
        table = self.mac_to_port.setdefault(dp.id, {})
        table[eth.src] = in_port
        out_port = table.get(eth.dst, ofp.OFPP_FLOOD)
        actions = [parser.OFPActionOutput(out_port)]
        if match is not None and out_port != ofp.OFPP_FLOOD:
            self.add_flow(dp, PRIO_ALLOW, match, actions, idle=30)
        data = msg.data if msg.buffer_id == ofp.OFP_NO_BUFFER else None
        dp.send_msg(parser.OFPPacketOut(datapath=dp, buffer_id=msg.buffer_id,
                                        in_port=in_port, actions=actions, data=data))

    def on_attack_detected(self, src_ip):
        now = time.time()
        if self.mitigated_until.get(src_ip, 0) > now:
            return  # already quarantined, rule still active
        action, dev = decide_action(self.zt, src_ip)
        if action == "ignore":
            return
        if action == "rate_limit_recommended":
            self.mit_log.info("%s,CRITICAL_DEVICE,no_block,rate_limit_recommended", src_ip)
            return
        dp = self.datapaths.get(dev["dpid"])
        if dp is None:
            self.mit_log.info("%s,quarantine_FAILED,switch_not_connected", src_ip)
            return
        parser = dp.ofproto_parser
        match = parser.OFPMatch(eth_type=0x0800, ipv4_src=src_ip)
        self.add_flow(dp, 300, match, [], hard=QUARANTINE_SECONDS)
        self.mitigated_until[src_ip] = now + QUARANTINE_SECONDS
        self.mit_log.info("%s,QUARANTINED,%ds", src_ip, QUARANTINE_SECONDS)
