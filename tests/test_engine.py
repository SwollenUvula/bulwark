from bulwark import config
from bulwark.detectors import (BruteForceDetector, Finding, PortScanDetector, SeasonalBaseline)
from bulwark.engine import Audit, Engine
from bulwark.monitor import Event, parse_conntrack, parse_kmsg


class FakeAct:
    def __init__(self):
        self.blocked, self.unblocked, self.rl, self.sysctl = [], [], [], []

    def block(self, ip, ttl): self.blocked.append((ip, ttl))
    def unblock(self, ip): self.unblocked.append(ip)
    def add_ratelimit(self, r): self.rl.append(r)
    def set_sysctl(self, k, v): self.sysctl.append((k, v))


def mk(cfg, mode="auto"):
    cfg["system"]["mode"] = mode
    act = FakeAct()
    return Engine(cfg, act, Audit(None), own_addresses=["198.51.100.2"]), act


def f(src, conf=0.95, sev=0.8, source="builtin"):
    return Finding("brute_force", src, sev, conf, "test", source=source, ts=1000.0)


def test_auto_blocks_high_confidence(cfg):
    e, act = mk(cfg)
    e.ingest(f("45.33.32.156"), now=1000)
    assert act.blocked == [("45.33.32.156", 3600)]


def test_suggest_mode_only_proposes(cfg):
    e, act = mk(cfg, "suggest")
    e.ingest(f("45.33.32.156"), now=1000)
    assert not act.blocked
    (p,) = e.proposals.values()
    assert e.approve(p.id, now=1001)[0] and act.blocked


def test_auto_block_clears_pending_suggestion(cfg):
    e, act = mk(cfg)
    e.ingest(f("45.33.32.156", conf=0.7), now=1000)          # proposal
    e.ingest(f("45.33.32.156", conf=0.98), now=1001)         # escalates -> auto block
    assert act.blocked and not [p for p in e.proposals.values() if p.status == "pending"]


def test_observe_mode_never_acts(cfg):
    e, act = mk(cfg, "observe")
    for _ in range(10):
        e.ingest(f("45.33.32.156"), now=1000)
    assert not act.blocked and not e.proposals


def test_low_confidence_becomes_proposal(cfg):
    e, act = mk(cfg)
    e.ingest(f("45.33.32.156", conf=0.7), now=1000)
    assert not act.blocked and len(e.proposals) == 1


def test_llm_findings_never_auto_apply(cfg):
    e, act = mk(cfg)
    e.ingest(f("45.33.32.156", conf=0.99, source="llm-analyst"), now=1000)
    assert not act.blocked and len(e.proposals) == 1


def test_guardrails_protect_critical_addresses(cfg):
    e, act = mk(cfg)
    for ip in ["203.0.113.5", "192.168.1.50", "10.0.0.1", "127.0.0.1", "198.51.100.2", "fe80::1", "224.0.0.1"]:
        e.ingest(f(ip), now=1000)
        assert not e.manual_block(ip, 60)[0]
    assert not act.blocked


def test_ttl_escalates_and_caps(cfg):
    e, act = mk(cfg)
    ttls = []
    for n in range(6):
        t = 1000 + n * 10**6
        e.ingest(Finding("brute_force", "45.33.32.156", 0.8, 0.95, "x", ts=t), now=t)
        e.tick(t + 10**6 - 1)
        ttls.append(act.blocked[-1][1])
    assert ttls[:3] == [3600, 14400, 57600]
    assert max(ttls) == config.parse_duration("7d")


def test_action_rate_limit(cfg):
    cfg["engine"]["max_actions_per_minute"] = 3
    e, act = mk(cfg)
    for n in range(10):
        e.ingest(f(f"45.33.32.{n + 1}"), now=1000)
    assert len(act.blocked) == 3 and len(e.proposals) == 7


def test_tune_guardrail(cfg):
    e, act = mk(cfg, "suggest")
    p = e.propose("tune", "net.netfilter.nf_conntrack_max", {"value": 10**9}, "x", 0.9)
    assert not e.approve(p.id)[0] and not act.sysctl


def test_portscan_and_bruteforce(cfg):
    ps, bf = PortScanDetector(cfg), BruteForceDetector(cfg)
    hits = [ps.feed(Event(1000 + p * 0.1, "drop", "45.33.32.156", "198.51.100.2", "tcp", 1, p)) for p in range(1, 40)]
    assert any(h and h.kind == "port_scan" for h in hits)
    hits = [bf.feed(Event(1000 + n, "new", "185.220.101.9", "198.51.100.2", "tcp", 1, 22)) for n in range(15)]
    assert any(h and h.kind == "brute_force" for h in hits)


def test_baseline_learns_and_resists_poisoning():
    b = SeasonalBaseline(warmup=20)
    for n in range(200):
        b.update("drops", 100 + (n % 7), hour=3)
    assert abs(b.zscore("drops", 103, 3)) < 2
    assert b.zscore("drops", 1000, 3) > 4
    for _ in range(50):     # attack traffic, flagged anomalous, barely moves the baseline
        b.update("drops", 1000, 3, anomalous=True)
    assert b.zscore("drops", 1000, 3) > 4


def test_log_parsers():
    k = parse_kmsg("6,1,2,-;BULWARK_DROP: IN=eth0 OUT= SRC=45.33.32.156 DST=198.51.100.2 LEN=44 PROTO=TCP SPT=5555 DPT=22 SYN URGP=0")
    assert (k.kind, k.src, k.dport, k.syn) == ("drop", "45.33.32.156", 22, True)
    c = parse_conntrack("    [NEW] tcp      6 120 SYN_SENT src=192.168.1.5 dst=1.1.1.1 sport=40000 dport=443 [UNREPLIED] src=1.1.1.1")
    assert (c.src, c.dport) == ("192.168.1.5", 443)
