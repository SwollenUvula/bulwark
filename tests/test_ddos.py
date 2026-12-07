import json
from pathlib import Path

import pytest

from bulwark import config, mobile, ruleset
from bulwark.daemon import Daemon
from tests.test_config_ruleset import nft_ok
from tests.test_engine import mk


def render(cfg, attack=False, wan_nets=("192.168.1.0/24",), blocks=()):
    return ruleset.render(cfg, blocks, [], {"attack": attack, "wan_nets": list(wan_nets)})


def test_shield_ruleset_valid_in_both_modes(cfg):
    for attack in (False, True):
        text = render(cfg, attack, blocks=[("45.1.2.3", 60), ("45.9.9.0/24", 60), ("2001:4860::/48", 60)])
        assert "hook prerouting priority raw" in text
        nft_ok(text)


def test_antispoof_spares_upstream_network(cfg):
    text = render(cfg, wan_nets=["192.168.1.119/24"])
    assert "192.168.1.0/24" in text.split("set wannet_v4")[1].split("}")[0]
    assert '@bogon_v4 ip saddr != @allow_v4 ip saddr != @wannet_v4 counter name "spoofed" drop' in text


def test_attack_mode_tightens_limits(cfg):
    calm, hot = render(cfg), render(cfg, attack=True)
    assert "limit rate over 100/second" in calm and "limit rate over 25/second" in hot
    assert "ct count over 1000" in calm and "ct count over 250" in hot


def test_shield_off(cfg):
    cfg["ddos"]["enabled"] = False
    text = render(cfg)
    assert "shield_raw" not in text and "udp_flood" not in text
    nft_ok(text)


def test_new_flow_limits_never_touch_established_traffic(cfg):
    text = render(cfg)
    inp = text.split("chain input {")[1].split("}\n    chain")[0]
    assert inp.index("ct state established,related accept") < inp.index('counter name "udp_flood"')
    assert all("ct state new" in l for l in inp.splitlines() if "udp_flood" in l or "conn_limit" in l)


def test_distributed_attack_blocks_the_range(cfg):
    e, act = mk(cfg)
    for n in range(1, 8):
        e.manual_block(f"45.10.20.{n}", 600, now=1000)          # manual: never aggregates
    assert "45.10.20.0/24" not in e.blocks
    for n in range(1, 9):
        e._block(f"45.11.20.{n}", 600, "flood", 1000, auto=True)
    assert "45.11.20.0/24" in e.blocks and act.blocked[-1][0] == "45.11.20.0/24"


@pytest.mark.parametrize("net,ok", [("45.11.20.0/24", True), ("10.0.0.0/24", False), ("45.0.0.0/16", False),
                                    ("203.0.113.0/24", False), ("198.51.100.0/24", False)])
def test_range_guardrails(cfg, net, ok):
    e, _ = mk(cfg)
    assert e.guard.check_block(net, 0)[0] is ok


@pytest.fixture
def daemon(tmp_path, monkeypatch):
    monkeypatch.setenv("BULWARK_STATE", str(tmp_path / "state"))
    p = tmp_path / "bulwark.toml"
    p.write_text('[system]\nconfigured = true\nmode = "auto"\n[interfaces]\nwan = ["eth0"]\nlan = ["eth1"]\n'
                 '[threatintel]\nenabled = false\n[ddos]\ncalm_after = "60s"\n')
    return Daemon(p, dry_run=True)


def test_attack_mode_cycle(daemon):
    d = daemon
    d.mobile.cfg.update(enabled=True, topic="bwx" * 6, key="A" * 43)
    sent = []
    d.audit.listeners.append(sent.append)
    z = {c: (0, 0) for c in ruleset.SHIELD_COUNTERS}
    d._shield_tick(1000, z)
    d._shield_tick(1010, dict(z, syn_flood=(50_000, 0), spoofed=(10_000, 0)))   # 6000 drops/s
    assert d.shield.attack and d.engine.subnet_after == 4
    assert "limit rate over 25/second" in d.nft.applied[-1]
    ev = [r for r in sent if r["event"] == "ddos_attack"][0]
    assert ev["drop_pps"] == 6000 and "SYN" in ev["kind"]
    assert mobile.alert_for(ev)["level"] == "warning"
    st = d.api("ddos_status")
    assert st["attack"] and st["drop_pps"] == 6000 and st["limits"]["syn_per_source"] == 25
    # quiet, but not for long enough yet
    d._shield_tick(1040, dict(z, syn_flood=(50_000, 0), spoofed=(10_000, 0)))
    assert d.shield.attack
    d._shield_tick(1080, dict(z, syn_flood=(50_010, 0), spoofed=(10_000, 0)))
    assert not d.shield.attack and d.engine.subnet_after == 8
    assert "limit rate over 100/second" in d.nft.applied[-1]
    assert any(r["event"] == "ddos_calm" for r in sent)


def test_counter_reset_after_reload_is_not_negative(daemon):
    d = daemon
    z = {c: (0, 0) for c in ruleset.SHIELD_COUNTERS}
    d._shield_tick(1000, dict(z, syn_flood=(900, 0)))
    d._shield_tick(1010, dict(z, syn_flood=(30, 0)))          # table was replaced: counters restarted
    assert d.shield.rates["syn_flood"] == 3.0


def test_sysctls_planned(cfg):
    from bulwark import hardware, tuning
    acts = {a.target: a.value for a in tuning.plan(hardware.Inventory("x86_64", "cpu", 4, 16000, "", ""), cfg) if a.kind == "sysctl"}
    assert acts["net.ipv4.tcp_syncookies"] == "1" and acts["net.ipv4.conf.all.rp_filter"] == "2"
