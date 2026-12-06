import json

from bulwark import accel, hardware, threatintel, tuning
from bulwark.monitor import Event


def test_intel_strips_private_and_protected():
    feed = """; Spamhaus-style
1.2.3.0/24 ; SBL1
10.0.0.0/8
192.168.0.0/16
0.0.0.0/0
203.0.113.0/24
45.33.32.0/24 # comment
garbage
2001:db8::/32
2a00:1::/32
"""
    out = threatintel.sanitize(threatintel.parse(feed), ["45.33.32.156/32"], 1000)
    assert out == ["1.2.3.0/24", "2a00:1::/32"]


def test_llm_output_validated():
    a = accel.LlmAnalyst.__new__(accel.LlmAnalyst)
    text = 'Sure! {"summary": "SSH attack", "threat_level": "high", "actions": [' \
           '{"kind": "block", "target": "45.33.32.156", "ttl": "2h", "confidence": 0.9},' \
           '{"kind": "block", "target": "rm -rf /"},' \
           '{"kind": "ratelimit", "port": 22, "rate": "5/minute", "confidence": 2},' \
           '{"kind": "shell", "cmd": "reboot"}]}'
    acts = a.parse(text)
    assert [x["kind"] for x in acts] == ["block", "ratelimit"]
    assert acts[1]["confidence"] == 1.0 and a.last_level == "high"


def test_remote_endpoints_refused_by_default():
    assert accel._local_url("http://127.0.0.1:11434", False)
    assert accel._local_url("http://192.168.1.20:11434", False)
    assert not accel._local_url("https://api.example.com", False)


def test_source_features_shape():
    evs = [Event(0, "drop", "1.2.3.4", "5.6.7.8", "tcp", 1, p, syn=True) for p in range(10)]
    f = accel.source_features(evs)
    assert len(f["1.2.3.4"]) == len(accel.FEATURES)


def test_role_guess_prefers_linked_wired():
    nics = [hardware.Nic("wlan0", link=True, wireless=True), hardware.Nic("enp1s0", bus="pci"),
            hardware.Nic("enp2s0", bus="pci", link=True), hardware.Nic("enx00", bus="usb", link=True)]
    assert hardware.guess_roles(nics) == (["enp2s0"], ["enp1s0", "enx00"])


def test_inventory_runs_here():
    inv = hardware.inventory()
    json.dumps(inv.to_dict())
    assert inv.cpu_count >= 1


def test_tuning_plan(cfg):
    inv = hardware.Inventory("x86_64", "cpu", 4, 8192, "v", "b",
                             nics=[hardware.Nic("eth0", driver="e1000e", rx_queues=1)])
    acts = tuning.plan(inv, cfg)
    kinds = {(a.kind, a.target) for a in acts}
    assert ("sysctl", "net.netfilter.nf_conntrack_max") in kinds
    assert ("sysfs", "/sys/class/net/eth0/queues/rx-0/rps_cpus") in kinds
    assert any("Hardware Unit Hang" in a.why for a in acts)
    assert tuning.conntrack_size(512) == 131072 and tuning.conntrack_size(65536) == 4194304
