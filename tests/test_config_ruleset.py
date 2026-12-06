import shutil
import subprocess

import pytest

from bulwark import config, netconfig, ruleset


def nft_ok(text):
    if not shutil.which("nft"):
        pytest.skip("nft not installed")
    p = subprocess.run(["nft", "-c", "-f", "-"], input=text, capture_output=True, text=True)
    if p.returncode and "Operation not permitted" in p.stderr:
        pytest.skip("nft check needs CAP_NET_ADMIN")
    assert p.returncode == 0, p.stderr


def test_defaults_validate(cfg):
    assert cfg["system"]["mode"] == "auto"


@pytest.mark.parametrize("bad", [
    '[interfaces]\nwan = ["eth0; drop"]',
    '[interfaces]\nwan = ["eth0"]\nlan = ["eth0"]',
    '[[allow]]\nport = 70000',
    '[[forward]]\nport = 80\nto = "not-an-ip"',
    '[[ratelimit]]\nport = 22\nrate = "lots"',
    '[threatintel]\nfeeds = ["http://insecure.example"]',
    '[system]\nmode = "yolo"',
    '[wifi]\nenabled = true\niface = "wlan0"\npassphrase = "short"',
])
def test_rejects_unsafe_values(bad):
    with pytest.raises((config.ConfigError, ValueError)):
        config.load(text=bad)


def test_comment_sanitised():
    c = config.load(text='[[allow]]\nport = 443\ncomment = "x\\" ; flush ruleset"')
    assert '"' not in c["allow"][0]["comment"] and ";" not in c["allow"][0]["comment"]


def test_ruleset_valid_full():
    c = config.load(text="""
[interfaces]
wan = ["eth0"]
lan = ["eth1"]
[wifi]
enabled = true
iface = "wlan0"
passphrase = "correct horse"
[[allow]]
port = 443
from = "198.51.100.0/24"
[[forward]]
port = 2222
to = "192.168.1.20"
to_port = 22
[[ratelimit]]
port = 22
rate = "6/minute"
""")
    text = ruleset.render(c, [("198.51.100.7", 60), ("2001:db8::1", 60)], ["192.0.2.0/24", "2001:db8:1::/48"])
    assert 'iifname { "br-lan" }' in text          # bridged LAN matched on the bridge
    assert "dnat to 192.168.1.20:22" in text
    nft_ok(text)
    nft_ok(ruleset.failsafe(c))


def test_pppoe_wan_uses_ppp0():
    c = config.load(text='[interfaces]\nwan = ["eth0"]\nlan = ["eth1"]\nwan_mode = "pppoe"')
    assert netconfig.l3_interfaces(c)[0] == ["ppp0"]
    assert 'oifname { "ppp0" } masquerade' in ruleset.render(c)


def test_mgmt_accept_precedes_blocks(cfg):
    text = ruleset.render(cfg)
    inp = text.split("chain input")[1]
    assert inp.index("@mgmt_v4") < inp.index("@block_v4")


def test_config_roundtrip(cfg, tmp_path):
    p = tmp_path / "b.toml"
    config.save(cfg, p)
    assert config.load(p) == cfg
    assert oct(p.stat().st_mode & 0o777) == "0o600"
