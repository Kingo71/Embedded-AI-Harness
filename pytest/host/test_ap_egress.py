"""Host tier for AP client egress (#76).

With egress on, an AP client reaches the internet and never the bench's LAN;
with it off, nothing is forwarded to or from the AP at all, and switching
between the two never opens a gap. A fake iptables keeps the chain contents,
so this needs no root, no Pi and no network.
"""
import ipaddress

import pytest

import wifi_controller as wc

WLAN, UPLINK = wc.WLAN_IF, wc.UPLINK_IF
LAN_HOSTS = ["192.168.0.10", "10.1.2.3", "172.20.0.1", "100.64.1.1",
             "169.254.1.1", "127.0.0.1", "224.0.0.251"]
INTERNET_HOST = "8.8.8.8"


class FakeIptables:
    """Just enough of iptables -N/-C/-I/-A/-D for the egress code."""

    def __init__(self):
        self.chains = {("filter", "FORWARD"): [], ("nat", "POSTROUTING"): []}
        self.fwd_history = []          # TESTBENCH-FWD after every change
        self.fail_accept = False

    def __call__(self, *args):
        args = list(args)
        table = "filter"
        if args[:1] == ["-t"]:
            table, args = args[1], args[2:]
        op, chain, rest = args[0], args[1], args[2:]
        key = (table, chain)
        if op == "-N":
            if key in self.chains:
                return 1
            self.chains[key] = []
            return 0
        if key not in self.chains:
            return 1
        rules = self.chains[key]
        if op == "-C":
            return 0 if rest in rules else 1
        if op == "-I":
            pos = 1
            if rest and rest[0].isdigit():
                pos, rest = int(rest[0]), rest[1:]
            if pos - 1 > len(rules):
                return 1               # "Index of insertion too big"
            if self.fail_accept and "ACCEPT" in rest:
                return 1
            rules.insert(pos - 1, rest)
        elif op == "-A":
            rules.append(rest)
        elif op == "-D":
            if len(rest) == 1 and rest[0].isdigit():
                if int(rest[0]) > len(rules):
                    return 1
                del rules[int(rest[0]) - 1]
            elif rest in rules:
                rules.remove(rest)
            else:
                return 1
        else:
            raise AssertionError(f"unexpected iptables op {op}")
        if key == ("filter", wc._FWD_CHAIN):
            self.fwd_history.append([list(r) for r in rules])
        return 0

    @property
    def fwd(self):
        return self.chains[("filter", wc._FWD_CHAIN)]

    @property
    def nat(self):
        return self.chains[("nat", wc._NAT_CHAIN)]


def verdict(rules, in_if, out_if, dst, new=True):
    """First matching target for a packet, or RETURN when nothing matches."""
    for rule in rules:
        m = dict(zip(rule[::2], rule[1::2]))
        if "-i" in m and m["-i"] != in_if:
            continue
        if "-o" in m and m["-o"] != out_if:
            continue
        if "-d" in m and (ipaddress.ip_address(dst)
                          not in ipaddress.ip_network(m["-d"])):
            continue
        if "--ctstate" in m and new:
            continue
        return m["-j"]
    return "RETURN"


@pytest.fixture
def ipt(monkeypatch):
    fake = FakeIptables()
    fake.ip_forward = {"value": "0", "writes": []}

    def set_ip_forward(value):
        fake.ip_forward["writes"].append(value)
        fake.ip_forward["value"] = value

    monkeypatch.setattr(wc, "_ipt", fake)
    monkeypatch.setattr(wc, "_ip_forward", lambda: fake.ip_forward["value"])
    monkeypatch.setattr(wc, "_set_ip_forward", set_ip_forward)
    monkeypatch.setattr(wc, "_egress_on", False)
    monkeypatch.setattr(wc, "_forward_enabled_by_bench", False)
    return fake


def test_reset_blocks_ap_forwarding_and_removes_legacy_rules(ipt):
    legacy_fwd = [r for t, _, r in wc._LEGACY_RULES if t == "filter"]
    legacy_nat = [r for t, _, r in wc._LEGACY_RULES if t == "nat"]
    docker_fwd = ["-i", "docker0", "-j", "ACCEPT"]
    docker_nat = ["-s", "172.17.0.0/16", "!", "-o", "docker0", "-j", "MASQUERADE"]
    # Stacked twice over, the way repeated sniffer starts left them.
    ipt.chains[("filter", "FORWARD")] = legacy_fwd * 2 + [docker_fwd]
    ipt.chains[("nat", "POSTROUTING")] = legacy_nat * 2 + [docker_nat]

    wc.egress_reset()

    assert ipt.chains[("filter", "FORWARD")] == [["-j", wc._FWD_CHAIN], docker_fwd]
    assert ipt.chains[("nat", "POSTROUTING")] == [["-j", wc._NAT_CHAIN], docker_nat]
    for dst in LAN_HOSTS + [INTERNET_HOST]:
        assert verdict(ipt.fwd, WLAN, UPLINK, dst) == "DROP"
    assert verdict(ipt.fwd, UPLINK, WLAN, "192.168.4.5") == "DROP"
    assert ipt.nat == []
    assert wc.ap_status()["internet"] is False


def test_egress_on_reaches_the_internet_and_never_the_lan(ipt):
    wc.egress_reset()
    wc._set_egress(True)

    assert verdict(ipt.fwd, WLAN, UPLINK, INTERNET_HOST) == "ACCEPT"
    for dst in LAN_HOSTS:
        assert verdict(ipt.fwd, WLAN, UPLINK, dst) == "DROP", dst
    # Out of any other interface (a VPN, a container bridge): refused.
    assert verdict(ipt.fwd, WLAN, "tailscale0", INTERNET_HOST) == "DROP"
    # Replies come back; nothing on the uplink may open a connection inward.
    assert verdict(ipt.fwd, UPLINK, WLAN, "192.168.4.5", new=False) == "ACCEPT"
    assert verdict(ipt.fwd, UPLINK, WLAN, "192.168.4.5", new=True) == "DROP"
    assert ipt.nat == [["-s", wc.AP_SUBNET, "-o", UPLINK, "-j", "MASQUERADE"]]
    assert wc.ap_status()["internet"] is True


def test_switching_never_lets_lan_traffic_through_and_never_accumulates(ipt):
    wc.egress_reset()
    for _ in range(3):
        wc._set_egress(True)
        wc._set_egress(False)

    started = False
    for snapshot in ipt.fwd_history:
        started = started or bool(snapshot)
        if started:
            for dst in LAN_HOSTS:
                assert verdict(snapshot, WLAN, UPLINK, dst) == "DROP", snapshot
    assert ipt.fwd == wc._egress_rules(False)[0]
    assert ipt.nat == []
    assert ipt.chains[("filter", "FORWARD")] == [["-j", wc._FWD_CHAIN]]


def test_ip_forward_is_restored_only_when_the_bench_turned_it_on(ipt):
    wc.egress_reset()
    wc._set_egress(True)
    wc._set_egress(False)
    assert ipt.ip_forward["writes"] == ["1", "0"]


def test_ip_forward_left_alone_when_something_else_had_it_on(ipt):
    ipt.ip_forward["value"] = "1"          # Docker, say
    wc.egress_reset()
    wc._set_egress(True)
    wc._set_egress(False)
    assert ipt.ip_forward["writes"] == []
    assert ipt.ip_forward["value"] == "1"


def test_failed_install_raises_and_leaves_egress_off(ipt):
    wc.egress_reset()
    ipt.fail_accept = True

    with pytest.raises(RuntimeError, match="internet access stays off"):
        wc._set_egress(True)

    assert ipt.fwd == wc._egress_rules(False)[0]
    assert ipt.nat == []
    assert wc._egress_on is False
    assert ipt.ip_forward["writes"] == []
