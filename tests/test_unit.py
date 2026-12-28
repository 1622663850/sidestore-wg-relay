"""No network, binaries, Docker, root or third-party Python packages needed."""
from contextlib import redirect_stdout
from io import StringIO
from ipaddress import IPv4Address, IPv4Interface
from unittest import TestCase
from unittest.mock import patch
import json

from loopback import firewall, network, rules, service
from loopback.config import Fault, Settings, check_phone

BASE = {"SS_INTERFACE": "etss0", "SS_NODE": "10.65.20.20/24", "SS_ALLOW": "10.65.20.23/32,10.65.20.24"}
NODE = IPv4Interface(BASE["SS_NODE"])
CFG = Settings.load(BASE).bind(NODE, 11, mtu=1360)


class Configuration(TestCase):
    def test_mss_follows_tun_or_is_explicitly_disabled(self):
        self.assertEqual(CFG.mss_limit, 1320)
        self.assertEqual(Settings.load(BASE).bind(NODE, 11, mtu=1352).mss_limit, 1312)
        manual = Settings.load(dict(BASE, SS_MSS="off")).bind(NODE, 11, mtu=1352)
        self.assertIsNone(manual.mss_limit)
        self.assertNotIn("maxseg", rules.rules(manual)[1])
        self.assertNotEqual(rules.rules(CFG)[0], rules.rules(manual)[0])
        for bad in ("", "yes", "1312", "auto\nflush ruleset"):
            with self.subTest(bad=bad), self.assertRaisesRegex(Fault, "CONFIG_INVALID"):
                Settings.load(dict(BASE, SS_MSS=bad))

    def test_firewall_defaults_and_manual_management(self):
        self.assertEqual(Settings.load(BASE).firewall, "auto")
        self.assertEqual(Settings.load(dict(BASE, SS_FIREWALL="off")).bind(NODE, 11).firewall, "off")
        with self.assertRaisesRegex(Fault, "CONFIG_INVALID"):
            Settings.load(dict(BASE, SS_FIREWALL="maybe"))

    def test_deny_invalid_and_injection(self):
        cases = {"SS_INTERFACE": ["*", "x\ny", "wan/1", "lo", "x"*16, 'tun";#', "../x", "all", ""],
                 "SS_TARGET": ["::1", "0.0.0.0", "172.32.0.1", "10.7.0.1/32",
                               "10.65.20.1", "10.65.20.20", "10.7.0.1\nflush ruleset"],
                 "SS_NODE": ["10.0.0.1", "127.0.0.1/8", "10.65.20.0/24",
                             "10.65.20.255/24", "10.65.20.23/32", "::1/64"],
                 "SS_ALLOW": ["", "0.0.0.0/0", "10.65.20.23/24", "10.65.20.20/32",
                              "10.65.20.255", "10.65.20.23,", "not-an-ip", "10.1.0.0/16"],
                 "SS_MODE": ["host", "other"], "SS_TARGET_IS_NODE": ["1", "2", "true"]}
        for k, values in cases.items():
            for v in values:
                with self.subTest(k=k, v=v), self.assertRaises(Fault):
                    Settings.load({**BASE, k: v})

    def test_range_excludes_reserved(self):
        c = Settings.load(dict(BASE, SS_ALLOW="10.65.20.0/24,10.65.20.23"))
        for i in range(256):
            self.assertEqual(c.permits(IPv4Address(f"10.65.20.{i}")), i not in (0, 20, 255))

    def test_minimal_external_configuration(self):
        auto = Settings.load({"SS_INTERFACE": "tun0", "SS_ALLOW": "10.65.20.23"})
        self.assertIsNone(auto.node)
        self.assertEqual(str(auto.target), "10.7.0.1")
        with self.assertRaisesRegex(Fault, "IFACE_WAIT"):
            rules.rules(auto)
        self.assertEqual(auto.bind(NODE, 42).ifindex, 42)
        for env in ({}, {"SS_INTERFACE": "et0"}, {"SS_ALLOW": "10.1.0.1/32"}):
            with self.subTest(env=env), self.assertRaises(Fault):
                Settings.load(env)

    def test_reject_virtual_target(self):
        with self.assertRaisesRegex(Fault, "ROUTE_CONFLICT"):
            Settings.load(dict(BASE, SS_TARGET="10.65.20.1"))
        with self.assertRaisesRegex(Fault, "PHONE_DENIED"):
            Settings.load(dict(BASE, SS_ALLOW="10.7.1.0/24"))
        with self.assertRaisesRegex(Fault, "CONFIG_INVALID"):
            Settings.load(dict(BASE, SS_MODE="managed"))

    def test_phone_peer_and_wifi(self):
        phone = "10.65.20.23/24"
        ok = check_phone(CFG, phone, "10.7.0.1", "192.0.2.3/24", "192.0.2.1", [])
        self.assertTrue(ok["wifi_checked"])
        self.assertEqual(check_phone(CFG, phone, "10.7.0.1", None, None, [])["endpoint"], "predicted_match")
        self.assertEqual(check_phone(CFG, phone, None, None, None, [])["endpoint"], "check_on_device")
        for code, args in [
                ("ENDPOINT_MISMATCH", (phone, "10.65.20.23", None, None, [])),
                ("PHONE_DENIED", ("10.65.20.25/24", None, None, None, [])),
                ("WIFI_CONFLICT", (phone, None, "10.7.0.9/24", None, [])),
                ("WIFI_CONFLICT", (phone, None, None, "10.7.0.1", [])),
                ("ROUTE_CONFLICT", (phone, None, None, None, ["10.7.0.0/24"])),
                ("ROUTE_CONFLICT", ("10.65.20.23/8", None, None, None, []))]:
            with self.subTest(code=code), self.assertRaisesRegex(Fault, code):
                check_phone(CFG, *args)

    def test_displayed_peer_not_guessed(self):
        args = (CFG, "10.65.20.23/24", None, None, None, [])
        self.assertEqual(check_phone(*args, device_ip="10.7.0.1")["endpoint"], "provided_match")
        with self.assertRaisesRegex(Fault, "ENDPOINT_MISMATCH"):
            check_phone(*args, device_ip="10.65.20.23")


class DockerFirewall(TestCase):
    jump = "-P FORWARD DROP\n-A FORWARD -j DOCKER-USER"

    def test_unavailable_policy_and_missing_chain(self):
        with patch.object(network, "read_json", side_effect=Fault("POLICY_UNAVAILABLE", "read")), \
                self.assertRaisesRegex(Fault, "POLICY_UNAVAILABLE"):
            firewall.plan(CFG)
        with patch.object(network, "forward_policy", return_value="drop"), \
                patch.object(firewall, "read_json", return_value=None), \
                self.assertRaisesRegex(Fault, "FIREWALL_WAIT"):
            firewall.plan(CFG)

    def test_respect_terminal_verdict(self):
        for users, forward in [
                ("-A DOCKER-USER -j DROP", self.jump),
                ("-A DOCKER-USER -j RETURN\n-A DOCKER-USER -j RETURN", self.jump),
                ("", self.jump.replace("-P FORWARD DROP", "-P FORWARD DROP\n-A FORWARD -j DROP"))]:
            with self.subTest(users=users, forward=forward), \
                    patch.object(network, "forward_policy", return_value="drop"), \
                    patch.object(firewall, "read_json", return_value={"nftables": []}), \
                    patch.object(firewall, "execute", side_effect=[users, forward]), \
                    self.assertRaisesRegex(Fault, "FIREWALL_CONFLICT"):
                firewall.plan(CFG)

    def test_no_writes_without_docker_or_when_disabled(self):
        for mode, expected in [("auto", "not_required"), ("off", "disabled")]:
            cfg = Settings.load(dict(BASE, SS_FIREWALL=mode))
            with patch.object(network, "forward_policy", return_value="unknown"), \
                    patch.object(firewall, "read_json", return_value=None), \
                    patch.object(firewall, "execute") as run:
                report = {}
                firewall.inspect(cfg, report, check=True)
                self.assertEqual(report["firewall"]["state"], expected)
                self.assertEqual(firewall.reconcile(cfg), 0)
                run.assert_not_called()

    def test_cleanup_ignores_modified_and_lookalike_rules(self):
        with patch.object(network, "forward_policy", return_value="drop"), \
                patch.object(firewall, "read_json", return_value={"nftables": []}), \
                patch.object(firewall, "execute", side_effect=["", self.jump]):
            mine = firewall.plan(CFG).wanted[0]
        foreign = [mine.replace("-i etss0", "-i other"), mine.replace("ACCEPT", "DROP"),
                   mine.replace("10.7.0.1", "10.7.0.2"), "-m comment --comment sslb-fw-v1-0 -j ACCEPT"]
        lines = "\n".join("-A DOCKER-USER " + s for s in [*foreign, mine, mine])
        with patch.object(firewall, "read_json", return_value={"nftables": []}), \
                patch.object(firewall, "execute", side_effect=[lines, ""]) as run:
            firewall.plan(None).apply()
            self.assertIn("--noflush", run.call_args.args)
            self.assertEqual(run.call_args.kwargs["stdin"].splitlines(),
                             ["*filter"] + ["-D DOCKER-USER " + mine] * 2 + ["COMMIT"])


class Routing(TestCase):
    tun = {"ifname": "etss0", "ifindex": 11, "mtu": 1360, "flags": ["UP", "LOWER_UP"],
           "linkinfo": {"info_kind": "tun", "info_data": {"type": "tun"}}}
    addresses = [{"addr_info": [{"local": "10.65.20.20", "prefixlen": 24}]}]

    def test_tun_discovery(self):
        links = [{"ifname": "eth0"}, dict(self.tun, ifname="tap0",
                 linkinfo={"info_kind": "tun", "info_data": {"type": "tap"}}), self.tun]
        with patch.object(network, "read_json", side_effect=[links, self.addresses]):
            self.assertEqual(network.interfaces(), [
                {"interface": "etss0", "ipv4": [str(NODE)], "mtu": 1360, "up": True}])
        unbound = Settings.load(dict(BASE, SS_NODE=""))
        facts = {}
        with patch.object(network, "read_json", side_effect=[links, self.addresses]):
            self.assertEqual(network.bind_interface(unbound, facts), CFG)
        self.assertEqual(facts, {"node": str(NODE), "ifindex": 11, "tun_mtu": 1360,
                                 "tcp_mss_limit": 1320})

    def test_reject_wrong_unready_or_ambiguous_tun(self):
        for code, links, addrs in [
                ("IFACE_WAIT", [], []),
                ("NOT_TUN", [{"ifname": "etss0"}], []),
                ("IFACE_WAIT", [dict(self.tun, flags=["UP"])], []),
                ("IFACE_WAIT", [self.tun], []),
                ("IFACE_ADDRESS", [self.tun], self.addresses * 2),
                ("IFACE_ADDRESS", [self.tun], [{"addr_info": [{"local": "10.65.20.2", "prefixlen": 24}]}])]:
            with self.subTest(code=code), patch.object(network, "read_json", side_effect=[links, addrs]), \
                    self.assertRaisesRegex(Fault, code):
                network.bind_interface(CFG, {})

    def test_route_scope(self):
        regular = [{"dst": "default", "gateway": "192.0.2.1"},
                   {"dst": "10.65.20.0/24", "dev": "etss0"}]
        direct = {"dst": "10.7.0.1", "dev": "etss0"}
        with patch.object(network, "read_json", return_value=regular):
            self.assertFalse(network.local_routes(CFG))
        with patch.object(network, "read_json", return_value=regular + [direct]):
            self.assertTrue(network.local_routes(CFG))
        for row in ({"dst": "10.7.0.0/24", "dev": "eth0"}, {"dst": "default", "gateway": "10.7.0.1"},
                    {"dst": "10.65.20.0/24", "dev": "eth0"}, dict(direct, dev="eth0"),
                    dict(direct, dst="10.7.0.0/24"), dict(direct, gateway="192.0.2.1"),
                    dict(direct, type="local"), dict(direct, nexthops=[{"dev": "eth0"}])):
            with self.subTest(row=row), patch.object(network, "read_json", return_value=[row]), \
                    self.assertRaisesRegex(Fault, "ROUTE_CONFLICT"):
                network.local_routes(CFG)

    @patch.object(network, "sysctl", return_value=1)
    def test_check_return_route(self, _):
        for result in ([{"dev": "eth0"}], [{"dev": "etss0", "type": "local"}], [],
                       Fault("RETURN_ROUTE_FAILED", "failure")):
            with patch.object(network, "read_json", side_effect=[[], result]), \
                    self.assertRaisesRegex(Fault, "RETURN_ROUTE_FAILED"):
                network.inspect_network(CFG, {})
        with patch.object(network, "read_json", side_effect=[[], [{"dev": "etss0"}]]) as query:
            facts = {}
            network.inspect_network(CFG, facts, IPv4Address("10.65.20.24"))
            self.assertEqual(facts["return_device"], "etss0")
            self.assertEqual(query.call_args.args[-5:], ("10.65.20.24", "from", "10.7.0.1", "iif", "etss0"))

    def test_forwarding_required(self):
        with patch.object(network, "sysctl", return_value=0), self.assertRaisesRegex(Fault, "FORWARDING_OFF"):
            network.inspect_network(CFG, {})

    def test_policy_is_advisory(self):
        for result, expected in [(None, "unknown"), (Fault("POLICY_UNAVAILABLE", "read"), "unknown"),
                                 ({"nftables": [{"chain": {"hook": "forward", "policy": "drop"}}]}, "drop"),
                                 ({"nftables": [{"chain": {"hook": "input", "policy": "accept"}}]}, "unknown")]:
            with patch.object(network, "read_json", side_effect=[result]):
                self.assertEqual(network.forward_policy(), expected)

    def test_unavailable_interface_status(self):
        out = StringIO()
        with patch.object(network, "read_json", return_value=[]), patch.object(rules, "snapshot", return_value=None), \
                redirect_stdout(out):
            self.assertEqual(service.status(CFG), 1)
        report = json.loads(out.getvalue())
        self.assertFalse(report["ready"])
        self.assertEqual([e.split()[0] for e in report["errors"]], ["IFACE_WAIT", "NFT_MISSING"])


class Rules(TestCase):
    def test_continuous_tcp_activity_reports_only_per_window_deltas(self):
        monitor = service.Monitor()
        out = StringIO()
        with redirect_stdout(out):
            for now in range(0, 71, 5):
                n = now // 5
                counters = {k: {"packets": n, "bytes": 72 * n}
                            for k in ("matched", "forwarded", "returned", "tcp", "tcp_rst")}
                monitor.sample(rules.Snapshot(7, "", counters, True, ""), now)
        lines = [line for line in out.getvalue().splitlines() if "TCP_WINDOW" in line]
        self.assertEqual(len(lines), 2)
        for line in lines:
            self.assertIn("matched=7 forwarded=7 returned=7 tcp=7", line)
            self.assertIn("rst=7 mss_clamped=0", line)

    def test_bad_mtu_never_reaches_nft(self):
        for mtu in (0, 66, 65536, True, "1352", "1352; flush ruleset"):
            with self.subTest(mtu=mtu), self.assertRaisesRegex(Fault, "IFACE_WAIT"):
                CFG.bind(NODE, 11, mtu=mtu)

    def test_tcp_summary_is_bounded_and_does_not_log_clients(self):
        names = ("matched", "forwarded", "returned", "tcp", "tcp_syn", "tcp_synack",
                 "tcp_fin", "tcp_rst", "mss_clamped")
        counters = {k: {"packets": 0, "bytes": 0} for k in names}
        snap = rules.Snapshot(2, "", counters, True, "")
        monitor = service.Monitor()
        out = StringIO()
        with redirect_stdout(out):
            monitor.sample(snap, 0)
            for k, n in zip(names, (8, 8, 8, 8, 1, 1, 2, 0, 2)):
                counters[k]["packets"] = n
            for now in (5, 10, 15, 20):
                monitor.sample(snap, now)
        self.assertEqual(out.getvalue().count("TCP_WINDOW"), 1)
        self.assertIn("tcp=8 syn=1 synack=1 fin=2 rst=0 mss_clamped=2", out.getvalue())
        self.assertNotIn("10.", out.getvalue())

    def test_missing_interface_and_partial_table_report_both(self):
        snap = rules.Snapshot(7, rules.rules(CFG)[0], {}, False, "")
        out = StringIO()
        with patch.object(network, "read_json", return_value=[]), patch.object(rules, "snapshot", return_value=snap), \
                redirect_stdout(out):
            self.assertEqual(service.status(Settings.load(BASE)), 1)
        report = json.loads(out.getvalue())
        self.assertEqual([e.split()[0] for e in report["errors"]], ["IFACE_WAIT", "NFT_DRIFT"])

    def test_conflicting_rule_copy_is_not_adopted(self):
        table = {"table": {"name": rules.TABLE, "family": "ip", "handle": 7,
                           "comment": rules.rules(CFG)[0]}}
        duplicate = {"rule": {"chain": "reflect_in", "comment": "sslb:matched",
                              "expr": [{"counter": {"packets": 0, "bytes": 0}}]}}
        with self.assertRaisesRegex(Fault, "TABLE_CONFLICT"):
            rules.parse_table({"nftables": [table, duplicate, duplicate]})

    def test_scope_before_mangle_and_no_ports(self):
        owner, batch = rules.rules(CFG)
        self.assertTrue(owner.startswith(rules.OWNER))
        self.assertIn("priority -350", batch)
        self.assertIn('iifname "etss0" ip saddr @phones ip daddr 10.7.0.1 counter '
                      'ip daddr set ip saddr ip saddr set 10.7.0.1 notrack', batch)
        for token in ("flush", "dnat", "snat", "sport", "dport", "masquerade", "62078", "49152"):
            self.assertNotIn(token, batch)
        self.assertIn('iif 11 iifname "etss0"', batch)
        self.assertIn('oif 11 oifname "etss0"', batch)
        self.assertNotEqual(owner, rules.rules(CFG.bind(NODE, 12, mtu=1360))[0])
        self.assertNotEqual(owner, rules.rules(CFG.bind(NODE, 11, mtu=1352))[0])

    def test_protect_namesake_and_mixed_table(self):
        table = {"table": {"name": rules.TABLE, "family": "ip", "handle": 7}}
        with self.assertRaisesRegex(Fault, "TABLE_CONFLICT"):
            rules.parse_table({"nftables": [table]})
        table["table"]["comment"] = rules.rules(CFG)[0]
        with self.assertRaisesRegex(Fault, "TABLE_CONFLICT"):
            rules.parse_table({"nftables": [table, {"chain": {"name": "somebody_else"}}]})
        snap = rules.parse_table({"nftables": [table]})
        self.assertFalse(snap.complete)
        with patch.object(rules, "snapshot", return_value=snap), patch.object(rules, "execute") as run:
            with self.assertRaisesRegex(Fault, "TABLE_CONFLICT"):
                rules.cleanup(9)
            run.assert_not_called()
            rules.cleanup(7)
            run.assert_called_once_with("nft", "delete", "table", "ip", "handle", "7", code="CLEANUP_FAILED")

    def test_failure_never_deletes_separately(self):
        old = rules.Snapshot(12, rules.rules(CFG)[0], {}, False, "")
        with patch.object(rules, "execute", side_effect=Fault("NFT_CHECK_FAILED", "test")) as run:
            with self.assertRaises(Fault):
                rules.install(CFG, old)
            self.assertEqual(run.call_count, 1)
            self.assertIn("-c", run.call_args.args)
            self.assertTrue(run.call_args.kwargs["stdin"].startswith("delete table ip handle 12\ncreate table"))

    def test_idle_and_failed_egress(self):
        monitor = service.Monitor()
        snap = rules.Snapshot(1, "", {k: {"packets": 0} for k in rules.COUNTERS}, True, "")
        out = StringIO()
        with redirect_stdout(out):
            for now in (0, 59, 60, 62):
                monitor.sample(snap, now)
            snap.counters["matched"]["packets"] = 3
            monitor.sample(snap, 63)
            monitor.sample(snap, 64)
        self.assertEqual(out.getvalue().count("NO_HITS"), 1)
        self.assertEqual(out.getvalue().count("RETURN_GAP"), 1)
