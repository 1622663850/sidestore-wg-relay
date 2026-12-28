"""TUN ingress reflection is an explicit alternative to routed forwarding."""
from contextlib import redirect_stdout
from io import StringIO
from ipaddress import IPv4Address, IPv4Interface
import json
from unittest import TestCase
from unittest.mock import patch

from loopback import firewall, network, rules, service
from loopback.config import Fault, Settings

ENV = dict(SS_INTERFACE="tun0", SS_ALLOW="10.65.20.0/24", SS_PATH="direct")
NODE = IPv4Interface("10.65.20.3/24")


def bound(**kwargs):
    return Settings.load(dict(ENV, **kwargs)).bind(NODE, 80, mtu=1352)


class Direct(TestCase):
    def test_explicit_only(self):
        self.assertEqual(Settings.load(dict(SS_INTERFACE="tun0", SS_ALLOW=ENV["SS_ALLOW"])).path,
                         "forward")
        for v in ("", "auto", "tun0", "direct\n", "forward; flush"):
            with self.assertRaisesRegex(Fault, "SS_PATH"):
                bound(SS_PATH=v)

    def test_exact_swap_in_device_hook(self):
        cfg = bound()
        self.assertIsNone(cfg.mss_limit)
        self.assertEqual(cfg.path, "direct")
        self.assertFalse(cfg.permits(NODE.ip))
        self.assertTrue(cfg.permits(IPv4Address("10.65.20.23")))
        owner, batch = rules.rules(cfg)
        self.assertIn("create table netdev ss_et_loopback", batch)
        self.assertIn('hook ingress device "tun0"', batch)
        self.assertIn('hook egress device "tun0"', batch)
        self.assertIn('iif 80 iifname "tun0"', batch)
        self.assertIn('oif 80 oifname "tun0"', batch)
        self.assertIn('ip daddr 10.7.0.1 ip saddr @phones', batch)
        self.assertIn('ip daddr 10.7.0.1 counter drop', batch)
        self.assertIn('@nh,128,32 set @nh,96,32 @nh,96,32 set 0x0a070001', batch)
        self.assertIn('ip frag-off & 0x1fff == 0 tcp flags', batch)
        self.assertIn('set 0x0a0a0b0c', rules.rules(bound(SS_TARGET="10.10.11.12"))[1])
        self.assertIn('fwd to meta iif', batch)
        for forbidden in ("hook forward", "postrouting", "notrack", "ttl set", "maxseg", "sport",
                          "dport", "49152", "mark set", "dnat", "snat", "flush"):
            self.assertNotIn(forbidden, batch)
        self.assertNotEqual(owner, rules.rules(bound(SS_PATH="forward"))[0])
        self.assertNotEqual(owner, rules.rules(cfg.bind(NODE, 81, mtu=1352))[0])
        self.assertEqual(owner, rules.rules(bound(SS_MSS="off"))[0])

    def test_no_route_or_forwarding_needed_but_keep_scope_and_conflict_checks(self):
        facts = {}
        with patch.object(network, "sysctl", return_value=0), patch.object(
                network, "read_json", return_value=[]) as query:
            network.inspect_network(bound(), facts)
            self.assertEqual(facts["return_device"], "tun0")
            self.assertEqual(query.call_count, 1)
            self.assertIn("show", query.call_args.args)
            with self.assertRaisesRegex(Fault, "PHONE_DENIED"):
                network.inspect_network(bound(), {}, NODE.ip)
            query.return_value = [{"dst": "10.7.0.0/24", "dev": "wlan0"}]
            with self.assertRaisesRegex(Fault, "ROUTE_CONFLICT"):
                network.inspect_network(bound(), {})

    def test_direct_never_grants_forwarding(self):
        facts = {}
        with patch.object(network, "forward_policy", return_value="drop"), \
                patch.object(firewall, "read_json", return_value=None), \
                patch.object(firewall, "execute") as execute:
            firewall.inspect(bound(), facts)
            self.assertEqual(firewall.reconcile(bound()), 0)
            self.assertEqual(facts["firewall"]["state"], "not_used")
            execute.assert_not_called()

    def test_strict_preflight_fails_without_partial_switch(self):
        old = rules.Snapshot(12, rules.rules(bound(SS_PATH="forward"))[0], {}, False, "")
        with patch.object(rules, "execute", side_effect=Fault("NFT_CHECK_FAILED", "test")) as run:
            with self.assertRaisesRegex(Fault, "DIRECT_UNAVAILABLE"):
                rules.install(bound(), old)
            self.assertEqual(run.call_count, 1)
            self.assertIn("-c", run.call_args.args)
            self.assertIn("delete table ip handle 12\ncreate table netdev", run.call_args.kwargs["stdin"])

    def test_ambiguous_ownership_stops_without_write(self):
        data = {"nftables": [{"table": {"family": f, "name": rules.TABLE}} for f in ("ip", "netdev")]}
        with patch.object(rules, "read_json", return_value=data), patch.object(rules, "execute") as execute:
            with self.assertRaisesRegex(Fault, "TABLE_CONFLICT"):
                rules.cleanup()
            execute.assert_not_called()

    def test_egress_is_not_postrouting_or_end_to_end(self):
        cfg = bound()
        counters = {k: {"packets": 1, "bytes": 60} for k in rules.COUNTERS}
        snap = rules.Snapshot(7, rules.rules(cfg)[0], counters, True, "", family="netdev", device="tun0")
        out = StringIO()
        with patch.object(network, "bind_interface", return_value=cfg), \
                patch.object(network, "inspect_network"), patch.object(firewall, "inspect"), \
                patch.object(rules, "snapshot", return_value=snap), redirect_stdout(out):
            self.assertEqual(service.status(cfg), 0)
        report = json.loads(out.getvalue())
        self.assertEqual(report["path"], "direct")
        self.assertEqual(report["traffic"], "TUN_EGRESS")
        self.assertEqual(report["table_family"], "netdev")

    def test_both_netdev_hooks_must_bind_the_verified_device(self):
        cfg = bound()
        header = {"table": dict(name=rules.TABLE, family="netdev", handle=71, comment=rules.rules(cfg)[0])}
        chains = [{"chain": dict(name=name, hook=hook, prio=prio, dev="tun0")}
                  for name, (hook, prio) in rules.DIRECT_HOOKS.items()]
        locations = {"matched": "reflect_in", "denied": "reflect_in", "returned": "reflect_out"}
        entries = [{"rule": dict(chain=locations.get(name, "reflect_same"), comment="sslb:" + name,
                                 expr=[{"counter": dict(packets=0, bytes=0)}])}
                   for name in rules.DIRECT_COUNTERS]
        msg = {"nftables": [header, {"set": dict(name="phones", elem=["10.65.20.23"])},
                            *chains, *entries]}
        self.assertTrue(rules.parse_table(msg).matches(cfg))
        chains[-1]["chain"]["dev"] = "other0"
        self.assertFalse(rules.parse_table(msg).matches(cfg))
        chains[0]["chain"]["dev"] = "other0"
        self.assertFalse(rules.parse_table(msg).matches(cfg))

    def test_direct_gap_points_to_device_not_router_settings(self):
        counters = {k: {"packets": 0, "bytes": 0} for k in rules.DIRECT_COUNTERS}
        counters["matched"]["packets"] = 2
        out = StringIO()
        with redirect_stdout(out):
            service.Monitor().sample(rules.Snapshot(7, "", counters, True, "", family="netdev"), 30)
        self.assertIn("RETURN_GAP", out.getvalue())
        self.assertIn("egress", out.getvalue())
        self.assertNotIn("rp_filter", out.getvalue())
