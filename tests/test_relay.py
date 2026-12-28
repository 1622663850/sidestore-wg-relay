"""Offline checks for the single-device WireGuard entrypoint."""
import io
import json
import os
import tempfile
from contextlib import redirect_stdout
from ipaddress import IPv4Address
from pathlib import Path
from unittest import TestCase, skipUnless
from unittest.mock import patch

import relay
from loopback.config import Fault


class RelayTests(TestCase):
    def test_endpoint_is_a_host_and_udp_port(self):
        self.assertEqual(relay.endpoint("relay.example.org", "51820"), "relay.example.org:51820")
        self.assertEqual(relay.endpoint("192.0.2.10", "65535"), "192.0.2.10:65535")
        for host in ("", "localhost", "a..b", "https://example.org", "example.org:80",
                     "example.org\n", "127.0.0.1", "0.0.0.0", "10.7.0.1", "10.233.91.2"):
            with self.subTest(host=host), self.assertRaises(Fault):
                relay.endpoint(host, "51820")
        for port in ("0", "65536", "1234/udp", "80\n", "-1", " 53"):
            with self.subTest(port=port), self.assertRaises(Fault):
                relay.endpoint("relay.example.org", port)

    def test_export_is_scoped_and_does_not_print_key_material(self):
        out = io.StringIO()
        with patch.object(relay, "write_new") as write, patch.object(relay.os.path, "lexists", return_value=False), \
                patch.object(relay, "keys", return_value=dict(phone="mock-client", server="mock-server")), \
                patch.object(relay, "public", return_value="mock-public"), \
                patch.dict(os.environ, {"WG_PORT": "51977"}), redirect_stdout(out):
            relay.export("relay.example.org")
            path, content = write.call_args.args
            self.assertEqual(path.name, "phone.conf")
            self.assertIn("Address = 10.233.91.2/32\n", content)
            self.assertIn("Endpoint = relay.example.org:51977\n", content)
            self.assertIn("AllowedIPs = 10.7.0.1/32\n", content)
            self.assertNotIn("0.0.0.0/0", content)
            self.assertNotIn("mock-server", content)
            self.assertNotIn("mock-", out.getvalue())
            with patch.object(relay.os.path, "lexists", return_value=True), \
                    patch.object(relay, "private_read", return_value=content):
                relay.export("relay.example.org")
                with self.assertRaisesRegex(Fault, "FILE_EXISTS"):
                    relay.export("changed.example.org")
            write.assert_called_once()

    @skipUnless(os.name == "posix", "private files require Linux ownership and unlink semantics")
    def test_private_file_is_exclusive_and_owner_only(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td, "phone.conf")
            relay.write_new(path, "test-only")
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            with self.assertRaises(FileExistsError):
                relay.write_new(path, "different")
            self.assertEqual(relay.private_read(path), "test-only")
            path.chmod(0o644)
            with self.assertRaisesRegex(Fault, "UNSAFE_FILE"):
                relay.private_read(path)

    def test_single_peer_scope_and_direct_path(self):
        link = dict(linkinfo={"info_kind": "wireguard"}, mtu=relay.MTU, flags=["UP"], ifindex=7)
        with patch.object(relay, "read_json", return_value=[link]):
            cfg = relay.binding()
            self.assertTrue(cfg.permits(IPv4Address("10.233.91.2")))
            for addr in ("10.233.91.1", "10.233.91.3", "10.7.0.1"):
                self.assertFalse(cfg.permits(IPv4Address(addr)))
            self.assertEqual((cfg.path, cfg.firewall, cfg.iface), ("direct", "off", "wg-ss"))
            _, batch = relay.rules.rules(cfg)
            self.assertIn("ip daddr 10.7.0.1 ip saddr @phones", batch)
            self.assertNotIn("hook forward", batch)
            link["mtu"] += 1
            with self.assertRaisesRegex(Fault, "WG_INTERFACE"):
                relay.binding()

    def test_ingress_guard_rejects_policy_or_structure_drift(self):
        chain = dict(dev=relay.DEV, policy="drop", hook="ingress", prio=310)
        entries = [{"chain": chain}]
        with patch.object(relay, "read_json", return_value={"nftables": entries}):
            relay.check_guard()
            for field, value in (("dev", "other"), ("policy", "accept"), ("prio", 299)):
                with patch.dict(chain, {field: value}), self.assertRaisesRegex(Fault, "GUARD_INVALID"):
                    relay.check_guard()
            entries.append({"rule": {}})
            with self.assertRaisesRegex(Fault, "GUARD_INVALID"):
                relay.check_guard()

    def test_status_only_exposes_counters_and_age(self):
        out = io.StringIO()
        with patch.object(relay, "verify") as verify, patch.object(relay.time, "time", return_value=1000), \
                patch.object(relay, "wg", side_effect=["mock-peer 0", "mock-peer 16 64",
                                                     "mock-peer 960", "mock-peer 96 120"]), redirect_stdout(out):
            verify.return_value.handle = 3
            verify.return_value.counters = {"matched": {"packets": 5, "bytes": 300}}
            relay.status()
            first = json.loads(out.getvalue())
            self.assertIsNone(first["last_handshake_seconds_ago"])
            self.assertEqual((first["wg_rx_bytes"], first["wg_tx_bytes"]), (16, 64))
            out.seek(0)
            out.truncate()
            relay.status()
            self.assertEqual(json.loads(out.getvalue())["last_handshake_seconds_ago"], 40)
            self.assertNotIn("mock-peer", out.getvalue())
