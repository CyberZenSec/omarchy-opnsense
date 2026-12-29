#!/usr/bin/env python3
"""Offline tests for scripts/opnsense.py (no firewall or network needed)."""

import importlib.util
import os
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "..", "scripts", "opnsense.py")

spec = importlib.util.spec_from_file_location("opnsense", SCRIPT)
opnsense = importlib.util.module_from_spec(spec)
spec.loader.exec_module(opnsense)


class UrlValidationTests(unittest.TestCase):
    def test_accepts_https_and_strips_trailing_slash(self):
        self.assertEqual(
            opnsense.clean_url("https://192.168.50.1/"), "https://192.168.50.1"
        )
        self.assertEqual(
            opnsense.clean_url("https://fw.example:8443"), "https://fw.example:8443"
        )

    def test_rejects_http_credentials_query_and_fragment(self):
        for bad in (
            "http://192.168.50.1",
            "https://user:pass@192.168.50.1",
            "https://192.168.50.1/?x=1",
            "https://192.168.50.1/#frag",
            "",
        ):
            with self.assertRaises(ValueError, msg=bad):
                opnsense.clean_url(bad)


class ParserTests(unittest.TestCase):
    def test_parse_activity_extracts_uptime_and_cpu(self):
        obj = {
            "headers": [
                "last pid: 1; load averages: 0.1 0.2 0.3 up 43+10:09:12 11:27:10",
                "CPU:  1.0% user,  0.0% nice,  0.5% system,  0.0% interrupt, 98.5% idle",
            ]
        }
        out = opnsense.parse_activity(obj)
        self.assertEqual(out["uptime"], "43+10:09:12")
        self.assertAlmostEqual(out["cpu_pct"], 1.5, places=1)

    def test_parse_resources_memory_percent(self):
        obj = {"memory": {"total": "1000", "used": "480"}}
        self.assertEqual(opnsense.parse_resources(obj)["mem_pct"], 48.0)

    def test_parse_interfaces_counts_and_wan_ip(self):
        obj = {
            "rows": [
                {
                    "identifier": "wan",
                    "description": "WAN",
                    "status": "up",
                    "ipv4": [{"ipaddr": "203.0.113.7/24"}],
                },
                {
                    "identifier": "lan",
                    "description": "LAN",
                    "status": "up",
                    "ipv4": [{"ipaddr": "10.0.0.1/24"}],
                },
                {
                    "identifier": "opt1",
                    "description": "OPT1",
                    "status": "no carrier",
                    "ipv4": [],
                },
            ]
        }
        up, total, wan_ip = opnsense.parse_interfaces(obj)
        self.assertEqual((up, total, wan_ip), (2, 3, "203.0.113.7"))

    def test_parse_gateways_maps_status_translated(self):
        obj = {
            "items": [
                {
                    "name": "WAN_DHCP",
                    "status": "none",
                    "status_translated": "Online",
                    "delay": "12.4 ms",
                    "loss": "0.0 %",
                }
            ]
        }
        out = opnsense.parse_gateways(obj)
        self.assertEqual(out[0]["status"], "online")
        self.assertEqual(out[0]["delay"], "12.4 ms")

    def test_parse_gateways_keeps_down(self):
        out = opnsense.parse_gateways(
            {"items": [{"name": "WAN", "status": "down", "delay": "~", "loss": "~"}]}
        )
        self.assertEqual(out[0]["status"], "down")

    def test_parse_wan_stats_picks_wan_address(self):
        obj = {
            "statistics": {
                "[LAN] (igc1) / 192.168.3.1": {
                    "address": "192.168.3.1",
                    "received-bytes": 5,
                    "sent-bytes": 6,
                },
                "[WAN] (igc0) / 203.0.113.7": {
                    "address": "203.0.113.7",
                    "received-bytes": 1000,
                    "sent-bytes": 2000,
                },
            }
        }
        st = opnsense.parse_wan_stats(obj, "203.0.113.7")
        self.assertEqual(st, {"rx": 1000, "tx": 2000})

    def test_parse_pf_states(self):
        self.assertEqual(
            opnsense.parse_pf_states({"current": "755", "limit": "798800"}),
            {"current": 755, "limit": 798800},
        )
        self.assertEqual(
            opnsense.parse_pf_states(None), {"current": None, "limit": None}
        )

    def test_parse_log_handles_list_and_sanitizes_markup(self):
        obj = [
            {
                "action": "block",
                "interface": "igc0",
                "src": "<img src=x>",
                "dst": "1.2.3.4",
                "dstport": "443",
                "label": "<script>alert(1)</script>",
            }
        ]
        lines = opnsense.parse_log(obj)
        self.assertEqual(len(lines), 1)
        self.assertNotIn("<", lines[0]["src"])
        self.assertNotIn("<", lines[0]["label"])
        self.assertEqual(lines[0]["port"], "443")

    def test_sanitize_text_bounds_length(self):
        self.assertEqual(opnsense.sanitize_text("a" * 200, 10), "a" * 10)
        self.assertEqual(opnsense.sanitize_text("a<b>c\nd", 10), "abcd")


if __name__ == "__main__":
    unittest.main()
