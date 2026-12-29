#!/usr/bin/env python3
"""Offline tests for scripts/opnsense.py (no firewall or network needed)."""

import importlib.util
import os
import stat
import tempfile
import time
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


class CredentialAndStorageTests(unittest.TestCase):
    def test_parse_key_file_key_secret_lines(self):
        key, secret = opnsense.parse_key_file("key=abc/def\nsecret=xyz+123\n")
        self.assertEqual((key, secret), ("abc/def", "xyz+123"))

    def test_parse_key_file_two_plain_lines(self):
        key, secret = opnsense.parse_key_file("abc\nxyz\n")
        self.assertEqual((key, secret), ("abc", "xyz"))

    def test_parse_key_file_rejects_incomplete(self):
        with self.assertRaises(ValueError):
            opnsense.parse_key_file("key=only\n")

    def test_write_config_atomic_mode_and_replaces_symlink_safely(self):
        with tempfile.TemporaryDirectory() as d:
            victim = os.path.join(d, "victim.txt")
            with open(victim, "w", encoding="utf-8") as fh:
                fh.write("unchanged")
            os.chmod(victim, 0o644)
            target = os.path.join(d, "config.json")
            os.symlink(victim, target)
            opnsense.write_config_atomic(
                target, {"url": "https://example", "key": "k", "secret": "s"}
            )
            with open(victim, "r", encoding="utf-8") as fh:
                self.assertEqual(fh.read(), "unchanged")
            self.assertFalse(os.path.islink(target))
            self.assertEqual(stat.S_IMODE(os.stat(target).st_mode), 0o600)
            self.assertEqual(sorted(os.listdir(d)), ["config.json", "victim.txt"])

    def test_legacy_tmp_is_removed_on_write(self):
        with tempfile.TemporaryDirectory() as d:
            target = os.path.join(d, "config.json")
            legacy = target + ".tmp"
            with open(legacy, "w", encoding="utf-8") as fh:
                fh.write('{"key":"old","secret":"old"}')
            os.chmod(legacy, 0o644)
            opnsense.write_config_atomic(
                target, {"url": "https://example", "key": "k", "secret": "s"}
            )
            self.assertFalse(os.path.exists(legacy))
            self.assertEqual(stat.S_IMODE(os.stat(target).st_mode), 0o600)

    def test_load_config_tightens_permissive_file_and_removes_legacy_tmp(self):
        with tempfile.TemporaryDirectory() as d:
            target = os.path.join(d, "config.json")
            legacy = target + ".tmp"
            with open(target, "w", encoding="utf-8") as fh:
                fh.write('{"url":"https://example","key":"k","secret":"s"}')
            os.chmod(target, 0o644)
            with open(legacy, "w", encoding="utf-8") as fh:
                fh.write("legacy secret")
            os.chmod(legacy, 0o644)
            old = os.environ.get("OPNSENSE_PLUGIN_CONFIG")
            os.environ["OPNSENSE_PLUGIN_CONFIG"] = target
            try:
                cfg, path = opnsense.load_config()
            finally:
                if old is None:
                    os.environ.pop("OPNSENSE_PLUGIN_CONFIG", None)
                else:
                    os.environ["OPNSENSE_PLUGIN_CONFIG"] = old
            self.assertIsNotNone(cfg)
            self.assertEqual(path, target)
            self.assertEqual(stat.S_IMODE(os.stat(target).st_mode), 0o600)
            self.assertFalse(os.path.exists(legacy))

    def test_legacy_symlink_target_is_never_modified(self):
        with tempfile.TemporaryDirectory() as d:
            target = os.path.join(d, "config.json")
            creds = os.path.join(d, "other.json")
            body = '{"url":"https://example","key":"k","secret":"s"}'
            with open(creds, "w", encoding="utf-8") as fh:
                fh.write(body)
            os.chmod(creds, 0o644)
            os.symlink(creds, target + ".tmp")
            opnsense.cleanup_legacy_temp(target)
            self.assertFalse(os.path.lexists(target + ".tmp"))
            with open(creds, "r", encoding="utf-8") as fh:
                self.assertEqual(fh.read(), body)

    def test_legacy_symlink_outside_config_dir_is_not_touched(self):
        with (
            tempfile.TemporaryDirectory() as cfgdir,
            tempfile.TemporaryDirectory() as other,
        ):
            target = os.path.join(cfgdir, "config.json")
            outside = os.path.join(other, "important.json")
            with open(outside, "w", encoding="utf-8") as fh:
                fh.write('{"key":"k","secret":"s"}')
            os.symlink(outside, target + ".tmp")
            opnsense.cleanup_legacy_temp(target)
            self.assertFalse(os.path.lexists(target + ".tmp"))
            self.assertTrue(os.path.exists(outside))

    def test_legacy_cleanup_skips_group_or_world_writable_dir(self):
        with tempfile.TemporaryDirectory() as d:
            os.chmod(d, 0o777)
            try:
                target = os.path.join(d, "config.json")
                legacy = target + ".tmp"
                with open(legacy, "w", encoding="utf-8") as fh:
                    fh.write("secret")
                os.chmod(legacy, 0o644)
                opnsense.cleanup_legacy_temp(target)
                self.assertTrue(os.path.exists(legacy))
            finally:
                os.chmod(d, 0o700)

    def test_legacy_symlink_to_other_file_leaves_target(self):
        with tempfile.TemporaryDirectory() as d:
            target = os.path.join(d, "config.json")
            notes = os.path.join(d, "notes.txt")
            with open(notes, "w", encoding="utf-8") as fh:
                fh.write("keep me")
            os.symlink(notes, target + ".tmp")
            opnsense.cleanup_legacy_temp(target)
            self.assertFalse(os.path.lexists(target + ".tmp"))
            with open(notes, "r", encoding="utf-8") as fh:
                self.assertEqual(fh.read(), "keep me")

    def test_load_config_rejects_symlinked_config(self):
        with tempfile.TemporaryDirectory() as d:
            real = os.path.join(d, "real.json")
            with open(real, "w", encoding="utf-8") as fh:
                fh.write('{"url":"https://example","key":"k","secret":"s"}')
            target = os.path.join(d, "config.json")
            os.symlink(real, target)
            old = os.environ.get("OPNSENSE_PLUGIN_CONFIG")
            os.environ["OPNSENSE_PLUGIN_CONFIG"] = target
            try:
                cfg, _ = opnsense.load_config()
            finally:
                if old is None:
                    os.environ.pop("OPNSENSE_PLUGIN_CONFIG", None)
                else:
                    os.environ["OPNSENSE_PLUGIN_CONFIG"] = old
            self.assertIsNone(cfg)

    def test_api_get_honours_expired_deadline(self):
        cfg = {
            "url": "https://192.0.2.1",
            "pinned_sha256": "0" * 64,
            "key": "k",
            "secret": "s",
        }
        with self.assertRaises(TimeoutError):
            opnsense.api_get(cfg, "/api/test", timeout=1, deadline=time.monotonic() - 1)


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

    def test_parse_firmware_version_and_latest(self):
        obj = {"product": {"product_version": "26.7.9_1", "product_latest": "26.7.10"}}
        self.assertEqual(
            opnsense.parse_firmware(obj),
            {"version": "26.7.9_1", "latest": "26.7.10"},
        )
        self.assertEqual(opnsense.parse_firmware(None), {"version": "", "latest": ""})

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
