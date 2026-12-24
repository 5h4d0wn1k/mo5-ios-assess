#!/usr/bin/env python3
"""Deterministic offline tests for MO5 — iOS plist security assessment."""

import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import firmware.ios_assess as mo5
from firmware.ios_assess import IOSAppAssessor, create_fixtures, FIXTURE_HARDENED_PLIST


class TestPlistParsing(unittest.TestCase):
    def test_parses_scalar_types(self):
        a = IOSAppAssessor(mo5.SAMPLE_PLIST)
        self.assertTrue(a.parse_plist())
        self.assertEqual(a.plist_data["CFBundleIdentifier"], "com.example.vulnerableapp")
        self.assertIs(a.plist_data["UIFileSharingEnabled"], True)
        self.assertEqual(a.plist_data["CFBundleVersion"], "1.0")

    def test_parses_nested_dict_and_array(self):
        a = IOSAppAssessor(mo5.SAMPLE_PLIST)
        a.parse_plist()
        ats = a.plist_data["NSAppTransportSecurity"]
        self.assertIs(ats["NSAllowsArbitraryLoads"], True)
        self.assertIs(ats["NSExceptionDomains"]["example.com"]["NSExceptionRequiresForwardSecrecy"], False)
        groups = a.plist_data["keychain-access-groups"]
        self.assertIn("*", groups)

    def test_invalid_plist_records_critical(self):
        a = IOSAppAssessor("<dict><key>k</dict")
        self.assertFalse(a.parse_plist())
        cats = {f["category"] for f in a.findings}
        self.assertIn("parse_error", cats)

    def test_empty_dict_default(self):
        a = IOSAppAssessor("<plist><dict/></plist>")
        self.assertTrue(a.parse_plist())
        self.assertEqual(a.plist_data, {})


class TestVulnerableFindings(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.a = IOSAppAssessor(mo5.SAMPLE_PLIST)
        cls.a.run()

    def test_ats_arbitrary_loads_critical(self):
        ats = [f for f in self.a.findings if f["category"] == "ats"]
        self.assertGreater(len(ats), 0)

    def test_ats_findings(self):
        ats = [f for f in self.a.findings if f["category"] == "ats"]
        self.assertTrue(any("ArbitraryLoads" in f["detail"] for f in ats))
        self.assertTrue(any("TLSv1.0" in f["detail"] for f in ats))

    def test_keychain_wildcard(self):
        kc = [f for f in self.a.findings if f["category"] == "keychain"]
        self.assertTrue(any("Wildcard" in f["detail"] for f in kc))

    def test_deprecated_uiwebview(self):
        dep = [f for f in self.a.findings if f["category"] == "deprecated"]
        self.assertTrue(any("UIWebView" in f["detail"] for f in dep))

    def test_data_protection_file_sharing(self):
        dp = [f for f in self.a.findings if f["category"] == "data_protection"]
        self.assertTrue(any("FileSharing" in f["detail"] for f in dp))

    def test_exemption_flag(self):
        enc = [f for f in self.a.findings if f["category"] == "encryption"]
        self.assertTrue(any("ITSAppUsesNonExemptEncryption" in f["detail"] for f in enc))

    def test_summary_jsonable(self):
        s = self.a.summary()
        json.dumps(s)
        self.assertEqual(s["bundle_id"], "com.example.vulnerableapp")


class TestHardenedPlist(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.a = IOSAppAssessor(FIXTURE_HARDENED_PLIST)
        cls.a.run()

    def test_no_ats_critical(self):
        for f in self.a.findings:
            self.assertNotEqual(f["category"], "ats")

    def test_no_wildcard_keychain(self):
        for f in self.a.findings:
            self.assertNotEqual(f["category"], "keychain")

    def test_no_uiwebview(self):
        for f in self.a.findings:
            self.assertNotEqual(f["category"], "deprecated")

    def test_few_findings(self):
        self.assertLess(len(self.a.findings), 5)


class TestVisitSecurityBypass(unittest.TestCase):
    def test_ats_webcontent_high(self):
        text = mo5.SAMPLE_PLIST.replace(
            "<key>NSExceptionDomains</key>",
            "<key>NSAllowsArbitraryLoadsInWebContent</key><true/><key>NSExceptionDomains</key>")
        a = IOSAppAssessor(text)
        a.run()
        ats = [f for f in a.findings if f["category"] == "ats"]
        self.assertTrue(any("WebContent" in f["detail"] for f in ats))


class TestFixturesAndDemo(unittest.TestCase):
    def test_fixture_factory(self):
        with tempfile.TemporaryDirectory() as tmp:
            created = create_fixtures(tmp)
            self.assertEqual(len(created), 2)
            self.assertTrue(os.path.exists(os.path.join(tmp, "vulnerable_Info.plist")))

    def test_demo_exits_zero_with_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            rc = mo5.run_demo(os.path.join(tmp, "reports"))
            self.assertEqual(rc, 0)
            report = os.path.join(tmp, "reports", "mo5_demo_report.json")
            self.assertTrue(os.path.exists(report))
            with open(report) as f:
                data = json.load(f)
            self.assertIn("vulnerable_Info.plist", data)
            self.assertIn("hardened_Info.plist", data)
            self.assertGreater(len(data["vulnerable_Info.plist"]["findings"]),
                               len(data["hardened_Info.plist"]["findings"]))


class TestBinaryAndUndecodablePlist(unittest.TestCase):
    def _run_cli(self, path, report_dir):
        import io
        from contextlib import redirect_stdout
        from unittest import mock
        buf = io.StringIO()
        with mock.patch("sys.argv", ["ios_assess.py", "-p", path, "--json",
                                     "--report-dir", report_dir]):
            with redirect_stdout(buf):
                rc = mo5.main()
        return rc, buf.getvalue()

    def test_binary_plist_is_assessed_via_cli(self):
        import plistlib
        data = {
            "CFBundleIdentifier": "com.example.binapp",
            "CFBundleShortVersionString": "1.0",
            "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True},
            "keychain-access-groups": ["*"],
        }
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "Info.plist")
            with open(path, "wb") as f:
                plistlib.dump(data, f, fmt=plistlib.FMT_BINARY)
            report_dir = os.path.join(tmp, "reports")
            rc, out = self._run_cli(path, report_dir)
            self.assertEqual(rc, 0)
            self.assertNotIn("Traceback", out)
            with open(os.path.join(report_dir, "mo5_report.json")) as f:
                report = json.load(f)
            self.assertEqual(report["bundle_id"], "com.example.binapp")
            self.assertTrue(any("ArbitraryLoads" in x["detail"] for x in report["findings"]))

    def test_binary_plist_class_direct(self):
        import plistlib
        raw = plistlib.dumps({"CFBundleIdentifier": "com.example.bin"}, fmt=plistlib.FMT_BINARY)
        a = IOSAppAssessor(plist_bytes=raw)
        self.assertTrue(a.parse_plist())
        self.assertEqual(a.plist_data["CFBundleIdentifier"], "com.example.bin")

    def test_binary_plist_utf16_string_matches_jailbreak_indicator(self):
        import plistlib
        raw = plistlib.dumps({"CFBundleDisplayName": "Cydia D\u00e9mo"}, fmt=plistlib.FMT_BINARY)
        a = IOSAppAssessor(plist_bytes=raw)
        self.assertTrue(a.parse_plist())
        a.check_jailbreak_detection_hints()
        self.assertFalse(any(f["category"] == "jailbreak" for f in a.findings))

    def test_plist_strings_handles_shared_and_cyclic_containers(self):
        shared = ["Cydia"]
        loop = {"name": "ok"}
        loop["self"] = loop
        node = {"a": shared, "b": shared, "loop": loop}
        self.assertEqual(
            list(mo5.IOSAppAssessor._plist_strings(node)),
            ["a", "Cydia", "b", "loop", "name", "ok", "self"],
        )

    def test_cyclic_binary_plist_does_not_crash_cli(self):
        def obj_ref(i):
            return bytes([i])
        key_id = b"\x5f\x10" + bytes([len(b"CFBundleIdentifier")]) + b"CFBundleIdentifier"
        key_loop = b"\x54" + b"Loop"
        value_id = b"\x5f\x10\x0f" + b"com.example.cyc"
        root = b"\xd2" + obj_ref(1) + obj_ref(2) + obj_ref(3) + obj_ref(4)
        cyc_array = b"\xa1" + obj_ref(4)
        objects = [root, key_id, key_loop, value_id, cyc_array]
        data = b"bplist00"
        offsets = []
        for obj in objects:
            offsets.append(len(data))
            data += obj
        offset_table_offset = len(data)
        assert max(offsets) < 256 and offset_table_offset < 256
        data += bytes(offsets)
        trailer = (b"\x00" * 6 + bytes([1, 1])
                   + len(objects).to_bytes(8, "big")
                   + (0).to_bytes(8, "big")
                   + offset_table_offset.to_bytes(8, "big"))
        raw = data + trailer
        import plistlib
        parsed = plistlib.loads(raw)
        self.assertIsInstance(parsed["Loop"][0], list)
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "Info.plist")
            with open(path, "wb") as f:
                f.write(raw)
            report_dir = os.path.join(tmp, "reports")
            rc, out = self._run_cli(path, report_dir)
            self.assertEqual(rc, 0)
            self.assertNotIn("Traceback", out)
            with open(os.path.join(report_dir, "mo5_report.json")) as f:
                report = json.load(f)
            self.assertEqual(report["bundle_id"], "com.example.cyc")

    def test_undecodable_plist_exits_2_without_traceback(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "Info.plist")
            with open(path, "wb") as f:
                f.write(b"\xff\xfe\x00\x01not a plist")
            rc, out = self._run_cli(path, os.path.join(tmp, "reports"))
            self.assertEqual(rc, 2)
            self.assertIn("Could not decode plist", out)
            self.assertNotIn("Traceback", out)

    def test_corrupt_binary_plist_records_parse_error(self):
        a = IOSAppAssessor(plist_bytes=b"bplist00\x00\x01garbage")
        self.assertFalse(a.parse_plist())
        self.assertTrue(any(f["category"] == "parse_error" for f in a.findings))


if __name__ == "__main__":
    unittest.main()