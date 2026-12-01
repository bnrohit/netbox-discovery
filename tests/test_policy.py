import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from discovery_policy import camera_exclusion, endpoint_ip, mapped_site, site_networks, snapshot_report, require_fresh_snapshot, vlan
from librenms_common import SiteResolver
from discover_xiq import list_devices, candidates


class PolicyTests(unittest.TestCase):
    def test_cidr_precedence_and_exclusions(self):
        with patch.dict(os.environ, {"CAMERA_CIDRS": "192.168.40.0/24",
                                      "NON_CAMERA_PREFIXES": "192.168.40.64/26",
                                      "ENDPOINT_GATEWAY_CIDRS": "192.168.40.1/32"}, clear=True):
            self.assertTrue(endpoint_ip("192.168.40.10", "camera"))
            self.assertFalse(endpoint_ip("10.2.16.10", "camera"))
            self.assertEqual(camera_exclusion("192.168.40.10"), "")
            self.assertIn("excluded", camera_exclusion("192.168.40.65"))
            self.assertIn("gateway", camera_exclusion("192.168.40.1"))
            self.assertIn("outside", camera_exclusion("192.168.41.10"))

    def test_legacy_camera_and_speaker(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertTrue(endpoint_ip("10.2.16.22", "camera"))
            self.assertTrue(endpoint_ip("10.2.18.22", "speaker"))
            self.assertFalse(endpoint_ip("172.18.1.2", "speaker"))

    def test_vlan_validation(self):
        with patch.dict(os.environ, {"CAMERA_VLAN": "406"}):
            self.assertEqual(vlan("CAMERA_VLAN", 16), 406)
        with patch.dict(os.environ, {"CAMERA_VLAN": "4095"}):
            with self.assertRaises(ValueError):
                vlan("CAMERA_VLAN", 16)

    def test_longest_prefix_and_conflict(self):
        with patch.dict(os.environ, {"SITE_CIDR_MAP": '{"172.16.0.0/16":"a","172.16.5.0/24":"b"}'}, clear=True):
            mapping = site_networks({"a", "b"})
            self.assertEqual(mapped_site("172.16.5.20", mapping), "b")
            self.assertEqual(mapped_site("172.16.6.20", mapping), "a")
            nb = Mock()
            nb.site_slugs.return_value = ["a", "b"]
            nb.devices = []
            nb.device_site.return_value = "a"
            self.assertEqual(SiteResolver(nb).resolve("SW1", "172.16.5.20"), "")
            self.assertEqual(SiteResolver(nb).from_ip("10.2.16.1"), "")

    def test_unknown_site_mapping_is_rejected(self):
        with patch.dict(os.environ, {"SITE_CIDR_MAP": '{"192.168.1.0/24":"wrong"}'}):
            with self.assertRaises(ValueError):
                site_networks({"right"})

    def test_snapshot_fresh_stale_missing_and_future(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, {"SNAPSHOT_MAX_AGE_HOURS": "1"}):
            now = 100000
            for name, stamp in (("fresh", now - 60), ("stale", now - 7200), ("future", now + 7200)):
                p = Path(directory) / name
                p.touch()
                os.utime(p, (stamp, stamp))
            report = snapshot_report(directory, ("fresh", "stale", "missing", "future"), now)
            self.assertEqual([v["status"] for v in report.values()], ["fresh", "stale", "missing", "future timestamp"])
            with self.assertRaisesRegex(ValueError, "Apply blocked"):
                require_fresh_snapshot(Mock(mode="snapshot", snapdir=directory), ("missing",))
            require_fresh_snapshot(Mock(mode="api"), ("missing",))


class XIQTests(unittest.TestCase):
    def response(self, page, count, rows):
        r = Mock(status_code=200)
        r.json.return_value = {"page": page, "total_pages": 2, "total_count": count, "data": rows}
        return r

    def test_pagination_and_no_redirect(self):
        session = Mock()
        session.get.side_effect = [self.response(1, 2, [{"id": 1}]), self.response(2, 2, [{"id": 2}])]
        self.assertEqual(len(list_devices("fixture", session)), 2)
        self.assertFalse(session.get.call_args.kwargs["allow_redirects"])

    def test_duplicate_page_fails_closed(self):
        session = Mock()
        session.get.side_effect = [self.response(1, 2, [{"id": 1}]), self.response(2, 2, [{"id": 1}])]
        with self.assertRaisesRegex(ValueError, "repeated"):
            list_devices("fixture", session)

    def test_rate_limit_retries(self):
        session = Mock()
        limited = Mock(status_code=429, headers={"Retry-After": "2"})
        session.get.side_effect = [limited, self.response(1, 2, [{"id": 1}]), self.response(2, 2, [{"id": 2}])]
        sleep = Mock()
        self.assertEqual(len(list_devices("fixture", session, sleep)), 2)
        sleep.assert_called_once_with(2)

    def test_ap_candidate_no_invented_cable_or_mask(self):
        resolver = Mock()
        resolver.resolve.return_value = "a"
        row = {"device_function": "AP", "id": 1, "hostname": "AP-1", "serial_number": "SER1", "mac_address": "00:11:22:33:44:55",
               "product_type": "AP_230", "connected": True, "ip_address": "192.0.2.8"}
        cand, reason = list(candidates([row], resolver))[0]
        self.assertEqual(reason, "")
        self.assertEqual(cand["ip"], "")
        self.assertNotIn("cable", cand)
        self.assertEqual(cand["type_model"], "AP-230")
        row["subnet_mask"] = "255.255.255.0"
        self.assertEqual(list(candidates([row], resolver))[0][0]["ip_prefix_len"], 24)
        self.assertTrue(all(reason for _, reason in candidates([row, row], resolver)))


if __name__ == "__main__":
    unittest.main()
