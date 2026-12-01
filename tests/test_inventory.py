"""Offline Flask smoke tests using synthetic records, never live services."""
import importlib.util
import time
import unittest
from pathlib import Path
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location("discovery_web", Path(__file__).resolve().parents[1] / "webapp" / "app.py")
web = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(web)


class InventorySmokeTests(unittest.TestCase):
    def setUp(self):
        web.app.config.update(TESTING=True)
        self.client = web.app.test_client()
        self.state = {
            "mode": "snapshot", "generated_at": "2026-01-01 00:00:00",
            "devices": [
                {"id": i, "name": f"switch-{i:03}", "site": "alpha", "role": "switch",
                 "type": "Demo switch", "serial": f"S{i:03}", "ip": f"192.0.2.{i}",
                 "macs": [], "conn": None}
                for i in range(1, 102)
            ] + [{"id": 102, "name": "<script>alert(1)</script>", "site": "beta",
                  "role": "camera", "type": "Demo camera", "macs": ["00:11:22:33:44:55"],
                  "conn": {"peer": "switch-001", "peer_port": "Gi1/0/18"}}]
        }

    def sign_in(self):
        users = {"test": {"role": "operator", "sv": 1, "disabled": False, "must_change": False}}
        mocked = patch.object(web, "load_users", return_value=users)
        mocked.start()
        self.addCleanup(mocked.stop)
        with self.client.session_transaction() as session:
            session.update(user="test", sv=1, seen=time.time())

    def test_inventory_requires_login(self):
        self.assertEqual(self.client.get("/inventory").status_code, 302)

    def test_inventory_filters_and_escapes(self):
        self.sign_in()
        with patch.object(web, "get_state", return_value=self.state):
            response = self.client.get("/inventory", query_string={"q": "Gi1/0/18", "site": "beta"})
        self.assertEqual(response.status_code, 200)
        html = response.get_data(as_text=True)
        self.assertIn("Gi1/0/18", html)
        self.assertIn("&lt;script&gt;", html)
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertNotIn("switch-101", html)

    def test_inventory_paginates(self):
        self.sign_in()
        with patch.object(web, "get_state", return_value=self.state):
            response = self.client.get("/inventory", query_string={"role": "switch", "page": 2})
        self.assertEqual(response.status_code, 200)
        html = response.get_data(as_text=True)
        self.assertIn("Page 2 of 2", html)
        self.assertIn("switch-101", html)
        self.assertNotIn("switch-001", html)

    def test_unavailable_source_is_explicit(self):
        self.sign_in()
        with patch.object(web, "get_state", return_value=None):
            response = self.client.get("/inventory")
        self.assertEqual(response.status_code, 200)
        self.assertIn("Inventory source unavailable", response.get_data(as_text=True))


if __name__ == "__main__":
    unittest.main()
