import logging
import unittest
from unittest.mock import Mock

from librenms_common import LibreNMS, SiteResolver
from netbox_common import NetBox, NetBoxError


MAC = "00:11:22:33:44:55"


class EvidenceTests(unittest.TestCase):
    def make_ln(self):
        ln = LibreNMS.__new__(LibreNMS)
        ln.devices = {1: {"sysname": "SW1"}, 2: {"sysname": "SW2"}}
        ln.ports = {10: {"ifname": "Gi1/0/1"}, 20: {"ifname": "Gi1/0/2"}}
        ln.links = []
        ln.arp = {}
        ln.arp_rows = [
            {"mac": MAC, "ip": "10.1.2.3", "device_id": 1},
            {"mac": MAC, "ip": "10.1.2.4", "device_id": 2},
        ]
        ln.fdb = [
            {"mac": MAC, "device_id": 1, "port_id": 10, "vlan": 16},
            {"mac": MAC, "device_id": 1, "port_id": 10, "vlan": 16},
        ]
        ln._build_indexes()
        return ln

    def test_duplicate_rows_do_not_create_false_tie(self):
        ln = self.make_ln()
        self.assertEqual(ln.edge_port(MAC, 16)[0], ("SW1", "Gi1/0/1", 1, 10))
        self.assertEqual(len(ln.fdb_sightings(MAC, 16)), 2)
        self.assertEqual(ln.fdb_sightings(MAC, 18), [])

    def test_conflicting_arp_is_not_guessed(self):
        ln = self.make_ln()
        self.assertEqual(ln.ip_for_mac(MAC), "")
        self.assertEqual(ln.arp_reporter_name(MAC), "")

    def test_real_edge_tie_stays_unresolved(self):
        ln = self.make_ln()
        ln.fdb.append({"mac": MAC, "device_id": 2, "port_id": 20, "vlan": 16})
        ln._build_indexes()
        self.assertIsNone(ln.edge_port(MAC, 16)[0])

    def test_missing_port_metadata_is_not_proven(self):
        ln = self.make_ln()
        ln.ports.clear()
        self.assertIsNone(ln.edge_port(MAC, 16)[0])

    def test_site_conflict_is_unresolved(self):
        nb = Mock()
        nb.site_slugs.return_value = ["a", "b"]
        nb.device_site.return_value = "a"
        nb.devices = [{"name": str(i), "site": "b", "ip": f"10.2.16.{i}"} for i in range(1, 4)]
        resolver = SiteResolver(nb)
        self.assertEqual(resolver.resolve("SW1", "10.2.16.8"), "")


class NetBoxTests(unittest.TestCase):
    def make_nb(self):
        nb = NetBox.__new__(NetBox)
        nb.log = logging.getLogger("test")
        nb.devices = [
            {"name": "A", "serial": "123", "site": "a", "ip": "10.1.1.1/24"},
            {"name": "B", "serial": "456", "site": "b", "ip": "10.2.1.1/24"},
        ]
        nb.by_mac, nb.mac_owners, nb.by_name, nb.by_serial, nb.by_ip = {}, {}, {}, {}, {}
        nb._record_mac(MAC, "B")
        nb._index_devices()
        nb.url = "https://netbox.example.com"
        nb.session = Mock()
        nb.apply = False
        nb.mode = "api"
        return nb

    def test_identity_conflicts_do_not_resolve_to_one_device(self):
        nb = self.make_nb()
        self.assertEqual(nb.find_existing(serial="123"), "A")
        self.assertIn("conflict", nb.find_existing(serial="123", mac=MAC))
        nb._record_mac(MAC, "A")
        nb._index_devices()
        self.assertIn("ambiguous", nb.find_existing(mac=MAC))

    def test_read_only_client_cannot_write(self):
        nb = self.make_nb()
        with self.assertRaises(NetBoxError):
            nb._api_post("/dcim/devices/", {})
        with self.assertRaises(NetBoxError):
            nb._api_patch("/dcim/devices/1/", {})
        nb.session.post.assert_not_called()
        nb.session.patch.assert_not_called()

    def test_cross_origin_pagination_is_blocked(self):
        nb = self.make_nb()
        response = Mock(status_code=200)
        response.json.return_value = {"results": [], "next": "https://other.example/api/devices/"}
        nb.session.get.return_value = response
        with self.assertRaisesRegex(NetBoxError, "cross-origin"):
            nb._api_get_all("/dcim/devices/")
        self.assertEqual(nb.session.get.call_count, 1)


if __name__ == "__main__":
    unittest.main()
