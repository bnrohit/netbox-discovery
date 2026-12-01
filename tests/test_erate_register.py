import importlib.util
import os
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from openpyxl import load_workbook
from erate_register import collect, build_workbook, closet_name, librenms_evidence

NOW = datetime(2026, 1, 2, 12, tzinfo=timezone.utc)
STAMP = NOW.isoformat()


def device(i, name, role="switch", rack="MDF", site="school-a", **kw):
    return dict(id=i, name=name, role=role, rack=rack, site=site,
                type="Demo hardware", serial=f"SER{i}", ip=f"192.0.2.{i}", **kw)


def proof(i, result="up", **kw):
    return dict(serial=f"SER{i}", observations=[dict(at=STAMP, source="monitor-a", result=result,
                                                     independence_group="a")], **kw)


class RegisterTests(unittest.TestCase):
    def fixture(self):
        rows = [
            device(1, "SW-MDF", custom_fields={"power_w": 100, "max_power_w": 200,
                   "power_source": "fixture meter and datasheet", "end_of_life": "2027-01-01"}),
            device(2, "SW-IDF10", rack="IDF 10"),
            device(3, "SW-IDF2", rack="IDF 2", custom_fields={"max_power_w": 50, "power_source": "fixture spec"}),
            device(4, "UPS-MDF", role="ups", custom_fields={"power_w": 1500, "max_power_w": 1500,
                   "ups_capacity_w": 1500, "power_source": "fixture nameplate"}),
            device(5, "AP1", role="access-point", rack=""),
            device(6, "PHONE", role="voice", rack=""),
            device(7, "rack shelf", role="switch"),
            device(8, "test-switch", site="test-site"),
            device(9, "offline"),
            device(10, "retired"),
            device(11, "no-proof"),
            device(12, "missing-rack", rack=""),
            device(13, "=malicious", role="switch", rack="MDF"),
        ]
        nb = SimpleNamespace(devices=rows, mac_owners={}, mode="snapshot",
                             sites=[{"slug": "school-a", "name": "Example School"}, {"slug": "test-site", "name": "Test"}])
        evidence = {str(i): proof(i) for i in (1, 2, 3, 4, 6, 7, 8, 12, 13)}
        evidence["9"] = proof(9, "down")
        evidence["10"] = proof(10, "down", disposition="removed", reason="fixture: verified removed")
        evidence["10"]["observations"].append(dict(at=STAMP, source="field check", result="down", independence_group="b"))
        cloud = [{"device_function": "AP", "serial_number": "SER5", "connected": True, "software_version": "1.2.3"}]
        return nb, evidence, cloud

    def test_population_quarantine_and_power(self):
        nb, evidence, cloud = self.fixture()
        with patch.dict(os.environ, {"REGISTER_EXCLUDED_SITES": "test-site"}, clear=True):
            groups = collect(nb, evidence, cloud, NOW, 24)
        self.assertEqual(sum(map(len, groups.values())), 13)
        self.assertEqual(len(groups["School"]), 5)
        self.assertEqual(len(groups["Access Points"]), 1)
        self.assertEqual(groups["Access Points"][0]["firmware"], "1.2.3")
        self.assertEqual(len(groups["Endpoints"]), 1)
        self.assertEqual(len(groups["Excluded"]), 2)
        self.assertEqual(len(groups["Removed"]), 1)
        self.assertEqual(len(groups["Not answering"]), 1)
        self.assertEqual(len(groups["Needs review"]), 2)
        ups = next(x for x in groups["School"] if x["ups"])
        self.assertIsNone(ups["max_power_w"])
        self.assertEqual(ups["ups_capacity_w"], 1500)
        self.assertIsNone(next(x for x in groups["School"] if x["id"] == 2)["max_power_w"])

    def test_removal_needs_independent_current_evidence(self):
        nb, evidence, cloud = self.fixture()
        evidence["10"]["observations"][1]["independence_group"] = "a"
        groups = collect(nb, evidence, cloud, NOW, 24)
        self.assertFalse(groups["Removed"])
        self.assertIn(10, [x["id"] for x in groups["Not answering"]])
        evidence["1"]["serial"] = "WRONG"
        groups = collect(nb, evidence, cloud, NOW, 24)
        self.assertIn(1, [x["id"] for x in groups["Needs review"]])

    def test_recorded_is_never_live_and_peer_not_closet(self):
        nb, evidence, cloud = self.fixture()
        groups = collect(nb, {}, [], NOW, 24, recorded=True)
        self.assertTrue(all(x["verification"] == "Recorded only" for x in groups["School"]))
        self.assertEqual(closet_name({"conn": {"peer": "PHONE-001"}}), "")

    def test_live_librenms_requires_serial_name_and_timestamp(self):
        nb, _, _ = self.fixture()
        row = dict(serial="SER1", sysName="SW-MDF", last_polled=STAMP, status=1, disabled=0)
        self.assertEqual(librenms_evidence([row], nb.devices, NOW, 24)["1"][0], "up")
        row["last_polled"] = "2020-01-01T00:00:00+00:00"
        self.assertEqual(librenms_evidence([row], nb.devices, NOW, 24), {})

    def test_saved_workbook_structure_and_count(self):
        nb, evidence, cloud = self.fixture()
        groups = collect(nb, evidence, cloud, NOW, 24)
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "register.xlsx"
            result = build_workbook(nb, groups, NOW, path)
            wb = load_workbook(path)
            self.assertEqual(result["devices"], 6)
            self.assertEqual(result["site_sheets"], 1)
            self.assertEqual(wb.sheetnames[:3], ["Summary", "MDF-IDF Overview", "SCHOOL-A"])
            self.assertNotIn("TEST-SITE", wb.sheetnames)
            school = wb["SCHOOL-A"]
            sections = [row[0].value for row in school.iter_rows() if str(row[0].value).startswith("Closet:")]
            self.assertEqual(sections, ["Closet: MDF", "Closet: IDF 2", "Closet: IDF 10"])
            self.assertEqual(sum(bool(row[15].value) for row in school.iter_rows(min_row=3)), 5)
            self.assertTrue(any(c.data_type == "f" and c.value.startswith("=SUM(") for row in school for c in row))
            self.assertFalse(any(c.data_type == "f" and c.value.startswith("==") for row in school for c in row))
            self.assertFalse(any(c.data_type == "f" and "malicious" in c.value for row in school for c in row))
            self.assertEqual(wb["Removed"]["Q3"].value, "fixture: verified removed")
            self.assertEqual(wb["End of Life"]["G3"].value, "MDF")
            self.assertEqual(wb["Access Points"]["K3"].value, "1.2.3")
            wb.close()


if __name__ == "__main__":
    unittest.main()
