import contextlib
import importlib.util
import io
import json
import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

spec = importlib.util.spec_from_file_location("field_write", Path(__file__).resolve().parents[1] / "webapp" / "nbwrite.py")
nbwrite = importlib.util.module_from_spec(spec)
spec.loader.exec_module(nbwrite)


class WriteGuardTests(unittest.TestCase):
    def invoke(self, args, nb):
        output = io.StringIO()
        with patch.object(sys, "argv", ["nbwrite.py"] + args), patch.object(nbwrite, "NetBox", return_value=nb) as ctor, contextlib.redirect_stdout(output):
            nbwrite.main()
        return json.loads(output.getvalue()), ctor

    def test_unknown_command_does_not_load_client(self):
        result, ctor = self.invoke(["delete", "SW1"], Mock())
        self.assertFalse(result["ok"])
        ctor.assert_not_called()

    def test_snapshot_blocks_location_write(self):
        nb = Mock(mode="snapshot")
        result, _ = self.invoke(["set-location", "SW1", "Room 1"], nb)
        self.assertFalse(result["ok"])
        nb._api_post.assert_not_called()
        nb._api_patch.assert_not_called()

    def test_ambiguous_room_does_not_write(self):
        nb = Mock(mode="api")
        nb._find_device_id.return_value = 1
        nb.device_site.return_value = "a"
        nb.site_id.return_value = 2
        nb._api_get_all.return_value = [{"id": 4}, {"id": 5}]
        result, _ = self.invoke(["set-location", "SW1", "Room 1"], nb)
        self.assertFalse(result["ok"])
        nb._api_post.assert_not_called()
        nb._api_patch.assert_not_called()

    def test_photo_count_is_read_only(self):
        nb = Mock(mode="api")
        nb._find_device_id.return_value = 1
        nb._api_get_all.return_value = []
        result, ctor = self.invoke(["photos", "SW1"], nb)
        self.assertTrue(result["ok"])
        ctor.assert_called_once_with(apply=False)
        nb._api_post.assert_not_called()
        nb._api_patch.assert_not_called()


if __name__ == "__main__":
    unittest.main()
