import sys, os
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.append(BASE_DIR)
import unittest
from src.core.device_identity import DeviceRegistry

class TestDeviceRegistry(unittest.TestCase):
    def test_onboard_get_revoke(self):
        reg = DeviceRegistry()
        d = reg.onboard_device("d1")
        self.assertIn("secret", d)
        self.assertEqual(reg.get_device("d1")["device_id"], "d1")
        self.assertTrue(reg.revoke_device("d1"))
        self.assertIsNone(reg.get_device("d1"))
    def test_secret_uniqueness(self):
        reg = DeviceRegistry()
        d1 = reg.onboard_device("cam1")
        d2 = reg.onboard_device("cam2")
        self.assertNotEqual(d1["secret"], d2["secret"])  # Har device ka secret alag hona chahiye

if __name__ == "__main__":
    unittest.main()
