"""Cross-check published node documentation against source constants."""

from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]


class ProtocolDocumentation(unittest.TestCase):
    def test_public_pool_routes(self):
        doc = (ROOT / "doc/mining-pool.md").read_text()
        overview = doc.split("Each node owns")[0]
        self.assertIn("-publicbind", overview)
        for route in ("jobs", "submit", "stats"):
            self.assertIn("/pool/" + route, overview)
