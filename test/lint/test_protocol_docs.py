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

    def test_signature_price(self):
        prices = (ROOT / "src/lotus_v2/vm_cost.inc").read_text()
        price = prices.split("APPROVED_SIG_BIP340 = ")[1].split(";")[0]
        budget = (ROOT / "src/consensus/consensus.h").read_text()
        self.assertIn(f"BIP340 signature check costs {price} units", budget)
