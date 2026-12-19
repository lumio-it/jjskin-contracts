"""Offline framing checks. The synthetic byte array is never a DCAP credential."""

import copy
import json
import unittest
from pathlib import Path

from prepare import check_binding

FIXTURES = Path(__file__).resolve().parents[2] / "test"
REGISTRY = "0x81e25B6B96A95fE97bF5029ee89d6183520C0573"


def binding_fixture():
    first = json.loads((FIXTURES / "tdx-vectors.json").read_text())["a"]
    block = json.loads((FIXTURES / "tdx-headers.json").read_text())["bootA"]
    return block, {
        "signer": first["signer"],
        "registry": REGISTRY,
        "certificateSha256": first["cert"],
        "challenge": block["hash"],
        "quote": "0400" + "00" * 566 + first["reportData"][2:],
    }


class TestBinding(unittest.TestCase):
    def setUp(self):
        self.block, self.boot = binding_fixture()

    def test_rust_report_data(self):
        quote = check_binding(self.boot, REGISTRY, self.block)
        self.assertEqual(quote[-32:].hex(), self.block["hash"][2:])

    def test_binding_rejects_substitutions(self):
        for field in self.boot:
            with self.subTest(field=field), self.assertRaises(ValueError):
                boot = copy.copy(self.boot)
                boot[field] = boot[field][:-2] + "ff"
                check_binding(boot, REGISTRY, self.block)
