"""Synthetic CCEL and report fields exercise correlation only. No virtual machine is enrolled."""

import hashlib
import unittest

from handoff import check_platform, check_record, check_replacement, platform_comparison
from test_measure import IMAGE, LOG, QUOTED

REGISTRY = "0x" + "12" * 20
PROFILE = {
    "registry": REGISTRY,
    "workload": "0x"
    + hashlib.sha256(b"JJSKIN/TDX/workload/v2" + bytes(160) + QUOTED).hexdigest(),
}
CONSOLE = f"CCEL {LOG.hex()}\nCCEL_BYTES {len(LOG)}\n"


def record(n):
    challenge = {"hash": "0x" + bytes([n]).hex() * 32, "timestamp": 1700000000 + n}
    identity = hashlib.sha256(
        b"JJSKIN/TDX/register/v1"
        + (1).to_bytes(32)
        + bytes.fromhex(REGISTRY[2:])
        + bytes([n]) * 20
        + bytes([n]) * 32
    ).digest()
    quote = (
        bytes.fromhex("0400020081000000")
        + bytes(368)
        + QUOTED
        + identity
        + bytes([n]) * 32
    )
    boot = {
        "registry": REGISTRY,
        "challenge": challenge["hash"],
        "signer": "0x" + bytes([n]).hex() * 20,
        "certificateSha256": "0x" + bytes([n]).hex() * 32,
        "quote": quote.hex(),
    }
    return challenge, boot, quote


class Handoff(unittest.TestCase):
    def test_new_signer_does_not_imply_new_platform(self):
        self.assertEqual(platform_comparison("p", "p"), "same")
        self.assertEqual(platform_comparison("p", "q"), "different")
        self.assertEqual(platform_comparison("", "q"), "unavailable")
        self.assertEqual(platform_comparison("p", None), "unavailable")

    def test_independent_journals(self):
        first, a, q1 = record(1)
        second, b, q2 = record(2)
        check_replacement(first, second, a, b)
        for block, boot, quote in ((first, a, q1), (second, b, q2)):
            expected = (
                bytes.fromhex(PROFILE["workload"][2:])
                + quote[-64:]
                + block["timestamp"].to_bytes(8)
            )
            self.assertEqual(
                check_record(PROFILE, block, boot, CONSOLE, quote, IMAGE), expected
            )

    def test_same_identity_or_earlier_anchor_does_not_count(self):
        first, a, _ = record(1)
        second, b, _ = record(2)
        for key in ("challenge", "signer", "certificateSha256"):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "reused"):
                check_replacement(first, second, a, {**b, key: a[key]})
        with self.assertRaisesRegex(ValueError, "later challenge"):
            check_replacement(second, first, b, a)

    def test_evidence_matches_one_boot(self):
        first, a, q1 = record(1)
        second, _, q2 = record(2)
        with self.assertRaisesRegex(ValueError, "different guest input"):
            check_record(PROFILE, first, a, CONSOLE, q2, IMAGE)
        with self.assertRaisesRegex(ValueError, "Different Ethereum block"):
            check_record(PROFILE, second, a, CONSOLE, q1, IMAGE)
        with self.assertRaisesRegex(ValueError, "different challenge time"):
            check_platform(bytes(16), first["timestamp"])


if __name__ == "__main__":
    unittest.main()
