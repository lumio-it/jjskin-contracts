"""Public synthetic examples. No valid quote or approval is generated."""

import hashlib
import struct
import unittest

from measure import (
    EFI_APPLICATION,
    NO_ACTION,
    SHA384,
    ZERO,
    compare,
    event_log,
    replay,
    workload_id,
)

IMAGE = hashlib.sha384(b"example EFI application").digest()
HEADER = b"Spec ID Event03\x00" + bytes(8) + struct.pack("<IHHB", 1, SHA384, 48, 0)
START = struct.pack("<II20sI", 0, NO_ACTION, bytes(20), len(HEADER)) + HEADER


def event(index, kind, value):
    return struct.pack("<IIIH48sI", index, kind, 1, SHA384, value, 0)


FIRMWARE = event(1, 1, b"a" * 48)
APP = event(2, EFI_APPLICATION, IMAGE)
KERNEL = event(3, 1, b"b" * 48)
LOG = START + FIRMWARE + APP + KERNEL
QUOTED = (
    b"".join(
        hashlib.sha384(ZERO + digest).digest()
        for digest in (b"a" * 48, IMAGE, b"b" * 48)
    )
    + ZERO
)


class BootReview(unittest.TestCase):
    def test_only_owner_id_varies_within_workload_fields(self):
        report = bytes(584)
        base = workload_id(report)
        for i in range(120, 520):
            changed = report[:i] + b"\x01" + report[i + 1 :]
            with self.subTest(offset=i):
                self.assertEqual(workload_id(changed) == base, 232 <= i < 280)

    def test_c3_reviewed_uki_and_embedded_kernel(self):
        start = b"\x01" + START[1:]
        kernel = b"k" * 48
        stub = event(2, EFI_APPLICATION, kernel)
        prefix = start + FIRMWARE
        loaded = hashlib.sha384(ZERO + IMAGE).digest()
        expected = (
            hashlib.sha384(ZERO + b"a" * 48).digest()
            + hashlib.sha384(loaded + kernel).digest()
            + ZERO * 2
        )
        self.assertEqual(replay(prefix + APP + stub, IMAGE, kernel), expected)
        for suffix in (APP, stub + APP, APP + stub + stub, APP + stub + KERNEL):
            with self.assertRaises(ValueError):
                replay(prefix + suffix, IMAGE, kernel)
        with self.assertRaises(ValueError):
            replay(START + FIRMWARE + APP + stub, IMAGE, kernel)

    def test_console_to_cc_registers(self):
        log = event_log(
            f"CCEL {LOG[:64].hex()}\r\nCCEL {LOG[64:].hex()}\nCCEL_BYTES {len(LOG)}"
        )
        self.assertEqual(replay(log + bytes(40), IMAGE), QUOTED)
        self.assertEqual(replay(log + b"\xff" * 40, IMAGE), QUOTED)

    def test_capture_needs_complete_log(self):
        for text in (
            "CCEL_MISSING",
            "CCEL ff\nCCEL_BYTES 2",
            "CCEL_BYTES 0\nCCEL_BYTES 0",
        ):
            with self.assertRaises(ValueError):
                event_log(text)

    def test_single_matching_efi_application_required(self):
        for data in (
            LOG[:-1],
            LOG + APP,
            START + FIRMWARE + KERNEL,
            LOG + event(5, 1, ZERO),
        ):
            with self.assertRaises(ValueError):
                replay(data, IMAGE)
        with self.assertRaises(ValueError):
            replay(LOG, b"c" * 48)

    def test_quote_must_match_replay_and_separate_reference(self):
        quote = (
            bytes.fromhex("0400020081000000") + bytes(48 - 8 + 328) + QUOTED + b"q" * 64
        )
        reference = hashlib.sha256(
            b"JJSKIN/TDX/workload/v2" + bytes(160) + QUOTED
        ).digest()
        self.assertEqual(compare(quote, LOG, IMAGE, reference), reference + b"q" * 64)
        with self.assertRaisesRegex(ValueError, "RTMR mismatch"):
            compare(quote, LOG + KERNEL, IMAGE, reference)
        with self.assertRaisesRegex(ValueError, "unrecognized workload"):
            compare(quote, LOG, IMAGE, bytes(32))
        with self.assertRaisesRegex(ValueError, "debug mode"):
            compare(quote[:168] + b"\x01" + quote[169:], LOG, IMAGE, reference)


if __name__ == "__main__":
    unittest.main()
