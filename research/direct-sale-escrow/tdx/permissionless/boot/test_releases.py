"""The public R7 replay uses one locked image. No deployment is enabled."""

import hashlib
import json
import unittest

from efi import CANDIDATE, IMAGE
from handoff import inspect


class Release(unittest.TestCase):
    def test_image_matches_the_reviewed_profile(self):
        manifest = json.loads(IMAGE.read_text())
        profile = json.loads(IMAGE.with_name("r7.json").read_text())
        self.assertEqual(manifest["sha256"]["efi"], profile["efiSha256"])
        self.assertIs(manifest["authorizedForSettlement"], False)
        self.assertIs(profile["authorizedForSettlement"], False)
        with self.assertRaisesRegex(ValueError, "different EFI"):
            inspect(profile, b"other", ())

    def test_beta_and_historical_handoffs_use_separate_pins(self):
        for candidate in (False, True):
            image = b"unrecognized"
            profile = {"efiSha256": hashlib.sha256(image).hexdigest()}
            with self.assertRaisesRegex(ValueError, "different EFI"):
                inspect(profile, image, (), candidate=candidate)

    def test_beta_is_not_the_measured_workload(self):
        measured = json.loads(IMAGE.read_text())
        beta = json.loads(CANDIDATE.read_text())
        self.assertIs(beta["authorizedForSettlement"], False)
        a, b = measured.pop("sha256"), beta.pop("sha256")
        self.assertEqual(measured, beta)
        self.assertEqual(a.keys(), b.keys())
        self.assertEqual({k for k in a if a[k] != b[k]}, {"observer", "initrd", "efi"})

    def test_candidate_projection_preserves_the_reference_fields(self):
        from disk import EXPECTED_EVENT
        from measure import EFI_APPLICATION, replay
        from predict import projected_body
        from test_measure import APP, IMAGE, START, event

        kernel, replacement = b"k" * 48, b"n" * 48
        header = b"\x01" + START[1:]
        gpt = event(1, 1, bytes.fromhex(EXPECTED_EVENT))
        stub = event(2, EFI_APPLICATION, kernel)
        original = header + gpt + APP + stub
        expected = header + gpt + event(2, EFI_APPLICATION, replacement) + stub
        report = b"a" * 328 + replay(original, IMAGE, kernel) + b"z" * 64
        projected = projected_body(report, original, IMAGE, replacement, kernel)
        self.assertEqual(
            projected, report[:328] + replay(expected, replacement, kernel) + report[520:]
        )
        for wrong in (
            header + APP + stub,
            original + APP,
            original + gpt,
            header + gpt + stub,
        ):
            with self.assertRaises(ValueError):
                projected_body(report, wrong, IMAGE, replacement, kernel)
