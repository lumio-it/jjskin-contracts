"""The public R7 replay uses one locked image. No deployment is enabled."""

import json
import unittest

from efi import IMAGE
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
