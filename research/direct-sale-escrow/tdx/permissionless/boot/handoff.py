# /// script
# requires-python = ">=3.11"
# dependencies = ["dcap-qvl==0.7.1", "pefile==2024.8.26"]
# ///
"""Offline comparison of two independent observer boots against one reviewed profile."""

import argparse
import hashlib
import json
from pathlib import Path
from typing import NamedTuple

from efi import CANDIDATE, IMAGE, measured_apps
from measure import compare, event_log, require
from prepare import appraise, check_binding, fixed


def check_platform(data, timestamp):
    """Recheck the exact cloud guest input, evaluated at its challenge time."""
    require(type(timestamp) is int and 0 < timestamp < 2**64, "invalid timestamp")
    require(12 < len(data) <= 262144, "invalid guest input length")
    require(int.from_bytes(data[:8]) == timestamp, "different challenge time")
    end = 12 + int.from_bytes(data[8:12])
    require(644 <= end < len(data), "invalid quote length")
    import dcap_qvl as dcap

    quote = data[12:end]
    collateral = dcap.QuoteCollateralV3.from_json(data[end:].decode())
    claims = appraise(quote, collateral, timestamp)
    return quote, claims["platform"]["pck"].get("platform_instance_id")


def check_record(profile, challenge, boot, console, quote, digest, kernel=None):
    bound = check_binding(boot, profile["registry"], {"hash": challenge["hash"]})
    require(bound == quote, "different guest input")
    prefix = compare(
        quote, event_log(console), digest, fixed(profile["workload"], 32), kernel
    )
    return prefix + challenge["timestamp"].to_bytes(8)


def check_replacement(first, second, a, b):
    require(first["timestamp"] < second["timestamp"], "later challenge required")
    for field, size in (("challenge", 32), ("signer", 20), ("certificateSha256", 32)):
        require(fixed(a[field], size) != fixed(b[field], size), "reused " + field)


def platform_comparison(first, second):
    """Compare authenticated identifiers locally without logging either one."""
    if not first or not second:
        return "unavailable"
    return "same" if first == second else "different"


class VerifiedBoot(NamedTuple):
    journal: bytes
    body: bytes
    log: bytes


def inspect(profile, image, directories, *, candidate=False):
    expected = json.loads((CANDIDATE if candidate else IMAGE).read_text())
    require(
        hashlib.sha256(image).hexdigest()
        == profile["efiSha256"]
        == expected["sha256"]["efi"],
        "different EFI artifact",
    )
    digest, kernel = measured_apps(image, candidate=candidate)
    platforms = []
    boots = []
    verified = []
    for label, directory in zip(("first", "second"), directories, strict=True):
        challenge = profile[label]
        boot = json.loads((directory / "boot.json").read_text())
        quote, platform = check_platform(
            (directory / "input.bin").read_bytes(), challenge["timestamp"]
        )
        console = (directory / "console.txt").read_text()
        journal = check_record(profile, challenge, boot, console, quote, digest, kernel)
        verified.append(VerifiedBoot(journal, quote[48:632], event_log(console)))
        platforms.append(platform)
        boots.append(boot)
    check_replacement(profile["first"], profile["second"], *boots)
    return verified, platform_comparison(*platforms)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument(
        "profile",
        type=Path,
        help="Independent reference and two verified chain anchors",
    )
    cli.add_argument("image", type=Path)
    cli.add_argument("first", type=Path)
    cli.add_argument("second", type=Path)
    cli.add_argument("--require-distinct-platforms", action="store_true")
    cli.add_argument(
        "--candidate", action="store_true", help="Check the pinned beta image"
    )
    args = cli.parse_args()
    verified, comparison = inspect(
        json.loads(args.profile.read_text()),
        args.image.read_bytes(),
        (args.first, args.second),
        candidate=args.candidate,
    )
    print("Intel platform instance identifiers:", comparison)
    if args.require_distinct_platforms and comparison != "different":
        raise SystemExit("Different Intel platform identities were not established.")
    print("Two distinct observer identities match the same measured boot profile.")
    for label, record in zip(("first", "second"), verified):
        print(
            label, "expected journal SHA-256", hashlib.sha256(record.journal).hexdigest()
        )
    print(
        "Offline comparison only. Check each guest proof and chain registration separately."
    )
