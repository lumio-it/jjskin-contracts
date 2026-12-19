# /// script
# requires-python = ">=3.11"
# dependencies = ["dcap-qvl==0.7.1", "pefile==2024.8.26"]
# ///
"""Predict the beta workload from two verified alpha boots. No new attestation."""

import argparse
import json
from pathlib import Path

from disk import EXPECTED_EVENT, archive_measurement
from efi import measured_apps
from handoff import inspect
from measure import replay, require, workload_id


def projected_body(body, log, original, replacement, kernel):
    """Both images use the same fixed GPT. Only the EFI event changes."""
    require(len(body) == 584, "expected a TD10 report body")
    require(original != replacement, "unchanged EFI")
    require(log.count(bytes.fromhex(EXPECTED_EVENT)) == 1, "unexpected GPT event")
    require(log.count(original) == 1, "ambiguous EFI event")
    updated = log.replace(original, replacement)
    registers = replay(updated, replacement, kernel)
    return body[:328] + registers + body[520:]


def predict(profile, reference, candidate, directories, disk):
    records, platforms = inspect(profile, reference, directories)
    require(platforms == "different", "need two distinct reference platforms")
    original, kernel = measured_apps(reference)
    replacement, new_kernel = measured_apps(candidate, candidate=True)
    require(kernel == new_kernel, "kernel changed")
    archive_measurement(disk, candidate=True)
    results = set()
    for record in records:
        body = projected_body(record.body, record.log, original, replacement, kernel)
        results.add(workload_id(body))
    require(len(results) == 1, "different predicted workloads")
    return "0x" + results.pop().hex()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("profile", "reference", "candidate", "first", "second", "disk"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    prediction = predict(
        json.loads(args.profile.read_text()),
        args.reference.read_bytes(),
        args.candidate.read_bytes(),
        (args.first, args.second),
        args.disk,
    )
    print(
        json.dumps(
            {
                "status": "predicted",
                "workload": prediction,
                "authorizedForSettlement": False,
            }
        )
    )
