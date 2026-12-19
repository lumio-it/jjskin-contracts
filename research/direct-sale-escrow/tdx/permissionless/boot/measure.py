# /// script
# requires-python = ">=3.11"
# dependencies = ["pefile==2024.8.26"]
# ///
"""Offline consistency checks for one direct UKI boot. Never issues an approval."""

import argparse
import hashlib
import json
import struct
import sys
from io import BytesIO
from pathlib import Path

from efi import measured_apps

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from prepare import check_binding

SHA384 = 0x000C
NO_ACTION = 3
EFI_APPLICATION = 0x80000003
ZERO = bytes(48)
MAX_SIZE = 256 * 1024


def require(ok, message):
    if not ok:
        raise ValueError(message)


def replay(log: bytes, uki: bytes, kernel: bytes | None = None) -> bytes:
    """Single SHA-384 bank, UEFI CC MR indices 1..4. Event descriptions are untrusted."""
    require(32 <= len(log) <= MAX_SIZE, "invalid CCEL size")
    data = BytesIO(log)

    def take(n):
        value = data.read(n)
        require(len(value) == n, "truncated CCEL")
        return value

    def fields(fmt):
        spec = struct.Struct("<" + fmt)
        return spec.unpack(take(spec.size))

    index, kind, digest, size = fields("II20sI")
    # OVMF on C3 uses index 1 for this non-extending header and 0 for SP800-155 metadata.
    expected_index = 1 if kernel is not None else 0
    require(
        (index, kind, digest) == (expected_index, NO_ACTION, bytes(20)),
        "expected Spec ID header",
    )
    info = take(size)
    require(
        len(info) >= 33
        and info[:16] == b"Spec ID Event03\x00"
        and len(info) == 33 + info[32],
        "invalid Spec ID",
    )
    require(
        struct.unpack_from("<IHH", info, 24) == (1, SHA384, 48),
        "expected one SHA-384 bank",
    )
    registers = [ZERO] * 4
    apps = []
    while data.tell() < len(log):
        pos = data.tell()
        if log[pos : pos + 4] in (b"\xff" * 4, bytes(4)) and len(set(log[pos:])) == 1:
            break
        index, kind, count, alg = fields("IIIH")
        require((count, alg) == (1, SHA384), "unexpected digest bank")
        digest, size = fields("48sI")
        take(size)
        if kind == NO_ACTION:
            require(digest == ZERO, "invalid metadata")
            continue
        require(1 <= index <= 4, "invalid CC register")
        if kind == EFI_APPLICATION:
            apps.append((index, digest))
        registers[index - 1] = hashlib.sha384(registers[index - 1] + digest).digest()
    if kernel is not None:
        # C3 measures the UKI and its embedded Linux EFI stub in RTMR1.
        require(
            apps == [(2, uki), (2, kernel)],
            "expected the reviewed EFI and kernel in order",
        )
        require(
            ZERO not in registers[:2] and registers[2:] == [ZERO, ZERO],
            "unexpected C3 measurement layout",
        )
    else:
        require(
            apps == [(2, uki)], "expected one direct boot of the reviewed EFI image"
        )
        require(
            ZERO not in registers[:3], "missing firmware, loader or kernel measurements"
        )
    return b"".join(registers)


def workload_id(body):
    """V2 omits only MROWNER from the TD10 workload fields. DCAP still covers it."""
    require(len(body) == 584, "expected a TD10 report body")
    return hashlib.sha256(
        b"JJSKIN/TDX/workload/v2" + body[120:232] + body[280:520]
    ).digest()


def compare(quote, log, uki, workload, kernel=None):
    # Offsets are relative to the 584-byte TD10 body after the v4 header.
    require(
        632 <= len(quote) <= MAX_SIZE
        and quote[:8] == bytes.fromhex("0400020081000000"),
        "expected TDX v4",
    )
    body = quote[48:632]
    require(not body[120] & 1, "debug mode")
    require(replay(log, uki, kernel) == body[328:520], "RTMR mismatch")
    measurement = workload_id(body)
    require(measurement == workload, "unrecognized workload")
    return measurement + body[520:584]


def event_log(console):
    lines = console.splitlines()
    [length] = [
        int(s.removeprefix("CCEL_BYTES ")) for s in lines if s.startswith("CCEL_BYTES ")
    ]
    log = b"".join(bytes.fromhex(s[5:]) for s in lines if s.startswith("CCEL "))
    require(len(log) == length, "incomplete console capture")
    return log


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("image", type=Path)
    cli.add_argument(
        "--candidate", action="store_true", help="Compare the pinned beta image"
    )
    cli.add_argument("--console", type=Path)
    cli.add_argument("--boot", type=Path)
    cli.add_argument(
        "--profile",
        type=Path,
        help="independently selected reference, never learned from the candidate",
    )
    args = cli.parse_args()
    image = args.image.read_bytes()
    digest, kernel = measured_apps(image, candidate=args.candidate)
    print("EFI SHA-256", hashlib.sha256(image).hexdigest())
    print("UEFI PE SHA-384", digest.hex())
    print("Linux PE SHA-384", kernel.hex())
    if not any((args.console, args.boot, args.profile)):
        print("Image only. No TDX evidence checked.")
        return
    if not all((args.console, args.boot, args.profile)):
        cli.error("supply console, boot and profile together")
    profile = json.loads(args.profile.read_text())
    require(hashlib.sha256(image).hexdigest() == profile["efiSha256"], "unreviewed EFI")
    boot = json.loads(args.boot.read_text())
    quote = check_binding(boot, profile["registry"], {"hash": profile["challenge"]})
    prefix = compare(
        quote,
        event_log(args.console.read_text()),
        digest,
        bytes.fromhex(profile["workload"].removeprefix("0x")),
        kernel,
    )
    print("Expected journal prefix", prefix.hex())
    print(
        "Measurement comparison only. DCAP, freshness and enrollment require the pinned guest and registry."
    )


if __name__ == "__main__":
    main()
