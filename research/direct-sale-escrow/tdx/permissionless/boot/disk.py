"""Derive the TCG EFI GPT event from a local Google Cloud disk, without mounting it."""

import hashlib
import struct
import subprocess
import tarfile
import uuid
import zlib
from pathlib import Path

SECTOR = 512
DISK_GUID = "96df4034-61ac-403f-b7bf-fbd73c39ffe5"
ESP_GUID = "9235f270-8508-45b2-8832-d812b56ad22c"
EXPECTED_EVENT = "cee371e47bc0ebb5ab46a899f3cc57c73bf6394110c4090e3c3dda05c08f00a78d91fafd76c2885d1254cb6890b49de9"
ESP_TYPE = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"


def gpt_event(disk, *, candidate):
    disk.seek(SECTOR)
    header = disk.read(92)
    if header[:8] != b"EFI PART" or struct.unpack_from("<I", header, 12)[0] != 92:
        raise ValueError("Invalid GPT header")
    crc = zlib.crc32(header[:16] + bytes(4) + header[20:])
    if crc != struct.unpack_from("<I", header, 16)[0]:
        raise ValueError("Invalid header checksum")
    sector, count, size, checksum = struct.unpack_from("<QIII", header, 72)
    if (sector, count, size) != (2, 128, 128):
        raise ValueError("Unexpected partition layout")
    disk.seek(sector * SECTOR)
    entries = disk.read(count * size)
    if len(entries) != count * size or zlib.crc32(entries) != checksum or any(entries[size:]):
        raise ValueError("Expected one partition and a valid table checksum")
    entry = entries[:size]
    if str(uuid.UUID(bytes_le=entry[:16])) != ESP_TYPE or struct.unpack_from("<QQ", entry, 32) != (2048, 264191):
        raise ValueError("Expected the 128 MiB EFI partition")
    if candidate and (str(uuid.UUID(bytes_le=header[56:72])), str(uuid.UUID(bytes_le=entry[16:32]))) != (DISK_GUID, ESP_GUID):
        raise ValueError("Unexpected R7 disk identifiers")
    digest = hashlib.sha384(header + struct.pack("<Q", 1) + entry).digest()
    if candidate and digest.hex() != EXPECTED_EVENT:
        raise ValueError("Unexpected R7 GPT event")
    return digest


def archive_measurement(path, *, candidate):
    with tarfile.open(path, "r:gz") as archive:
        member = archive.next()
        if not member or member.name != "disk.raw" or not member.isfile() or member.size != 1024**3:
            raise ValueError("Expected a 1 GiB raw disk")
        with archive.extractfile(member) as disk:
            return gpt_event(disk, candidate=candidate)


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pin", action="store_true", help="Set the GUIDs on a new raw disk file")
    parser.add_argument("path", type=Path)
    args = parser.parse_args()
    if args.pin:
        if not args.path.is_file() or args.path.is_symlink() or args.path.stat().st_size != 1024**3:
            parser.error("Expected a regular 1 GiB image file")
        subprocess.run(["sgdisk", f"--disk-guid={DISK_GUID}", f"--partition-guid=1:{ESP_GUID}",
                        str(args.path.resolve())], check=True)
    else:
        print(archive_measurement(args.path, candidate=True).hex())
