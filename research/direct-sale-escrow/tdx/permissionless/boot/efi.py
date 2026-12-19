"""Measure the two contiguous PE images emitted by this builder, including Linux's short data directory."""

import hashlib
import json
from pathlib import Path


def _authentihash(pe, raw):
    """UEFI SHA-384 for these flat images. Exclude checksum, security directory and certificate."""
    h = pe.OPTIONAL_HEADER
    checksum = h.get_field_absolute_offset("CheckSum")
    cert = h.DATA_DIRECTORY[4]
    directory = cert.get_file_offset()
    length = h.SizeOfHeaders
    if not (
        0 < checksum
        and checksum + 4 <= directory
        and directory + 8 <= length <= len(raw)
    ):
        raise ValueError("Invalid EFI headers")
    for s in sorted(pe.sections, key=lambda s: s.PointerToRawData):
        if s.SizeOfRawData:
            if s.PointerToRawData != length:
                raise ValueError("Unexpected image layout")
            length += s.SizeOfRawData
    if length + cert.Size != len(raw) or cert.VirtualAddress != (
        length if cert.Size else 0
    ):
        raise ValueError("Unexpected certificate location")
    digest = hashlib.sha384()
    digest.update(raw[:checksum])
    digest.update(raw[checksum + 4 : directory])
    digest.update(raw[directory + 8 : length])
    return digest.digest()


IMAGE = Path(__file__).with_name("r7-image.json")
CANDIDATE = Path(__file__).with_name("beta-image.json")


def measured_apps(image, *, candidate=False):
    """Use only local bytes from the locked build. No digest comes from a guest log."""
    import pefile

    manifest = json.loads((CANDIDATE if candidate else IMAGE).read_text())["sha256"]
    if hashlib.sha256(image).hexdigest() != manifest["efi"]:
        raise ValueError("Unexpected EFI digest")
    pe = pefile.PE(data=image, fast_load=True)
    (section,) = [s for s in pe.sections if s.Name.rstrip(b"\0") == b".linux"]
    kernel = section.get_data()[: section.Misc_VirtualSize]
    if hashlib.sha256(kernel).hexdigest() != manifest["kernel"]:
        raise ValueError("Unexpected kernel digest")
    return (
        _authentihash(pe, image),
        _authentihash(pefile.PE(data=kernel, fast_load=True), kernel),
    )
