import io
import struct
import unittest
import uuid
import zlib

from disk import DISK_GUID, ESP_GUID, ESP_TYPE, EXPECTED_EVENT, gpt_event


def image(disk=DISK_GUID, partition=ESP_GUID, name="EFI"):
    entries = struct.pack(
        "<16s16sQQQ72s", uuid.UUID(ESP_TYPE).bytes_le, uuid.UUID(partition).bytes_le,
        2048, 264191, 0, name.encode("utf-16le"),
    ).ljust(128 * 128, b"\0")
    header = bytearray(struct.pack(
        "<8sIIIIQQQQ16sQIII", b"EFI PART", 65536, 92, 0, 0, 1, 2097151, 34, 2097118,
        uuid.UUID(disk).bytes_le, 2, 128, 128, zlib.crc32(entries),
    ))
    struct.pack_into("<I", header, 16, zlib.crc32(header))
    return io.BytesIO(bytes(512) + header.ljust(512, b"\0") + entries)


class DiskTest(unittest.TestCase):
    def test_r7_event(self):
        self.assertEqual(gpt_event(image(), candidate=True).hex(), EXPECTED_EVENT)

    def test_changed_gpt_changes_measurement(self):
        other = str(uuid.UUID(int=1))
        for disk in (image(disk=other), image(partition=other), image(name="OTHER")):
            self.assertNotEqual(gpt_event(disk, candidate=False).hex(), EXPECTED_EVENT)
            with self.assertRaises(ValueError):
                gpt_event(disk, candidate=True)

    def test_reject_corrupt_reference(self):
        for offset in (560, 1072):
            disk = image()
            disk.getbuffer()[offset] ^= 1
            with self.assertRaisesRegex(ValueError, "checksum"):
                gpt_event(disk, candidate=False)
