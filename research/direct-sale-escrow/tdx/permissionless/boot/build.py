# /// script
# requires-python = ">=3.11"
# dependencies = ["pefile==2024.8.26", "ziglang==0.14.1"]
# ///
"""Build an unsigned review image from locked inputs. Never enroll its workload."""

import argparse
import hashlib
import json
import os
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

import pefile
import ziglang

from efi import CANDIDATE, IMAGE

HERE = Path(__file__).resolve().parent
KERNEL = "7.0.0-1021-gcp"
CMDLINE = "console=ttyS0,115200n8 rdinit=/init panic=-1 quiet module.sig_enforce=1 init_on_alloc=1"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def locked(source, digest):
    data = source.read_bytes()
    if sha(data) != digest:
        raise ValueError(f"review pin mismatch: {source.name}")
    return data


def packages(cache, fetch):
    cache.mkdir(exist_ok=True, parents=True)
    for name, spec in json.loads((HERE / "ubuntu.json").read_text()).items():
        path = cache / (name + ".deb")
        if fetch and not path.exists():
            url = "https://archive.ubuntu.com/ubuntu/" + spec["filename"]
            with tempfile.TemporaryDirectory(dir=cache) as tmp:
                download = Path(tmp) / name
                flags = ["-fsSL", "--proto", "=https", "--retry", "2", "--max-time", "900"]
                subprocess.run(["curl", *flags, url, "-o", download], check=True)
                locked(download, spec["sha256"])
                os.replace(download, path)
        yield name, locked(path, spec["sha256"])


def extract(name, blob, root):
    # Extract only the named inputs, including the two required guest drivers.
    drivers = f"lib/modules/{KERNEL}/kernel/drivers/"
    files = {
        "linux-image-" + KERNEL: [f"boot/vmlinuz-{KERNEL}"],
        "linux-modules-" + KERNEL: [
            drivers + "net/ethernet/google/gve/gve.ko.zst",
            drivers + "virt/coco/tdx-guest/tdx-guest.ko.zst",
        ],
        "systemd-ukify": ["usr/bin/ukify"],
        "systemd-boot-efi": ["usr/lib/systemd/boot/efi/linuxx64.efi.stub"],
    }[name]
    archive = subprocess.check_output(["bsdtar", "-xOf", "-", "data.tar*"], input=blob)
    for item in files:
        data = subprocess.check_output(["bsdtar", "-xOf", "-", "./" + item], input=archive)
        if not data:
            raise ValueError(item)
        if item.endswith(".zst"):
            data = subprocess.check_output(["zstd", "-dc"], input=data)
            item = item.removesuffix(".zst")
        (root / Path(item).name).write_bytes(data)


def initramfs(files):
    # Linux newc with fixed metadata and no host paths or external filesystem.
    buf = bytearray()

    def write(payload):
        buf.extend(payload)
        buf.extend(b"\0" * (-len(buf) % 4))

    entries = [(p, stat.S_IFDIR | 0o755, b"", 0, 0) for p in ("dev", "proc", "sys")]
    entries.append(("dev/console", stat.S_IFCHR | 0o600, b"", 5, 1))
    entries.extend(
        (p, stat.S_IFREG | (0o500 if p in ("init", "observer") else 0o400), data, 0, 0)
        for p, data in sorted(files.items())
    )
    entries.append(("TRAILER!!!", 0, b"", 0, 0))
    for ino, (name, mode, data, major, minor) in enumerate(entries, 1):
        # ino, mode, uid, gid, links, mtime, size, device, rdevice, namesize, checksum
        fields = (ino, mode, 0, 0, 1, 0, len(data), 0, 0, major, minor, len(name) + 1, 0)
        write(("070701" + "".join(f"{i:08x}" for i in fields) + name).encode() + b"\0")
        write(data)
    return bytes(buf)


def build(root, cache, observer, fetch, expected):
    files = {"observer": locked(observer, expected["sha256"]["observer"])}
    for name, blob in packages(cache, fetch):
        extract(name, blob, root)
    zig = Path(ziglang.__file__).parent / "zig"
    flags = ["-target", "x86_64-linux-musl", "-static", "-Os", "-s", "-Wall", "-Werror"]
    subprocess.run([zig, "cc", *flags, "-o", root / "init", HERE / "init.c"], check=True)
    files.update({name: (root / name).read_bytes() for name in ("init", "gve.ko", "tdx-guest.ko")})
    cpio = initramfs(files)
    (root / "initrd").write_bytes(cpio)
    kernel = root / ("vmlinuz-" + KERNEL)
    stub = root / "linuxx64.efi.stub"
    target = root / "BOOTX64.EFI"
    subprocess.run(
        [
            sys.executable,
            root / "ukify",
            "build",
            "--config=/dev/null",
            "--efi-arch=x64",
            "--stub",
            stub,
            "--linux",
            kernel,
            "--uname",
            KERNEL,
            "--initrd",
            root / "initrd",
            "--cmdline",
            CMDLINE,
            "--os-release",
            "ID=jjskin-observer\nNAME=Steam Observer\nVERSION_ID=1\n",
            "--output",
            target,
        ],
        env={**os.environ, "SOURCE_DATE_EPOCH": "0"},
        check=True,
    )
    image = target.read_bytes()
    pe = pefile.PE(data=image, fast_load=True)
    for name, content in [
        (b".linux", kernel.read_bytes()),
        (b".initrd", cpio),
        (b".cmdline", CMDLINE.encode()),
    ]:
        [section] = [s for s in pe.sections if s.Name.rstrip(b"\x00") == name]
        if section.get_data(length=section.Misc_VirtualSize) != content:
            raise ValueError(f"UKI section mismatch {name}")
    hashes = {name: sha(data) for name, data in files.items()}
    hashes.update(
        kernel=sha(kernel.read_bytes()),
        initrd=sha(cpio),
        stub=sha(stub.read_bytes()),
        efi=sha(image),
    )
    return image, {
        "format": "jjskin-uki-review-v1",
        "sha256": hashes,
        "cmdline": CMDLINE,
        "authorizedForSettlement": False,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", required=True, type=Path)
    parser.add_argument("--observer", required=True, type=Path)
    parser.add_argument("--fetch", action="store_true")
    parser.add_argument("--candidate", action="store_true", help="Check the unregistered TLSNotary beta image")
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    expected = json.loads((CANDIDATE if args.candidate else IMAGE).read_text())
    with tempfile.TemporaryDirectory() as tmp:
        image, manifest = build(Path(tmp), args.cache, args.observer, args.fetch, expected)
    if manifest != expected:
        raise SystemExit("Build differs from the reviewed manifest. Review all changed inputs.")
    args.output.mkdir(parents=True, exist_ok=False)
    (args.output / "BOOTX64.EFI").write_bytes(image)
    (args.output / "manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n"
    )
    print(manifest["sha256"]["efi"])
