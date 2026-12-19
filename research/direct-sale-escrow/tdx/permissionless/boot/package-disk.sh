#!/bin/sh
# Local image preparation only. Never open a block device or mount a volume.
set -eu
manifest=r7-image.json
if [ "${1:-}" = --candidate ]; then
    manifest=beta-image.json
    shift
fi
test "$#" = 2 || { echo 'Usage: package-disk.sh [--candidate] BOOTX64.EFI NEW_OUTPUT_DIRECTORY' >&2; exit 2; }
here=$(cd "$(dirname "$0")" && pwd)
image=$1
out=$2
test -f "$image"
expected=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["sha256"]["efi"])' "$here/$manifest")
test "$(shasum -a 256 "$image" | cut -c1-64)" = "$expected" || { echo 'Unexpected EFI image' >&2; exit 1; }
umask 077
mkdir "$out"
disk=$out/disk.raw
# One aligned EFI system partition in a 1 GiB sparse GCE image.
python3 -c 'import sys;open(sys.argv[1],"xb").truncate(1024**3)' "$disk"
sgdisk --clear --new=1:2048:+128M --typecode=1:ef00 --change-name=1:EFI "$disk"
# Both GUIDs affect the firmware's GPT event, even when the EFI is unchanged.
python3 "$here/disk.py" --pin "$disk"
sgdisk --verify "$disk"
esp=$disk@@1048576
mformat -i "$esp" -T 262144 -H 2048 -F -v OBSERVER ::
mmd -i "$esp" ::/EFI ::/EFI/BOOT
mcopy -i "$esp" "$image" ::/EFI/BOOT/BOOTX64.EFI
mcopy -i "$esp" ::/EFI/BOOT/BOOTX64.EFI - | cmp - "$image"
tar_bin=${GNU_TAR:-gtar}
"$tar_bin" --format=oldgnu --sparse --numeric-owner --owner=0 --group=0 -C "$out" -czf "$out/observer.tar.gz" disk.raw
test "$("$tar_bin" -tzf "$out/observer.tar.gz")" = 'disk.raw'
"$tar_bin" -xOzf "$out/observer.tar.gz" disk.raw | cmp - "$disk"
python3 "$here/disk.py" "$out/observer.tar.gz"
shasum -a 256 "$out/observer.tar.gz"
