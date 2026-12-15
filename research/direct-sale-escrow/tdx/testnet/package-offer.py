"""Add the public static test binary to a measured Oasis stage 2 template."""

import argparse
import re
import hashlib
import io
import secrets
import tarfile
from pathlib import Path

# oasis-boot v0.7.0, stage2-podman.tar.bz2 from the original ROFL manifest.
BASE = "e102a39395363cf178f9e5c2cc2f4d78623dba955647a6073c9298bf09c9c1ff"


def pack(template: Path, binary: Path, build: Path, client: str, app_id: str):
    if hashlib.sha256(template.read_bytes()).hexdigest() != BASE:
        raise ValueError("Unexpected Oasis base image")
    code = binary.read_bytes()
    if code[:6] != b"\x7fELF\x02\x01" or code[18:20] != b"\x3e\0":
        raise ValueError("Expected the amd64 Linux offer-verifier executable")
    required = (
        b"GetTradeOffer/v1/",
        b"GetTradeStatus/v1/",
        b"/rofl/v1/keys/generate",
        b"jjskin/steam/23295/signing/v1",
        b"jjskin/steam/23295/offer-aliases/v1",
    )
    if not all(path in code for path in required) or b"/Users/" in code:
        raise ValueError("Expected a remapped offer verifier")
    if not re.fullmatch(r"rofl1[0-9a-z]{40}", app_id):
        raise ValueError("Expected the registered ROFL application ID")
    if not re.fullmatch(r"04[0-9a-f]{128}", client):
        raise ValueError("Expected an uncompressed public test key")
    marker = secrets.token_hex(16)
    digest = hashlib.sha256(code).hexdigest()
    compose = (Path(__file__).parent / "offer.compose.yaml.in").read_text()
    compose = compose.replace("@BINARY_SHA256@", digest).replace("@MARKER@", marker)
    compose = compose.replace("@CLIENT_PUB@", client).replace("@APP_ID@", app_id)
    build.mkdir(parents=True, exist_ok=True)
    # Podman Compose mounts this file read-only from the measured application
    # directory. Neither a private registry nor a runtime download is needed.
    with (
        tarfile.open(template, "r:bz2") as src,
        tarfile.open(build / "stage2-offer.tar.bz2", "x:bz2", compresslevel=2) as dst,
    ):
        for entry in src:
            dst.addfile(entry, src.extractfile(entry) if entry.isfile() else None)
        app = tarfile.TarInfo("./etc/oasis/containers/offer-verifier")
        app.size = len(code)
        app.mode = 0o555
        dst.addfile(app, io.BytesIO(code))
    (build / "offer-verifier").write_bytes(code)
    (build / "offer-verifier").chmod(0o555)
    (build / "compose.yaml").write_text(compose)
    print(f"marker={marker} binary={digest}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("template", "binary", "build"):
        parser.add_argument(name, type=Path)
    parser.add_argument("client")
    parser.add_argument("--app-id", required=True)
    args = parser.parse_args()
    pack(args.template, args.binary, args.build, args.client, args.app_id)
