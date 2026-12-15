"""Rebuild the Paris test deployment and match its complete creation input."""

import argparse
import base64
import hashlib
import json
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path

BASE = Path(__file__).resolve().parents[2]
EVIDENCE = BASE / "tdx/evidence"
PACKAGE = "https://registry.npmjs.org/@openzeppelin/contracts/-/contracts-5.2.0.tgz"
INTEGRITY = "bxjNie5z89W1Ea0NZLZluFh8PrFNn9DH8DQlujEok2yjsOlraUPKID5p1Wk3qdNbf6XkQ1Os2RvfiHrrXLHWKA=="


def rebuild(root, escrow):
    for f in (
        "foundry.toml",
        "remappings.txt",
        "src/SteamTradeEscrow.sol",
        "test/SapphireProbe.sol",
    ):
        (root / f).parent.mkdir(exist_ok=True)
        source = escrow if f == "src/SteamTradeEscrow.sol" else BASE / f
        shutil.copyfile(source, root / f)
    # Keep Solidity metadata independent of extra mappings inferred from local lib directories.
    with (root / "foundry.toml").open("a") as config:
        config.write("\nauto_detect_remappings = false\n")
    archive = root / "oz.tgz"
    subprocess.run(
        ["curl", "-qfsS", "--max-time", "45", "-o", str(archive), PACKAGE], check=True
    )
    if hashlib.sha512(archive.read_bytes()).digest() != base64.b64decode(INTEGRITY):
        raise ValueError("OpenZeppelin archive digest differs")
    dep = root / "lib/openzeppelin-contracts"
    dep.mkdir(parents=True)
    with tarfile.open(archive, "r:gz") as package:
        package.extractall(dep, filter="data")
    (dep / "package").rename(dep / "contracts")
    subprocess.run(
        [
            "forge",
            "build",
            "--root",
            ".",
            "--evm-version",
            "paris",
            "test/SapphireProbe.sol",
        ],
        cwd=root,
        check=True,
    )
    compiled = json.loads(
        (root / "out/SapphireProbe.sol/SapphireProbe.json").read_text()
    )
    return compiled["bytecode"]["object"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--restart", action="store_true", help="Check the second deployment"
    )
    if parser.parse_args().restart:
        directory = EVIDENCE / "2026-12-14-restart"
        escrow = BASE / "src/SteamTradeEscrow.sol"
        expected = "62f3a8763229899092d2e51a8098b74ff07bf563757a8e1e9924cd5806b20700"
    else:
        # The first deployment predates the signed Steam time_init field.
        directory = EVIDENCE / "2026-12-14-pair"
        escrow = directory / "SteamTradeEscrow.sol.txt"
        expected = "ed98565f498a448aa89e00a7b7de4a50ffc5294c180817c65f2b0f2d4b02ff2c"
    if hashlib.sha256(escrow.read_bytes()).hexdigest() != expected:
        raise ValueError("Deployment source changed")
    deploy = json.loads((directory / "sapphire.json").read_text())
    with tempfile.TemporaryDirectory(prefix="sapphire-rebuild-") as work:
        code = rebuild(Path(work), escrow)
    creation = code + deploy["signer"][2:].rjust(64, "0")
    digest = subprocess.check_output(["cast", "keccak", creation], text=True).strip()
    if digest != deploy["actions"][0]["inputHash"]:
        raise ValueError(
            "Creation bytecode or constructor argument differs from receipt"
        )
    print("Creation bytecode and constructor argument match", digest)


if __name__ == "__main__":
    main()
