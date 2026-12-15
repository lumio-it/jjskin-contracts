"""Verify a public Steam clock receipt in a Sapphire testnet ROFL transaction."""

import base64
import hashlib
import json
import re
import struct
import subprocess
from datetime import datetime
from pathlib import Path

import cbor2
from bech32 import bech32_encode, convertbits
from Crypto.Signature import eddsa

# Oasis client SDK config/default.go and crypto/signature/context.go.
SAPPHIRE_TESTNET = bytes.fromhex("00" * 24 + "a6d1e3ebf60dff6c")
CHAIN_CONTEXT = b"0b91b8e4e44b2003a7c5e23ddadb5e14ef5345c0ebcb3ddcae07fa2f244cab76"
REGISTRY = "https://testnet.grpc.oasis.io/oasis-core.RuntimeClient/GetTransactions"
CLOCK = "net.oasis.app.clock"
MARKER = "net.oasis.app.probe"
# Includes bundle upload, boot and one registration. Does not establish freshness today.
BOOT_WINDOW = 300


def fetch_signed_registration(round_number: int, index: int) -> bytes:
    args = cbor2.dumps(
        {"round": round_number, "runtime_id": SAPPHIRE_TESTNET}, canonical=True
    )
    response = subprocess.check_output(
        [
            "curl",
            "-qfsS",
            "--max-time",
            "20",
            "--http2",
            "-H",
            "content-type: application/grpc+cbor",
            "-H",
            "te: trailers",
            "--data-binary",
            "@-",
            REGISTRY,
        ],
        input=struct.pack(">BI", 0, len(args)) + args,
    )
    if len(response) < 5 or struct.unpack(">BI", response[:5]) != (
        0,
        len(response) - 5,
    ):
        raise ValueError("Invalid gRPC response from Sapphire testnet")
    transactions = cbor2.loads(response[5:])
    if not 0 <= index < len(transactions) or not isinstance(transactions[index], bytes):
        raise ValueError("No such transaction on Sapphire testnet")
    return transactions[index]


def _hash(data: bytes) -> bytes:
    return hashlib.new("sha512_256", data).digest()


def _canonical(data: bytes):
    value = cbor2.loads(data)
    if data != cbor2.dumps(value, canonical=True):
        raise ValueError("Noncanonical transaction")
    return value


def _encoded(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def _pinned_call(file: Path, tx_hash: str, method: str) -> dict:
    raw = file.read_bytes()
    if _hash(raw).hex() != tx_hash:
        raise ValueError("Wrong deployment transaction")
    call = _canonical(_canonical(raw)[0])["call"]
    if call["method"] != method or call.get("format", 0) != 0:
        raise ValueError("Unexpected deployment method")
    return call["body"]


def verify_deployment(directory: Path, pins: dict, provider: str) -> None:
    """Check archived configuration against trusted hashes. No claim of consensus."""
    compose = (directory / "compose.yaml").read_bytes()
    if (
        hashlib.sha256(compose).hexdigest() != pins["composeSha256"]
        or pins["binarySha256"].encode("ascii") not in compose
        or pins["marker"].encode("ascii") not in compose
        or pins["appId"].encode("ascii") not in compose
    ):
        raise ValueError("Archived Compose file differs from the local build")
    trade = pins.get("kind") == "pending-pair"
    upgrade = trade and pins.get("deploymentMethod") == "roflmarket.InstanceExecuteCmds"
    update = _pinned_call(
        directory / "update.cbor",
        pins["updateTx" if trade else "challengeTx"],
        "rofl.Update",
    )
    if trade:
        rental = _pinned_call(
            directory / ("rental.cbor" if upgrade else "deploy.cbor"),
            pins["rentalTx" if upgrade else "deploymentTx"],
            "roflmarket.InstanceCreate",
        )
        if rental["term_count"] != 1 or rental["term"] != 1:
            raise ValueError("Expected a one-hour test deployment")
        if rental["deployment"]["app_id"] != update["id"]:
            raise ValueError("Rental belongs to another application")
    if trade and not upgrade:
        deploy = rental
        app = deploy["deployment"]
    else:
        deploy = _pinned_call(
            directory / "deploy.cbor",
            pins["deploymentTx"],
            "roflmarket.InstanceExecuteCmds",
        )
        if len(deploy["cmds"]) != 1:
            raise ValueError("Expected one deployment command")
        command = _canonical(deploy["cmds"][0])
        if (
            command["method"] != "Deploy"
            or command["args"]["wipe_storage"] is not False
        ):
            raise ValueError("Unexpected machine command")
        app = command["args"]["deployment"]
        if deploy["id"].hex() != pins["machineId"]:
            raise ValueError("Machine differs from pinned deployment")
        if upgrade:
            if rental["provider"] != deploy["provider"]:
                raise ValueError("Upgrade differs from rented provider")
        elif update["metadata"]["env.PROBE_CHALLENGE"] != pins["clockChallenge"]:
            raise ValueError("Clock challenge differs from pinned deployment")
    allowed = sorted(
        _encoded(e["mr_enclave"] + e["mr_signer"]) for e in update["policy"]["enclaves"]
    )
    if (
        update["id"] != app["app_id"]
        or bech32_encode("rofl", convertbits(update["id"], 8, 5)) != pins["appId"]
        or bech32_encode("oasis", convertbits(update["admin"], 8, 5)) != pins["admin"]
        or allowed != sorted(pins["expectedEnclaves"])
        or bech32_encode("oasis", convertbits(deploy["provider"], 8, 5)) != provider
        or app["manifest_hash"].hex() != pins["manifestHash"]
    ):
        raise ValueError("Archive differs from the pinned deployment")


def verify_restart(file: Path, tx_hash: str, machine: str, provider: str) -> None:
    restart = _pinned_call(file, tx_hash, "roflmarket.InstanceExecuteCmds")
    command = cbor2.dumps(
        {"method": "Restart", "args": {"wipe_storage": False}}, canonical=True
    )
    if (
        restart["id"].hex() != machine
        or bech32_encode("oasis", convertbits(restart["provider"], 8, 5)) != provider
        or restart["cmds"] != [command]
    ):
        raise ValueError("Expected one restart of the pinned machine without a wipe")


def verify_registration(raw: bytes, tx_hash: str, expected: dict) -> None:
    """Bind the CLI body, including metadata, to the hardware-bound runtime key."""
    if _hash(raw).hex() != tx_hash:
        raise ValueError("Transaction hash mismatch")
    message, proofs = _canonical(raw)
    tx = _canonical(message)
    call = tx["call"]
    if tx["v"] != 1 or call["method"] != "rofl.Register" or call.get("format", 0) != 0:
        raise ValueError("Expected a plain ROFL registration")
    body = call["body"]
    key = body["ect"]["capability_tee"]["rak"]
    signers = tx["ai"]["si"]
    if (
        not signers
        or len(signers) != len(proofs)
        or signers[0]["address_spec"] != {"signature": {"ed25519": key}}
    ):
        raise ValueError("Unexpected ROFL registration signer")
    context = (
        b"oasis-runtime-sdk/tx: v0 for chain "
        + _hash(SAPPHIRE_TESTNET + CHAIN_CONTEXT).hex().encode()
    )
    eddsa.new(eddsa.import_public_key(key), "rfc8032").verify(
        _hash(context + message), proofs[0]["signature"]
    )
    # Compare every field of the signed CBOR body to the CLI's JSON representation.
    translated = dict(body, app=bech32_encode("rofl", convertbits(body["app"], 8, 5)))
    if json.loads(json.dumps(translated, default=_encoded)) != expected:
        raise ValueError("Receipt differs from the runtime-signed registration")


def check_clock(probe: dict, record: dict, raw: bytes) -> dict:
    verify_registration(raw, record["hash"], record["body"])
    challenge = probe["clockChallenge"]
    issued = probe["challengeIssuedAt"]
    if (
        not re.fullmatch("[0-9a-f]{64}", challenge)
        or challenge == "0" * 64
        or not isinstance(issued, int)
    ):
        raise ValueError("Invalid local clock challenge")
    metadata = record["body"]["metadata"]
    if (
        metadata.get(MARKER) != probe["marker"]
        or record["body"]["app"] != probe["appId"]
    ):
        raise ValueError("Wrong clock deployment")
    receipt = re.fullmatch(r"([0-9]{10})-([0-9a-f]{64})", metadata.get(CLOCK, ""))
    if not receipt:
        raise ValueError("Invalid Steam clock receipt")
    observed = int(receipt[1])
    registered = int(datetime.fromisoformat(record["timestamp"]).timestamp())
    if not issued <= observed <= issued + BOOT_WINDOW or registered < observed - 30:
        raise ValueError("Steam observation outside deployment challenge window")
    request = (
        f"GET /ISteamWebAPIUtil/GetServerInfo/v1/?format=json&challenge={challenge} HTTP/1.1\r\n"
        "Host: api.steampowered.com\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
    ).encode("ascii")
    digest = hashlib.sha256(
        b"steam-clock/v1\0" + request + observed.to_bytes(8, "big")
    ).hexdigest()
    if digest != receipt[2]:
        raise ValueError("Steam receipt does not match the challenge and time")
    return {
        "method": "ISteamWebAPIUtil/GetServerInfo/v1",
        "steamTime": observed,
        "deploymentChallengeMatched": True,
        "registrationRuntimeSignatureVerified": True,
        "registrationHash": record["hash"],
        "roles": "Prover and verifier in the same process",
        "steamTradeVerified": False,
    }
