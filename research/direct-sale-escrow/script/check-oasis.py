# /// script
# requires-python = ">=3.11"
# dependencies = ["dcap-qvl==0.7.1", "cbor2==5.9.0", "pycryptodome==3.23.0", "bech32==1.2.0"]
# ///
"""Check public Oasis scheduler or testnet probe registrations without a wallet."""

import argparse
import asyncio
import base64
import hashlib
import json
import re
import runpy
import subprocess
import time
from datetime import datetime
from pathlib import Path

import cbor2
from bech32 import bech32_encode, convertbits
from Crypto.Hash import TupleHash256
from Crypto.Signature import eddsa
from oasis_clock import (
    CLOCK,
    MARKER,
    check_clock,
    fetch_signed_registration,
    verify_deployment,
    verify_registration,
    verify_restart,
)

PROVIDERS = {
    "testnet": (
        "oasis1qp2ens0hsp7gh23wajxa4hpetkdek3swyyulyrmz",
        "rofl1qrqw99h0f7az3hwt2cl7yeew3wtz0fxunu7luyfg",
        "testnet.nexus.oasis.io",
    ),
    "mainnet": (
        "oasis1qzc8pldvm8vm3duvdrj63wgvkw34y9ucfcxzetqr",
        "rofl1qr95suussttd2g9ehu3zcpgx8ewtwgayyuzsl0x2",
        "nexus.oasis.io",
    ),
}
tdx = runpy.run_path(str(Path(__file__).with_name("check-tdx.py")))
verify_dcap = tdx["verify_dcap"]
blocking_pck_flags = tdx["blocking_pck_flags"]
strict_platform = tdx["strict_platform"]
testnet_platform = tdx["testnet_platform"]
TESTNET_POLICY = tdx["TESTNET_POLICY"]


def oasis(network: str, *args: str) -> str:
    flags = ["--network", network, "--paratime", "sapphire", "--format", "json"]
    return subprocess.check_output(["oasis", *args, *flags], text=True, timeout=30)


def registration(network: str, tx: dict) -> dict:
    # Nexus redacts keys. Read the signed evidence from the indexed transaction.
    raw = oasis(
        network, "paratime", "show", str(int(tx["round"])), str(int(tx["index"]))
    )
    if f"\nHash: {tx['hash']}\n" not in raw:
        raise ValueError("Nexus and the Sapphire RPC returned different transactions")
    # Oasis CLI 0.25.0 reports bad SDK transaction signatures inline.
    part = raw.split(f"=== Transaction {int(tx['index'])} ===", 1)[1]
    header, content = part.split("Content:", 1)
    if "[INVALID SIGNATURE]" in header or "\nStatus: ok\n" not in part:
        raise ValueError("Registration transaction failed or signature was invalid")
    body = content.split("Method: rofl.Register", 1)[1].split("Body:", 1)[1]
    data = json.JSONDecoder().raw_decode(body.lstrip())[0]
    if data["ect"]["capability_tee"]["rak"] not in re.findall(
        r"(?m)^  \d+\. (\S+)$", header
    ):
        raise ValueError("Runtime attestation key did not sign the registration")
    return data


def identity(td: dict) -> str:
    # oasis-core/go/common/sgx/pcs/report.go, ComputeTdEnclaveIdentity.
    h = TupleHash256.new(custom=b"oasis-core/tdx: TD enclave identity", digest_bytes=32)
    for field in ("mr_td", "rt_mr0", "rt_mr1", "rt_mr2", "rt_mr3"):
        h.update(bytes.fromhex(td[field]))
    return base64.b64encode(h.digest() + bytes(32)).decode()


def verify_signature(key: bytes, context: bytes, data: bytes, signature: bytes) -> None:
    digest = hashlib.new("sha512_256", context + data).digest()
    eddsa.new(eddsa.import_public_key(key), "rfc8032").verify(digest, signature)


def check_provider_label(body: dict, provider: str, machine: str) -> None:
    # rofl-market/src/policy.rs binds this runtime key to the rented machine.
    claim = cbor2.loads(
        base64.b64decode(body["metadata"]["net.oasis.policy.provider"], validate=True)
    )
    ect = body["ect"]
    verify_signature(
        base64.b64decode(ect["node_endorsement"]["public_key"], validate=True),
        b"oasis-core/node: attest component labels",
        claim["label_attestation"],
        claim["signature"],
    )
    labels = cbor2.loads(claim["label_attestation"])
    if labels["rak"] != base64.b64decode(ect["capability_tee"]["rak"], validate=True):
        raise ValueError("Provider label was issued for another runtime key")
    label = cbor2.loads(
        base64.b64decode(labels["labels"]["net.oasis.provider"], validate=True)
    )
    address = bech32_encode("oasis", convertbits(label["provider"], 8, 5))
    if address != provider or label["instance"].hex() != machine:
        raise ValueError("Unexpected provider or machine in signed label")


def check_quote(
    ect: dict,
    allowed: list[str],
    *,
    testnet_probe: bool = False,
    testnet_policy: bool = False,
) -> dict:
    node = ect["node_endorsement"]
    node_id = base64.b64decode(node["public_key"], validate=True)
    capability = ect["capability_tee"]
    cap = {
        name: base64.b64decode(capability[name], validate=True)
        for name in ("rak", "rek", "attestation")
    }
    if len(node_id) != 32 or len(cap["rak"]) != 32 or len(cap["rek"]) != 32:
        raise ValueError("Invalid Oasis public key length")
    verify_signature(
        node_id,
        b"oasis-core/node: endorse TEE capability",
        cbor2.dumps(dict(cap, hardware=capability["hardware"]), canonical=True),
        base64.b64decode(node["signature"], validate=True),
    )
    attestation = cbor2.loads(cap["attestation"])
    td, result = asyncio.run(
        verify_dcap(
            attestation["quote"]["pcs"]["quote"],
            explain_testnet=testnet_probe,
            testnet_policy=testnet_policy,
        )
    )
    # oasis-core/go/common/node/sgx.go, HashRAK. The remaining bytes are not our nonce.
    report_data = bytes.fromhex(td["report_data"])
    expected = hashlib.new(
        "sha512_256", b"oasis-core/node: TEE RAK binding" + cap["rak"]
    )
    if report_data[:32] != expected.digest():
        raise ValueError("Quote does not bind the registered runtime attestation key")
    # HashAttestation covers the complete report data, node, height and encryption key.
    context = b"oasis-core/node: TEE attestation signature"
    binding = TupleHash256.new(custom=context, digest_bytes=32)
    binding.update(
        report_data, node_id, attestation["height"].to_bytes(8, "little"), cap["rek"]
    )
    verify_signature(cap["rak"], context, binding.digest(), attestation["signature"])
    measured = identity(td)
    if measured not in allowed:
        raise ValueError("Measurement outside the expected application policy")
    return dict(
        result,
        rakBound=True,
        enclaveIdentity=measured,
        nodeEndorsementVerified=True,
        signedHeight=attestation["height"],
        runtimeSignatureVerified=True,
    )


def testnet_proxy_domain(replicas: list[dict], node_id: str) -> str:
    """Routing hint only. The signed DER hash authenticates the connection."""
    (scheduler,) = (row for row in replicas if row["node_id"] == node_id)
    domain = (scheduler.get("metadata") or {}).get("net.oasis.proxy.domain")
    if not isinstance(domain, str) or not re.fullmatch(
        r"opf-testnet-rofl-[0-9]+\.rofl\.app", domain
    ):
        raise ValueError("Missing or unexpected OPF testnet proxy")
    return domain


def current_build(replicas: list[dict], probe: dict, node_id: str) -> dict:
    """A restart can leave the specific previous RAK registered until epoch expiry."""
    previous = probe.get("previous", [])
    if "superseded" in probe:
        previous = [dict(probe["superseded"], node=node_id)]
    known = {(r["node"], r["rak"], r["marker"]) for r in previous}
    current = []
    seen = set()
    for replica in replicas:
        marker = (replica.get("metadata") or {}).get(MARKER)
        rak = replica["rak"]
        if replica["node_id"] != node_id or rak in seen:
            raise ValueError("Unexpected probe node or duplicate runtime key")
        seen.add(rak)
        if marker == probe["marker"]:
            if any(rak == r["rak"] for r in previous):
                raise ValueError("Superseded runtime advertised the current marker")
            current.append(replica)
        elif (node_id, rak, marker) not in known:
            raise ValueError("Unknown probe registration during upgrade")
    if len(current) != 1:
        raise ValueError("Expected exactly one current build registration")
    return current[0]


def verifier_identity(record: dict, raw: bytes) -> dict:
    verify_registration(raw, record["hash"], record["body"])
    meta = record["body"]["metadata"]
    cert = meta["net.oasis.app.cert"]
    signer = meta["net.oasis.app.verifier"]
    if not re.fullmatch("[0-9a-f]{64}", cert) or not re.fullmatch(
        "0x[0-9a-f]{40}", signer
    ):
        raise ValueError("Expected the ephemeral certificate digest and EVM address")
    return {"cert": cert, "verifier": signer, "registrationSignatureVerified": True}


def replay_probe(receipt: Path) -> dict:
    """Recheck signed hardware evidence without relying on a still-live replica."""
    probe = json.loads((receipt.parent / "probe.json").read_text())
    record = json.loads(receipt.read_text())
    return verify_archive(receipt.parent, probe, record)


def verify_archive(
    directory: Path, probe: dict, record: dict, *, testnet_policy: bool = False
) -> dict:
    body = record["body"]
    if (
        body["app"] != probe["appId"]
        or body["metadata"]["net.oasis.app.probe"] != probe["marker"]
    ):
        raise ValueError("Wrong app or build marker")
    check_provider_label(body, PROVIDERS["testnet"][0], probe["machineId"])
    details = {}
    if (
        probe.get("kind") == "pending-pair"
        or CLOCK in body["metadata"]
        or "clockChallenge" in probe
        or "registrationTx" in probe
    ):
        if record["hash"] != probe["registrationTx"]:
            raise ValueError("Wrong archived transaction")
        verify_deployment(directory, probe, PROVIDERS["testnet"][0])
        raw = (directory / "registration.cbor").read_bytes()
        if probe.get("kind") == "pending-pair":
            details["testnetVerifier"] = verifier_identity(record, raw)
        else:
            details["publicSteam"] = check_clock(probe, record, raw)
    result = check_quote(
        body["ect"],
        probe["expectedEnclaves"],
        testnet_probe=not testnet_policy,
        testnet_policy=testnet_policy,
    )
    if (
        result["sha256"]
        != hashlib.sha256((directory / "runtime-quote.bin").read_bytes()).hexdigest()
    ):
        raise ValueError("Saved quote differs from the registered evidence")
    return {
        "scope": "Archived testnet evidence with local pins and fresh Intel collateral. No live state, consensus or current freshness check.",
        **details,
        "providerLabelVerified": True,
        "freshClientChallenge": False,
        "escrowWorkloadVerified": False,
        **result,
    }


def registered_replica(body: dict) -> dict:
    cap = body["ect"]["capability_tee"]
    return {
        "app": body["app"],
        "node_id": body["ect"]["node_endorsement"]["public_key"],
        "rak": cap["rak"],
        "rek": cap["rek"],
        "expiration": body["expiration"],
        "extra_keys": body.get("extra_keys", []),
        "metadata": body["metadata"],
    }


def upgraded_runtime(
    directory: Path, pins: dict, replicas: list[dict], node_id: str
) -> dict:
    """A deployment command can leave the two previous signed runtimes listed."""
    if "previous" in pins or "superseded" in pins:
        raise ValueError("An upgrade requires complete previous receipts")
    receipts = pins["supersededReceipts"]
    if set(receipts) != {"expired", "pre-upgrade"}:
        raise ValueError("Expected both pinned registrations")
    remaining = list(replicas)
    predecessors = []
    for name, machine_id in (
        ("expired", pins["expiredMachineId"]),
        ("pre-upgrade", pins["machineId"]),
    ):
        record = json.loads((directory / (name + ".json")).read_text())
        if record["hash"] != receipts[name]:
            raise ValueError("Unexpected old registration")
        body = record["body"]
        verifier_identity(record, (directory / (name + ".cbor")).read_bytes())
        check_provider_label(body, PROVIDERS["testnet"][0], machine_id)
        replica = registered_replica(body)
        if (
            replica["app"] != pins["appId"]
            or replica["metadata"][MARKER] == pins["marker"]
        ):
            raise ValueError("Unexpected predecessor build")
        if name == "pre-upgrade" and replica["node_id"] != node_id:
            raise ValueError("Upgrade changed machine node")
        predecessors.append(replica)
        if replica in remaining:
            remaining.remove(replica)
    current = current_build(remaining, pins, node_id)
    if current["app"] != pins["appId"]:
        raise ValueError("Unexpected upgraded application")
    for old in predecessors:
        if (
            old["rak"] == current["rak"]
            or old["rek"] == current["rek"]
            or old["metadata"]["net.oasis.app.cert"]
            == current["metadata"]["net.oasis.app.cert"]
            or old["metadata"]["net.oasis.app.verifier"]
            != current["metadata"]["net.oasis.app.verifier"]
        ):
            raise ValueError("Expected a new runtime with the original signer")
    return current


def upgraded_lease(
    directory: Path, pins: dict, replicas: list[dict], machine: dict
) -> dict:
    """Match the old registration to a rental that ended before this one."""
    provider = PROVIDERS["testnet"][0]
    verify_deployment(directory, pins, provider)
    selected = upgraded_runtime(directory, pins, replicas, machine["node_id"])
    expired = json.loads((directory / "expired.json").read_text())
    removed = prior_rental(
        pins["expiredMachineId"], indexed_round(expired, "rofl.Register")
    )
    if (
        not 0 < removed["paid_until"] <= machine["paid_from"] <= time.time()
        or removed["provider"] != provider
        or removed["id"] != pins["expiredMachineId"]
        or removed["admin"] != pins["admin"]
        or removed["deployment"]["app_id"] != pins["appId"]
        or removed["node_id"] != registered_replica(expired["body"])["node_id"]
    ):
        raise ValueError("Expected an expired predecessor rental")
    return selected


def restarted_build(
    replicas: list[dict], probe: dict, node_id: str, previous: dict
) -> dict:
    """Exclude at most one exact, already verified pre-restart registration."""
    if previous["app"] != probe["appId"] or previous["node_id"] != node_id:
        raise ValueError("Previous boot was on another application or node")
    return successor(replicas, probe, node_id, previous)


def successor(replicas: list[dict], probe: dict, node_id: str, previous: dict) -> dict:
    """Exclude only a fully matched, independently verified predecessor."""
    remaining = list(replicas)
    if previous in remaining:
        remaining.remove(previous)
    if any(r["rak"] == previous["rak"] for r in remaining):
        raise ValueError("Duplicate or changed previous registration")
    current = current_build(remaining, probe, node_id)
    before, after = previous["metadata"], current["metadata"]
    if (
        current["app"] != previous["app"]
        or current["rek"] == previous["rek"]
        or after["net.oasis.app.cert"] == before["net.oasis.app.cert"]
        or after["net.oasis.app.verifier"] != before["net.oasis.app.verifier"]
        or before[MARKER] != probe["marker"]
    ):
        raise ValueError("Expected new boot keys and the original verifier")
    return current


def previous_registration(
    receipt: Path, probe: dict, *, testnet_policy: bool = False
) -> tuple[dict, dict, dict]:
    pins = json.loads((receipt.parent / "probe.json").read_text())
    record = json.loads(receipt.read_text())
    if pins != dict(probe, registrationTx=record["hash"]):
        raise ValueError("Previous boot was for another pinned deployment")
    checked = verify_archive(
        receipt.parent, pins, record, testnet_policy=testnet_policy
    )
    return registered_replica(record["body"]), checked, record


def accepted_boots(earlier: dict, current: dict, *, testnet_policy: bool) -> bool:
    if current["signedHeight"] <= earlier["signedHeight"]:
        raise ValueError("Expected a later signed attestation height")
    accept = testnet_platform if testnet_policy else strict_platform
    return accept(earlier) and accept(current)


def check_boot_progress(
    earlier: dict, current: dict, *, archive: bool = False, testnet_policy: bool = False
) -> None:
    if archive and testnet_policy:
        raise ValueError("Archive diagnostics cannot select a live policy")
    passed = accepted_boots(earlier, current, testnet_policy=testnet_policy)
    if archive:
        if any(
            boot["testnetDiagnostics"]["matchesTestnetProfile"] is not True
            for boot in (earlier, current)
        ):
            raise ValueError("Unexpected historical testnet platform")
    elif not passed:
        name = TESTNET_POLICY if testnet_policy else "strict"
        raise ValueError(f"Both live boots must pass {name} platform checks")


def testnet_nexus(path: str) -> dict:
    host = PROVIDERS["testnet"][2]
    url = f"https://{host}/v1/sapphire/{path}"
    return json.loads(
        subprocess.check_output(["curl", "-qfsS", "--max-time", "20", url])
    )


def indexed_round(record: dict, method: str, *, machine: str | None = None) -> int:
    """Check chronology against testnet Nexus. A signed body alone has no round."""
    digest = record["hash"]
    if not re.fullmatch("[0-9a-f]{64}", digest):
        raise ValueError("Invalid transaction hash")
    (tx,) = testnet_nexus(f"transactions/{digest}")["transactions"]
    if (
        tx["method"] != method
        or tx["success"] is not True
        or any(tx[k] != record[k] for k in ("hash", "round", "index", "timestamp"))
    ):
        raise ValueError("Archive differs from the indexed Sapphire transaction")
    if machine is not None:
        result = cbor2.loads(base64.b64decode(tx["raw_result"], validate=True))
        if result != {"ok": bytes.fromhex(machine)}:
            raise ValueError("Rental result differs from the signed machine label")
    return tx["round"]


def same_build_new_rental(previous: dict, pins: dict) -> None:
    changed = {"machineId", "deploymentTx"}
    if "registrationTx" in pins:
        changed.add("registrationTx")
    else:
        previous = {k: v for k, v in previous.items() if k != "registrationTx"}
    if (
        previous.get("kind") != "pending-pair"
        or any(previous[k] == pins[k] for k in changed)
        or previous.keys() != pins.keys()
        or any(previous[k] != pins[k] for k in previous.keys() - changed)
    ):
        raise ValueError("Expected a new rental and registration of the same build")


def prior_rental(machine_id: str, registration_round: int) -> dict:
    """The market can delete a machine while its final registration is listed."""
    provider = PROVIDERS["testnet"][0]
    if not re.fullmatch("[0-9a-f]{16}", machine_id):
        raise ValueError("Invalid predecessor machine ID")
    machine = testnet_nexus(f"roflmarket_providers/{provider}/instances/{machine_id}")
    if machine["removed"] is False:
        return json.loads(
            oasis("testnet", "rofl", "machine", "show", f"{provider}:{machine_id}")
        )["machine"]
    if machine["removed"] is not True:
        raise ValueError("Unknown previous rental state")
    # Search recent removals only. Missing or ambiguous evidence stops the handover.
    target = bytes.fromhex(machine_id)
    rows = testnet_nexus("events?type=roflmarket.instance_removed&limit=100")["events"]
    (event,) = (
        row
        for row in rows
        if row["type"] == "roflmarket.instance_removed"
        and row["body"] == {"id": list(target), "provider": provider}
    )
    removed = event["round"]
    paid_until = datetime.fromisoformat(machine["paid_until"])
    timestamp = datetime.fromisoformat(event["timestamp"])
    if (
        type(removed) is not int
        or removed <= registration_round
        or paid_until.tzinfo is None
        or timestamp.tzinfo is None
        or paid_until > timestamp
        or not re.fullmatch("[0-9a-f]{64}", event["tx_hash"])
    ):
        raise ValueError("Invalid previous lease removal chronology")
    block = json.loads(
        oasis("testnet", "paratime", "show", "events", "--round", str(removed))
    )
    # Oasis SDK roflmarket.InstanceRemovedEventCode.
    removal_code = 8
    found = []
    for row in block:
        if (
            row["module"] != "roflmarket"
            or row["code"] != removal_code
            or row["tx_hash"] != event["tx_hash"]
        ):
            continue
        for body in cbor2.loads(base64.b64decode(row["data"], validate=True)):
            address = bech32_encode("oasis", convertbits(body["provider"], 8, 5))
            if address == provider and body["id"] == target:
                found.append(body)
    if len(found) != 1:
        raise ValueError("Missing or ambiguous runtime removal for previous lease")
    return dict(machine, paid_until=paid_until.timestamp(), removalRound=removed)


def replacement_lease(
    replicas: list[dict],
    pins: dict,
    node_id: str,
    prior_pins: dict,
    prior: dict,
    machine: dict,
    paid_from: int,
) -> dict:
    """A lease may end before its last ROFL registration disappears."""
    same_build_new_rental(prior_pins, pins)
    if (
        machine["id"] != prior_pins["machineId"]
        or machine["provider"] != PROVIDERS["testnet"][0]
        or machine["admin"] != prior_pins["admin"]
        or machine["node_id"] != prior["node_id"]
        or machine["deployment"]["app_id"] != pins["appId"]
        or machine["deployment"]["manifest_hash"] != pins["manifestHash"]
        or prior["app"] != pins["appId"]
        or not 0 < machine["paid_until"] <= paid_from <= time.time()
        or len(replicas) != 1 + int(prior in replicas)
    ):
        raise ValueError("Previous registration must match the expired testnet rental")
    return successor(replicas, pins, node_id, prior)


def check_new_lease(
    previous: dict, old_body: dict, pins: dict, body: dict, certificate: bytes
) -> None:
    """Compare two independently verified registrations. No live authorisation."""
    if "registrationTx" not in pins:
        raise ValueError("Missing archived registration hash")
    same_build_new_rental(previous, pins)
    before, after = registered_replica(old_body), registered_replica(body)
    if (
        before["app"] != previous["appId"]
        or after["app"] != pins["appId"]
        or before["rak"] == after["rak"]
        or before["rek"] == after["rek"]
        or before["metadata"]["net.oasis.app.verifier"]
        != after["metadata"]["net.oasis.app.verifier"]
    ):
        raise ValueError("Expected new runtime keys and the original verifier address")
    digest = hashlib.sha256(certificate).hexdigest()
    if (
        digest != after["metadata"]["net.oasis.app.cert"]
        or digest == before["metadata"]["net.oasis.app.cert"]
    ):
        raise ValueError("Expected the new certificate from the signed registration")


def replay_lease(directory: Path) -> dict:
    """Compare the signed registrations from two leases of the same application."""
    first = directory / "previous"
    if not first.is_dir():
        # The original cold-boot archive shares the preceding restart receipt.
        first = directory.parent / "2026-12-14-restart" / "after"
    old = json.loads((first / "probe.json").read_text())
    prior = json.loads((first / "registration.json").read_text())
    pins = json.loads((directory / "probe.json").read_text())
    deploy = json.loads((directory / "deployment.json").read_text())
    record = json.loads((directory / "registration.json").read_text())
    if deploy["hash"] != pins["deploymentTx"]:
        raise ValueError("Wrong rental transaction")
    earlier = verify_archive(first, old, prior, testnet_policy=True)
    current = verify_archive(directory, pins, record, testnet_policy=True)
    check_new_lease(
        old,
        prior["body"],
        pins,
        record["body"],
        (directory / "server.der").read_bytes(),
    )
    if current["signedHeight"] <= earlier["signedHeight"]:
        raise ValueError("Expected a later signed attestation height")
    before = indexed_round(prior, "rofl.Register")
    rented = indexed_round(
        deploy, "roflmarket.InstanceCreate", machine=pins["machineId"]
    )
    after = indexed_round(record, "rofl.Register")
    if not before < rented < after:
        raise ValueError("Wrong rental or registration order")
    return {
        "scope": "Sapphire testnet archive. Verify the escrow refund separately.",
        "machineIds": [old["machineId"], pins["machineId"]],
        "sameProviderNode": prior["body"]["ect"]["node_endorsement"]["public_key"]
        == record["body"]["ect"]["node_endorsement"]["public_key"],
        "rounds": [before, rented, after],
        "signedHeights": [earlier["signedHeight"], current["signedHeight"]],
        "registeredSigner": current["testnetVerifier"]["verifier"],
        "newCertificateAndRuntimeKeys": True,
        "certificateSha256": current["testnetVerifier"]["cert"],
        "testnetPolicy": TESTNET_POLICY,
        "testnetPoliciesPassed": [testnet_platform(earlier), testnet_platform(current)],
        "strictPoliciesPassed": [strict_platform(earlier), strict_platform(current)],
        "blockingPckFlags": [blocking_pck_flags(earlier), blocking_pck_flags(current)],
        "pck": current["pck"],
        "authorizesEscrowPayment": False,
    }


def replay_restart(directory: Path) -> dict:
    """Recheck both TDX registrations, the restart command and its position."""
    after = directory / "after"
    pins = json.loads((after / "probe.json").read_text())
    if pins.get("kind") != "pending-pair":
        raise ValueError("Expected a pending-pair testnet deployment")
    record = json.loads((after / "registration.json").read_text())
    current = verify_archive(after, pins, record)
    active = registered_replica(record["body"])
    before = directory / "before" / "registration.json"
    previous, earlier, original = previous_registration(before, pins)
    restarted_build([previous, active], pins, active["node_id"], previous)
    check_boot_progress(earlier, current, archive=True)
    command = json.loads((directory / "restart.json").read_text())
    verify_restart(
        directory / "restart.cbor",
        command["hash"],
        pins["machineId"],
        PROVIDERS["testnet"][0],
    )
    chain = json.loads((directory / "sapphire.json").read_text())
    first = indexed_round(original, "rofl.Register")
    restart = indexed_round(command, "roflmarket.InstanceExecuteCmds")
    second = indexed_round(record, "rofl.Register")
    blocks = {a["action"]: a["block"] for a in chain["actions"]}
    if (
        chain["chainId"] != 23295
        or chain["signer"] != current["testnetVerifier"]["verifier"]
    ):
        raise ValueError("Wrong testnet chain or signer")
    funded, refunded = blocks["fundAndBind"], blocks["resolveByAgreement"]
    if not first < funded < restart < second < refunded:
        raise ValueError("Wrong testnet restart sequence")
    return {
        "scope": "Intel collateral, local deployment pins and Nexus. Check EVM receipts separately.",
        "rounds": [first, restart, second],
        "signedHeights": [earlier["signedHeight"], current["signedHeight"]],
        "verifier": chain["signer"],
        "newCertificateAndRuntimeKeys": True,
        "strictPoliciesPassed": [strict_platform(earlier), strict_platform(current)],
        "blockingPckFlags": [blocking_pck_flags(earlier), blocking_pck_flags(current)],
        "authorizesEscrowPayment": False,
    }


def main(
    network: str,
    probe_file: Path | None = None,
    previous_boot: Path | None = None,
    *,
    testnet_policy: bool = False,
    previous_lease: Path | None = None,
) -> dict:
    provider_id, scheduler_id, host = PROVIDERS[network]
    probe = json.loads(probe_file.read_text()) if probe_file is not None else None
    if previous_lease and (
        network != "testnet"
        or previous_boot
        or not probe
        or probe.get("kind") != "pending-pair"
    ):
        raise ValueError("Previous lease requires a separate testnet trade probe")
    if testnet_policy and (
        network != "testnet"
        or (
            probe_file is not None
            and (not probe or probe.get("kind") != "pending-pair")
        )
    ):
        raise ValueError(
            "Custom policy requires the Sapphire testnet scheduler or trade verifier"
        )
    if previous_boot and (not probe or probe.get("kind") != "pending-pair"):
        raise ValueError("Previous boot requires a pending-pair testnet probe")
    app_id = scheduler_id if probe is None else probe["appId"]
    if probe is not None and (
        network != "testnet"
        or not re.fullmatch("rofl1[a-z0-9]{40}", app_id)
        or not re.fullmatch("[0-9a-f]{32}", probe["marker"])
        or not re.fullmatch("[0-9a-f]{16}", probe["machineId"])
    ):
        raise ValueError("Expected the local Sapphire testnet probe manifest")
    txs_url = f"https://{host}/v1/sapphire/rofl_apps/{app_id}/instance_transactions"
    provider = json.loads(oasis(network, "rofl", "provider", "show", provider_id))
    state = json.loads(oasis(network, "rofl", "show", app_id))
    if provider["scheduler_app"] != scheduler_id or state["app"]["id"] != app_id:
        raise ValueError("Unexpected provider or application")
    allowed = state["app"]["policy"]["enclaves"]
    if probe is not None:
        if state["app"]["admin"] != probe["admin"] or sorted(allowed) != sorted(
            probe["expectedEnclaves"]
        ):
            raise ValueError("On-chain app differs from local admin or measurements")
        allowed = probe["expectedEnclaves"]
        machine = json.loads(
            oasis(
                network,
                "rofl",
                "machine",
                "show",
                f"{provider_id}:{probe['machineId']}",
            )
        )["machine"]
        if (
            machine["admin"] != probe["admin"]
            or machine["id"] != probe["machineId"]
            or machine["provider"] != provider_id
            or machine["deployment"]["app_id"] != app_id
            or machine["deployment"]["manifest_hash"] != probe["manifestHash"]
            or machine["status"] != 1
            or machine["paid_until"] <= time.time()
        ):
            raise ValueError("Unexpected or expired Sapphire testnet machine")
    replicas = state.get("replicas") or []
    earlier = None
    if probe is not None:
        if probe.get("deploymentMethod") == "roflmarket.InstanceExecuteCmds":
            if previous_boot or previous_lease or probe["kind"] != "pending-pair":
                raise ValueError("Conflicting upgrade expectations")
            selected = upgraded_lease(probe_file.parent, probe, replicas, machine)
        elif previous_lease:
            old_dir = previous_lease.parent
            old = json.loads((old_dir / "probe.json").read_text())
            prior = json.loads(previous_lease.read_text())
            earlier = verify_archive(old_dir, old, prior, testnet_policy=testnet_policy)
            prior_machine = prior_rental(
                old["machineId"], indexed_round(prior, "rofl.Register")
            )
            selected = replacement_lease(
                replicas,
                probe,
                machine["node_id"],
                old,
                registered_replica(prior["body"]),
                prior_machine,
                machine["paid_from"],
            )
        elif previous_boot:
            previous, earlier, _ = previous_registration(
                previous_boot, probe, testnet_policy=testnet_policy
            )
            selected = restarted_build(replicas, probe, machine["node_id"], previous)
        else:
            selected = current_build(replicas, probe, machine["node_id"])
        others = len(replicas) - 1
        replicas = [selected]
        if ("clockChallenge" in probe or CLOCK in selected["metadata"]) and (
            state["app"]["metadata"].get("env.PROBE_CHALLENGE")
            != probe["clockChallenge"]
            or CLOCK not in selected["metadata"]
        ):
            raise ValueError("Unmatched on-chain challenge or missing result")
    pending = {r["node_id"]: r for r in replicas}
    if not pending or len(pending) != len(replicas):
        raise ValueError("Expected distinct active application nodes")
    listed = set(provider["nodes"])
    missing = sorted(listed - pending.keys()) if probe is None else []
    unlisted = sorted(pending.keys() - listed)
    if probe is not None and (unlisted or set(pending) != {machine["node_id"]}):
        raise ValueError("Probe replica does not match the rented machine's node")
    response = subprocess.check_output(
        ["curl", "-qfsS", "--max-time", "20", txs_url + "?limit=10"], text=True
    )
    txs = json.loads(response)["transactions"]
    checks = []
    for tx in txs:
        if tx["method"] != "rofl.Register" or tx["success"] is not True:
            continue
        body = registration(network, tx)
        node = body["ect"]["node_endorsement"]["public_key"]
        if node not in pending or body["app"] != app_id:
            continue
        cap = body["ect"]["capability_tee"]
        current = pending[node]
        if (cap["rak"], cap["rek"], body["expiration"]) != (
            current["rak"],
            current["rek"],
            current["expiration"],
        ):
            continue
        if probe is not None:
            metadata = body.get("metadata") or {}
            if metadata.get(MARKER) != probe["marker"] or metadata.get(
                CLOCK
            ) != current["metadata"].get(CLOCK):
                continue
            check_provider_label(body, provider_id, probe["machineId"])
        checked = check_quote(body["ect"], allowed, testnet_policy=testnet_policy)
        receipt = {k: tx[k] for k in ("round", "index", "hash", "timestamp")}
        if probe is not None and (
            CLOCK in body["metadata"] or "clockChallenge" in probe
        ):
            raw = fetch_signed_registration(tx["round"], tx["index"])
            checked["publicSteam"] = check_clock(probe, dict(receipt, body=body), raw)
        if probe is not None and probe.get("kind") == "pending-pair":
            if registered_replica(body) != current:
                raise ValueError("Unmatched verifier registration")
            verify_deployment(probe_file.parent, probe, provider_id)
            raw = fetch_signed_registration(tx["round"], tx["index"])
            record = dict(receipt, body=body)
            checked["testnetVerifier"] = verifier_identity(record, raw)
            checked["leaseEndsAt"] = machine["paid_until"]
            scheduler = json.loads(oasis(network, "rofl", "show", scheduler_id))
            if scheduler["app"]["id"] != scheduler_id:
                raise ValueError("Unexpected proxy scheduler")
            checked["proxyDomain"] = testnet_proxy_domain(
                scheduler["replicas"], machine["node_id"]
            )
            if previous_lease:
                checked["expiredLease"] = {
                    "machineId": old["machineId"],
                    "registration": prior["hash"],
                    "paidUntil": prior_machine["paid_until"],
                    "removalRound": prior_machine.get("removalRound"),
                    "replacedAt": machine["paid_from"],
                    "sameProviderNode": prior_machine["node_id"] == machine["node_id"],
                    "sameRegisteredSigner": True,
                }
        checks.append(
            dict(
                receipt,
                node=node,
                listedByProvider=node in listed,
                rak=cap["rak"],
                registrationSignerMatched=True,
                **(
                    {"machineId": probe["machineId"], "providerLabelVerified": True}
                    if probe is not None
                    else {"schedulerPolicyMatch": True}
                ),
                **checked,
            )
        )
        del pending[node]
        if not pending:
            break
    if pending:
        raise ValueError(
            "Could not match all current registrations. Retry after Nexus syncs."
        )
    acceptable = testnet_platform if testnet_policy else strict_platform
    if earlier is not None:
        (latest,) = checks
        passed = accepted_boots(earlier, latest, testnet_policy=testnet_policy)
    else:
        passed = all(acceptable(c) for c in checks)
    return {
        "network": f"Sapphire {network}",
        "provider": provider_id,
        "scheduler": scheduler_id,
        "appId": app_id,
        "source": txs_url,
        "scope": "Public ROFL registrations from RPC and Nexus. No local consensus verification.",
        "localMeasurementsAndMarkerMatch": True if probe is not None else None,
        "supersededRegistrations": others if probe is not None else None,
        "providerNodesWithoutReplica": missing if probe is None else None,
        "replicasOutsideListing": unlisted,
        "providerNodeSetMatches": not (missing or unlisted) if probe is None else None,
        "checks": checks,
        "platformPolicy": TESTNET_POLICY if testnet_policy else "strict",
        "previousRegistrationPassed": acceptable(earlier)
        if earlier is not None
        else None,
        "allStrictPoliciesPassed": all(strict_platform(c) for c in checks)
        and (earlier is None or strict_platform(earlier)),
        "selectedPolicyPassed": passed,
        "freshClientChallenge": False,
        "escrowWorkloadVerified": False,
        "authorizesEscrowPayment": False,
    }


def provider_screen(
    report: dict, providers: list[dict], *, testnet_policy: bool = False
) -> dict:
    """Match checked scheduler replicas to advertised nodes, without renting."""
    if testnet_policy and (
        report["network"] != "Sapphire testnet"
        or report["scheduler"] != PROVIDERS["testnet"][1]
    ):
        raise ValueError(
            "Custom platform policy requires the Sapphire testnet scheduler"
        )
    acceptable = testnet_platform if testnet_policy else strict_platform
    observed = {c["node"]: c for c in report["checks"]}
    if len(observed) != len(report["checks"]):
        raise ValueError("Duplicate scheduler node")
    rows = []
    candidates = []
    for provider in providers:
        if not provider["offers_count"]:
            continue
        same_scheduler = provider["scheduler_app"] == report["scheduler"]
        nodes = []
        for node in provider["nodes"]:
            check = observed.get(node) if same_scheduler else None
            if check is None:
                nodes.append({"node": node, "result": "unknown"})
                continue
            passed = acceptable(check)
            appraisal = check.get("testnetPolicy")
            reason = check.get("strictPolicyRejection")
            if testnet_policy:
                reason = (
                    appraisal.get("rejection")
                    if isinstance(appraisal, dict)
                    else "Missing testnet appraisal"
                )
            nodes.append(
                {
                    "node": node,
                    "result": "pass" if passed else "rejected",
                    "transaction": check["hash"],
                    "verifiedAt": check["verifiedAt"],
                    "quoteSha256": check["sha256"],
                    "tcbStatus": check.get("tcbStatus"),
                    "advisories": check.get("advisories"),
                    "pck": check.get("pck"),
                    "blockingPckFlags": blocking_pck_flags(check),
                    "rejection": None
                    if passed
                    else reason
                    or "Incomplete evidence or unacceptable platform status",
                    **(
                        {
                            "testnetPolicy": appraisal,
                            "strictPolicyRejection": check.get("strictPolicyRejection"),
                        }
                        if testnet_policy
                        else {}
                    ),
                }
            )
        if nodes and all(n["result"] == "pass" for n in nodes):
            candidates.append(provider["address"])
        rows.append({"provider": provider["address"], "nodes": nodes})
    return {
        "network": report["network"],
        "platformPolicy": TESTNET_POLICY if testnet_policy else "strict",
        "scheduler": report["scheduler"],
        "source": report["source"],
        "scope": "Scheduler screening only. Reverify the rented workload and signer.",
        "providers": rows,
        "candidatesForWorkloadCheck": candidates,
        "escrowWorkloadVerified": False,
        "authorizesEscrowPayment": False,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--network", choices=PROVIDERS, default="testnet")
    parser.add_argument(
        "--testnet-policy",
        action="store_true",
        help="Apply the Sapphire test-token policy to a live testnet provider screen or trade probe",
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--providers",
        action="store_true",
        help="Screen the provider listings against the pinned scheduler",
    )
    mode.add_argument(
        "--probe", type=Path, help="Local testnet measurements and public build marker"
    )
    mode.add_argument("--replay", type=Path, help="Archived testnet registration.json")
    mode.add_argument(
        "--replay-restart", type=Path, help="Testnet restart archive directory"
    )
    mode.add_argument(
        "--replay-lease", type=Path, help="Testnet cold boot archive directory"
    )
    earlier = parser.add_mutually_exclusive_group()
    earlier.add_argument(
        "--previous-lease",
        type=Path,
        help="Last signed registration.json of an expired trade verifier rental",
    )
    earlier.add_argument(
        "--previous-boot", type=Path, help="Verified pre-restart registration.json"
    )
    args = parser.parse_args()
    if args.previous_lease and not args.probe:
        parser.error("--previous-lease requires --probe")
    if args.testnet_policy and (
        args.network != "testnet" or not (args.providers or args.probe)
    ):
        parser.error(
            "--testnet-policy requires Sapphire testnet with --providers or --probe"
        )
    if args.previous_boot and not args.probe:
        parser.error("--previous-boot requires --probe")
    if (
        args.replay or args.replay_restart or args.replay_lease
    ) and args.network != "testnet":
        parser.error("Archived probe receipts are testnet only")
    if args.replay_lease:
        result = replay_lease(args.replay_lease)
    elif args.replay_restart:
        result = replay_restart(args.replay_restart)
    elif args.replay:
        result = replay_probe(args.replay)
    else:
        result = main(
            args.network,
            args.probe,
            args.previous_boot,
            testnet_policy=args.testnet_policy,
            previous_lease=args.previous_lease,
        )
    rejected = False
    if args.providers:
        listings = json.loads(oasis(args.network, "rofl", "provider", "list"))
        result = provider_screen(result, listings, testnet_policy=args.testnet_policy)
        rejected = not result["candidatesForWorkloadCheck"]
    elif "selectedPolicyPassed" in result:
        rejected = not result["selectedPolicyPassed"]
    print(json.dumps(result, indent=2))
    if rejected:
        raise SystemExit(2)
