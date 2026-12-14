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
verify_dcap = runpy.run_path(str(Path(__file__).with_name("check-tdx.py")))[
    "verify_dcap"
]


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


def check_quote(ect: dict, allowed: list[str], *, testnet_probe: bool = False) -> dict:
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
        verify_dcap(attestation["quote"]["pcs"]["quote"], explain_testnet=testnet_probe)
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


def verify_archive(directory: Path, probe: dict, record: dict) -> dict:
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
    result = check_quote(body["ect"], probe["expectedEnclaves"], testnet_probe=True)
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


def restarted_build(
    replicas: list[dict], probe: dict, node_id: str, previous: dict
) -> dict:
    """Exclude at most one exact, already verified pre-restart registration."""
    if previous["app"] != probe["appId"] or previous["node_id"] != node_id:
        raise ValueError("Previous boot was on another application or node")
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


def previous_registration(receipt: Path, probe: dict) -> tuple[dict, dict, dict]:
    pins = json.loads((receipt.parent / "probe.json").read_text())
    record = json.loads(receipt.read_text())
    if pins != dict(probe, registrationTx=record["hash"]):
        raise ValueError("Previous boot was for another pinned deployment")
    checked = verify_archive(receipt.parent, pins, record)
    return registered_replica(record["body"]), checked, record


def strict_platform(check: dict) -> bool:
    # These are the verified results of verify_dcap, never caller claims.
    return (
        check.get("strictPolicyPassed") is True
        and check["strictPolicyRejection"] is None
        and check["tcbStatus"] == "UpToDate"
        and check["advisories"] == []
    )


def check_boot_progress(earlier: dict, current: dict, *, archive: bool = False) -> None:
    if current["signedHeight"] <= earlier["signedHeight"]:
        raise ValueError("Expected a later signed attestation height")
    for boot in (earlier, current):
        if archive:
            if boot["testnetDiagnostics"]["matchesTestnetProfile"] is not True:
                raise ValueError("Unexpected historical testnet platform")
        elif not strict_platform(boot):
            raise ValueError("Both live boots must pass strict platform checks")


def indexed_round(record: dict, method: str, *, machine: str | None = None) -> int:
    """Check chronology against testnet Nexus. A signed body alone has no round."""
    digest = record["hash"]
    if not re.fullmatch("[0-9a-f]{64}", digest):
        raise ValueError("Invalid transaction hash")
    host = PROVIDERS["testnet"][2]
    url = f"https://{host}/v1/sapphire/transactions/{digest}"
    raw = subprocess.check_output(["curl", "-qfsS", "--max-time", "20", url])
    (tx,) = json.loads(raw)["transactions"]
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


def check_new_lease(
    previous: dict, old_body: dict, pins: dict, body: dict, certificate: bytes
) -> None:
    """Compare two independently verified registrations. No live authorisation."""
    changed = {"machineId", "deploymentTx", "registrationTx"}
    if (
        previous.get("kind") != "pending-pair"
        or any(previous[k] == pins[k] for k in changed)
        or previous.keys() != pins.keys()
        or any(previous[k] != pins[k] for k in previous.keys() - changed)
    ):
        raise ValueError("Expected a new rental and registration of the same build")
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
    previous = directory.parent / "2026-12-14-restart"
    first = previous / "after"
    old = json.loads((first / "probe.json").read_text())
    prior = json.loads((first / "registration.json").read_text())
    pins = json.loads((directory / "probe.json").read_text())
    deploy = json.loads((directory / "deployment.json").read_text())
    record = json.loads((directory / "registration.json").read_text())
    if deploy["hash"] != pins["deploymentTx"]:
        raise ValueError("Wrong rental transaction")
    earlier = verify_archive(first, old, prior)
    current = verify_archive(directory, pins, record)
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
        "strictPoliciesPassed": [strict_platform(earlier), strict_platform(current)],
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
        "strictPoliciesPassed": [
            earlier["strictPolicyPassed"],
            current["strictPolicyPassed"],
        ],
        "authorizesEscrowPayment": False,
    }


def main(
    network: str, probe_file: Path | None = None, previous_boot: Path | None = None
) -> dict:
    provider_id, scheduler_id, host = PROVIDERS[network]
    probe = json.loads(probe_file.read_text()) if probe_file is not None else None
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
    if probe is not None:
        if previous_boot:
            previous, earlier, _ = previous_registration(previous_boot, probe)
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
        checked = check_quote(body["ect"], allowed)
        receipt = {k: tx[k] for k in ("round", "index", "hash", "timestamp")}
        if probe is not None and (
            CLOCK in body["metadata"] or "clockChallenge" in probe
        ):
            raw = fetch_signed_registration(tx["round"], tx["index"])
            checked["publicSteam"] = check_clock(probe, dict(receipt, body=body), raw)
        if probe is not None and probe.get("kind") == "pending-pair":
            if registered_replica(body) != current:
                raise ValueError("Unmatched verifier registration")
            if previous_boot:
                check_boot_progress(earlier, checked)
            verify_deployment(probe_file.parent, probe, provider_id)
            raw = fetch_signed_registration(tx["round"], tx["index"])
            record = dict(receipt, body=body)
            checked["testnetVerifier"] = verifier_identity(record, raw)
            checked["leaseEndsAt"] = machine["paid_until"]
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
        "allStrictPoliciesPassed": all(c["strictPolicyPassed"] for c in checks),
        "freshClientChallenge": False,
        "escrowWorkloadVerified": False,
        "authorizesEscrowPayment": False,
    }


def provider_screen(report: dict, providers: list[dict]) -> dict:
    """Match checked scheduler replicas to advertised nodes, without renting."""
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
            nodes.append(
                {
                    "node": node,
                    "result": "pass" if strict_platform(check) else "rejected",
                    "transaction": check["hash"],
                    "verifiedAt": check["verifiedAt"],
                    "quoteSha256": check["sha256"],
                    "tcbStatus": check["tcbStatus"],
                    "advisories": check["advisories"],
                    "pck": check["pck"],
                    "rejection": check["strictPolicyRejection"],
                }
            )
        if nodes and all(n["result"] == "pass" for n in nodes):
            candidates.append(provider["address"])
        rows.append({"provider": provider["address"], "nodes": nodes})
    return {
        "network": report["network"],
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
    parser.add_argument(
        "--previous-boot", type=Path, help="Verified pre-restart registration.json"
    )
    args = parser.parse_args()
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
        result = main(args.network, args.probe, args.previous_boot)
    rejected = False
    if args.providers:
        listings = json.loads(oasis(args.network, "rofl", "provider", "list"))
        result = provider_screen(result, listings)
        rejected = not result["candidatesForWorkloadCheck"]
    elif args.probe:
        rejected = not all(strict_platform(c) for c in result["checks"])
    print(json.dumps(result, indent=2))
    if rejected:
        raise SystemExit(2)
