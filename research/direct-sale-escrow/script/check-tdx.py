# /// script
# requires-python = ">=3.11"
# dependencies = ["dcap-qvl==0.7.1"]
# ///
"""Read-only DCAP diagnostics. A platform check alone cannot authorize escrow."""

import argparse
import asyncio
import hashlib
import json
import secrets
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

import dcap_qvl as dcap

REPORT = "https://proof.t16z.com/reports/62ba84e794cc696c99dc9c3373d0075da085f3664c5bf14e2445710ccf835893"
SHA256 = "b4a1cd624a4c4d92dbd1c3f1c819e3a2273ff83142a642d6fe4575adbf760651"
ORACLE = "c7f1aee5c20871162d1b9e3bb5e0c2da6674d843"
GATEWAY = "https://cloud-api.near.ai/v1/attestation/report"

PCK_FLAGS = ("dynamic_platform", "cached_keys", "smt_enabled")
TESTNET_POLICY = "sapphire-testnet-v1"


def blocking_pck_flags(check: dict) -> list[str]:
    """List every disallowed field even when DCAP stops at the first one."""
    pck = check.get("pck")
    # Only the verifier's explicit tri-state "Undefined" has Processor CA
    # semantics. A missing result or a JSON boolean is not that value.
    return [
        flag
        for flag in PCK_FLAGS
        if not isinstance(pck, dict) or pck.get(flag) not in ("False", "Undefined")
    ]


def strict_platform(check: dict) -> bool:
    """Apply the escrow requirements to DCAP output, never a provider assertion."""
    return (
        check.get("strictPolicyPassed") is True
        and "strictPolicyRejection" in check
        and check["strictPolicyRejection"] is None
        and check.get("tcbStatus") == "UpToDate"
        and check.get("advisories") == []
        and not blocking_pck_flags(check)
    )


def testnet_platform(check: dict) -> bool:
    """A separate DCAP appraisal is mandatory even for the test token."""
    policy = check.get("testnetPolicy")
    pck = check.get("pck")
    return (
        isinstance(policy, dict)
        and policy.get("name") == TESTNET_POLICY
        and policy.get("passed") is True
        and "rejection" in policy
        and policy["rejection"] is None
        and check.get("signatureVerified") is True
        and check.get("modifiedReportDataRejected") is True
        and check.get("tcbStatus") == "UpToDate"
        and check.get("advisories") == []
        and isinstance(pck, dict)
        and all(pck.get(k) in ("True", "False", "Undefined") for k in PCK_FLAGS)
    )


def compare_platform_policies(
    quote: bytes, collateral, timestamp: int, claims: dict
) -> dict:
    """Explain a strict rejection. No payment code consumes this comparison."""
    verifier = dcap.QuoteVerifier()
    flags = {name: claims["platform"]["pck"][name] for name in PCK_FLAGS}
    trials = []
    for mask in range(8):
        policy = dcap.QuotePolicy.strict(timestamp)
        exceptions = []
        options = ("allow_dynamic_platform", "allow_cached_keys", "allow_smt")
        for bit, option in enumerate(options):
            if mask & (1 << bit):
                policy = getattr(policy, option)(True)
                exceptions.append(PCK_FLAGS[bit])
        try:
            verifier.verify_with_policy(quote, collateral, timestamp, policy)
            reason = None
        except ValueError as exc:
            reason = str(exc)
        trials.append(
            {"allow": exceptions, "passed": reason is None, "rejection": reason}
        )
    # Pin this comparison to the observed configuration, including explicit
    # tri-state string values in dcap-qvl 0.7.1. Unknown flags never qualify.
    matched = (
        all(value == "True" for value in flags.values())
        and claims["tcb"]["status"] == "UpToDate"
        and claims["tcb"]["advisory_ids"] == []
        and [i for i, trial in enumerate(trials) if trial["passed"]] == [7]
    )
    return {
        "pck": flags,
        "trials": trials,
        "matchesTestnetProfile": matched,
        "authorizesEscrowPayment": False,
    }


async def verify_dcap(
    quote: bytes, *, explain_testnet: bool = False, testnet_policy: bool = False
) -> tuple[dict, dict]:
    collateral = await asyncio.wait_for(dcap.get_collateral_from_pcs(quote), 30)
    now = datetime.fromtimestamp(time.time(), UTC)
    timestamp = int(now.timestamp())
    result = json.loads(dcap.verify(quote, collateral, timestamp).to_json())
    td = result["report"]["TD10"]
    if quote[:2] != b"\x04\x00" or quote[568:632].hex() != td["report_data"]:
        raise ValueError("Expected a TDX v4 quote")

    # Change the first report-data byte inside the signed TDX v4 report body.
    tampered = bytearray(quote)
    tampered[568] ^= 1
    try:
        dcap.verify(bytes(tampered), collateral, timestamp)
    except ValueError as exc:
        if "signature is invalid" not in str(exc):
            raise
    else:
        raise ValueError("DCAP did not reject modified report data")

    verifier = dcap.QuoteVerifier()
    claims = json.loads(
        verifier.verify_with_policy(
            quote, collateral, timestamp, dcap.QuotePolicy.claims_only(timestamp)
        ).to_json()
    )
    policy = dcap.QuotePolicy.strict(timestamp)
    rejection = None
    try:
        verifier.verify_with_policy(quote, collateral, timestamp, policy)
    except ValueError as exc:
        rejection = str(exc)

    pcs = json.loads(collateral.to_json())
    summary = {
        "sha256": hashlib.sha256(quote).hexdigest(),
        "verifiedAt": now.isoformat(),
        "intelPcsTcbIssued": json.loads(pcs["tcb_info"])["issueDate"],
        "intelPcsQeIssued": json.loads(pcs["qe_identity"])["issueDate"],
        "signatureVerified": True,
        "modifiedReportDataRejected": True,
        "tcbStatus": result["status"],
        "advisories": result["advisory_ids"],
        "pck": {name: claims["platform"]["pck"][name] for name in PCK_FLAGS},
        "strictPolicyPassed": rejection is None,
        "strictPolicyRejection": rejection,
        "mrtd": "0x" + td["mr_td"],
        "rtmr3": "0x" + td["rt_mr3"],
        "authorizesEscrowPayment": False,
    }
    summary["blockingPckFlags"] = blocking_pck_flags(summary)
    summary["strictPlatformPassed"] = strict_platform(summary)
    if testnet_policy:
        # Keep all other DCAP checks, including collateral age and TCB policy.
        profile = (
            dcap.QuotePolicy.strict(timestamp)
            .allow_dynamic_platform(True)
            .allow_cached_keys(True)
            .allow_smt(True)
        )
        reason = None
        try:
            verifier.verify_with_policy(quote, collateral, timestamp, profile)
        except ValueError as exc:
            reason = str(exc)
        summary["testnetPolicy"] = {
            "name": TESTNET_POLICY,
            "passed": reason is None,
            "rejection": reason,
        }
    if explain_testnet:
        comparison = compare_platform_policies(quote, collateral, timestamp, claims)
        if comparison["trials"][0]["rejection"] != rejection:
            raise ValueError("Inconsistent strict DCAP result")
        summary["testnetDiagnostics"] = comparison
    return td, summary


def check_log(event_log: str, td: dict, expected_compose: str) -> str:
    # dstack compact event logs provide digests for boot events. Recompute
    # the application events from the payload instead of trusting their labels.
    registers = [bytes(48)] * 4
    compose_events = []
    for event in json.loads(event_log):
        index = event["imr"]
        if index == 3:
            if event["event_type"] != 0x08000001 or ":" in event["event"]:
                raise ValueError("Unexpected dstack event")
            data = bytes.fromhex(event["event_payload"])
            header = event["event_type"].to_bytes(4, "little")
            digest = hashlib.sha384(
                b":".join([header, event["event"].encode(), data])
            ).digest()
            if event["event"] == "compose-hash":
                compose_events.append(data.hex())
        elif index in (0, 1, 2):
            digest = bytes.fromhex(event["digest"])
        else:
            raise ValueError("Invalid register")
        if len(digest) != 48:
            raise ValueError("Invalid event digest")
        registers[index] = hashlib.sha384(registers[index] + digest).digest()
    if any(mr.hex() != td[f"rt_mr{i}"] for i, mr in enumerate(registers)):
        raise ValueError("Event log differs from signed RTMRs")
    if compose_events != [expected_compose]:
        raise ValueError("Manifest differs from measured application")
    return expected_compose


def bound(report_data: str, signer: str, challenge: bytes) -> bool:
    return report_data == signer + "00" * 12 + challenge.hex()


def check_signer(report_data: str, signer: str, challenge: bytes) -> None:
    if len(signer) != 40 or not bound(report_data, signer, challenge):
        raise ValueError("Signer or nonce missing from authenticated report data")
    changed = bytearray.fromhex(signer)
    changed[0] ^= 1
    if bound(report_data, changed.hex(), challenge):
        raise ValueError("Quote accepted for a different signer")


async def challenge_gateway() -> dict:
    # Only send the algorithm and a fresh nonce. Never send Steam or wallet data.
    nonce = secrets.token_bytes(32)
    url = f"{GATEWAY}?signing_algo=ecdsa&nonce={nonce.hex()}"
    body = await asyncio.to_thread(
        subprocess.check_output,
        ["curl", "-qfsS", "--max-time", "20", "--max-filesize", "1048576", url],
    )
    evidence = json.loads(body)["gateway_attestation"]
    td, summary = await verify_dcap(bytes.fromhex(evidence["intel_quote"]))
    address = evidence["signing_address"].removeprefix("0x").lower()
    if evidence["signing_algo"] != "ecdsa":
        raise ValueError("Unexpected signing algorithm")
    check_signer(td["report_data"], address, nonce)
    if bound(td["report_data"], address, secrets.token_bytes(32)):
        raise ValueError("Quote accepted for a different challenge")
    compose = evidence["info"]["tcb_info"]["app_compose"]
    return {
        "source": GATEWAY,
        "scope": "Independent public gateway only. No JJSKIN workload or Steam data.",
        **summary,
        "signer": "0x" + address,
        "modifiedSignerRejected": True,
        "challenge": nonce.hex(),
        "hasFreshChallenge": True,
        "differentChallengeRejected": True,
        "measuredComposeSha256": check_log(
            evidence["event_log"], td, hashlib.sha256(compose.encode()).hexdigest()
        ),
        "allFourRegistersMatched": True,
    }


async def inspect_archive(path: Path) -> dict:
    quote = path.read_bytes()
    if hashlib.sha256(quote).hexdigest() != SHA256:
        raise ValueError("Expected the published March 2026 quote")
    td, summary = await verify_dcap(quote)
    check_signer(td["report_data"], ORACLE, bytes(32))
    if bound(td["report_data"], ORACLE, secrets.token_bytes(32)):
        raise ValueError("Archived quote accepted for a fresh challenge")
    return {
        "source": REPORT,
        **summary,
        "signer": "0x" + ORACLE,
        "modifiedSignerRejected": True,
        "hasFreshChallenge": False,
    }


async def screen_host(path: Path, challenge: str) -> dict:
    """Compare a provider's raw quote to an independently sent 32-byte nonce."""
    nonce = bytes.fromhex(challenge)
    if len(nonce) != 32 or not any(nonce):
        raise ValueError("Expected a fresh nonzero 32-byte challenge in hex")
    td, result = await verify_dcap(path.read_bytes())
    # Same nonce position as the public gateway. The first 32 bytes belong
    # to the host application and confer no identity in this platform screen.
    report_data = bytes.fromhex(td["report_data"])
    if len(report_data) != 64 or report_data[32:] != nonce:
        raise ValueError("Provider quote did not bind the requested challenge")
    return {
        **result,
        "scope": "Candidate platform only. No workload or signer approval.",
        "challengeMatched": True,
        "escrowWorkloadVerified": False,
    }


async def verify_pair(request: dict) -> dict:
    # Only the independently recomputed commitment, hardware evidence and
    # local policy reach this process. Never send Steam replies to a PCS.
    proof = request["attestation"]
    expected = bytes.fromhex(request["expected"])
    pins = request["policy"]
    if len(expected) != 64 or expected[32:] == bytes(32):
        raise ValueError("Missing nonce or digest")
    td, summary = await verify_dcap(bytes.fromhex(proof["quote"]))
    if td["report_data"] != expected.hex():
        raise ValueError("Steam commitment mismatch")
    if not strict_platform(summary):
        raise ValueError("Rejected by strict platform policy")
    for field in ("mr_td", "rt_mr0", "rt_mr1", "rt_mr2", "rt_mr3"):
        if pins[field] != td[field]:
            raise ValueError("Unexpected verifier measurement")
    check_log(proof["event_log"], td, pins["composeSha256"])
    return {**summary, "steamCommitmentMatched": True, "allFourRegistersMatched": True}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--march-quote", type=Path)
    mode.add_argument("--public-challenge", action="store_true")
    mode.add_argument("--steam-pair", action="store_true")
    mode.add_argument("--host-quote", type=Path, help="Raw provider TDX v4 quote")
    parser.add_argument(
        "--challenge", help="Previously issued 32-byte hex nonce for --host-quote"
    )
    args = parser.parse_args()
    if (args.host_quote is None) != (args.challenge is None):
        parser.error("--host-quote and --challenge must be supplied together")
    if args.steam_pair:
        try:
            result = asyncio.run(verify_pair(json.load(sys.stdin)))
        except (ValueError, RuntimeError, KeyError, OSError, TypeError, AttributeError):
            sys.exit("Steam TDX verification failed")
    elif args.host_quote:
        result = asyncio.run(screen_host(args.host_quote, args.challenge))
    elif args.public_challenge:
        result = asyncio.run(challenge_gateway())
    else:
        result = asyncio.run(inspect_archive(args.march_quote))
    print(json.dumps(result, indent=2))
    if (args.host_quote or args.public_challenge) and not strict_platform(result):
        raise SystemExit(2)
