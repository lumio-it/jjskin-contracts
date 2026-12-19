# /// script
# requires-python = ">=3.11"
# dependencies = ["dcap-qvl==0.7.1"]
# ///
"""Build the public guest input from one observer boot and an Ethereum block."""

import argparse
import asyncio
import hashlib
import json
import subprocess
from pathlib import Path


def fixed(value: str, n: int) -> bytes:
    if not value.startswith("0x") or len(value) != 2 * n + 2:
        raise ValueError("Unexpected hex length")
    raw = bytes.fromhex(value[2:])
    if len(raw) != n or not any(raw):
        raise ValueError("Invalid public value")
    return raw


def check_binding(boot: dict, registry: str, block: dict) -> bytes:
    challenge = fixed(block["hash"], 32)
    if fixed(boot["challenge"], 32) != challenge:
        raise ValueError("Different Ethereum block")
    if fixed(boot["registry"], 20) != fixed(registry, 20):
        raise ValueError("Different registry")
    identity = hashlib.sha256(
        b"JJSKIN/TDX/register/v1"
        + (1).to_bytes(32)
        + fixed(registry, 20)
        + fixed(boot["signer"], 20)
        + fixed(boot["certificateSha256"], 32)
    ).digest()
    quote = bytes.fromhex(boot["quote"])
    if not 632 <= len(quote) < 262144 or quote[:2] != b"\x04\x00":
        raise ValueError("Expected a TDX v4 quote")
    if quote[568:632] != identity + challenge:
        raise ValueError("Wrong TDX REPORTDATA")
    return quote


async def fetch_collateral(quote):
    import dcap_qvl as dcap

    return await asyncio.wait_for(dcap.get_collateral_from_pcs(quote), 45)


def appraise(quote, collateral, timestamp):
    """Cloud TDX policy. The guest independently checks this same evidence."""
    import dcap_qvl as dcap

    policy = (
        dcap.QuotePolicy.strict(timestamp).allow_dynamic_platform(True).allow_smt(True)
    )
    claims = dcap.QuoteVerifier().verify_with_policy(
        quote, collateral, timestamp, policy
    )
    result = json.loads(claims.to_json())
    tcb = result["tcb"]
    if tcb["status"] != "UpToDate" or tcb["advisory_ids"]:
        raise ValueError("TCB or advisory policy failed")
    if result["platform"]["pck"]["cached_keys"] != "False":
        raise ValueError("Cached keys must be disabled")
    if (
        quote[:8] != bytes.fromhex("0400020081000000")
        or bytes.fromhex(result["report"]["TD10"]["td_attributes"])[0] & 1
    ):
        raise ValueError("Expected a non-debug TDX v4 report")
    return result


def prepare(args):

    def rpc(*cmd):
        return subprocess.check_output(
            ["cast", *cmd, "--rpc-url", args.rpc], timeout=20, text=True
        ).strip()

    if rpc("chain-id") != "1":
        raise ValueError("Ethereum mainnet required")
    boot = json.loads(args.boot.read_text())
    fixed(boot["challenge"], 32)
    block = json.loads(rpc("block", boot["challenge"], "--json"))
    now = int(block["timestamp"], 16)
    number = int(block["number"], 16)
    header = rpc("block", str(number), "--raw")
    latest = json.loads(rpc("block", "latest", "--json"))
    if not 0 <= int(latest["timestamp"], 16) - now <= 1800:
        raise ValueError("Stale registration anchor")
    if not 0 <= int(latest["number"], 16) - number < 256:
        raise ValueError("Block outside EVM lookback")
    if (
        subprocess.check_output(["cast", "keccak", header], text=True).strip()
        != block["hash"]
    ):
        raise ValueError("Header is not canonical")
    quote = check_binding(boot, args.registry, block)
    collateral = asyncio.run(fetch_collateral(quote))
    appraise(quote, collateral, now)
    data = (
        now.to_bytes(8) + len(quote).to_bytes(4) + quote + collateral.to_json().encode()
    )
    if len(data) > 262144:
        raise ValueError("Oversized DCAP input")
    args.out.mkdir(mode=0o700, parents=True, exist_ok=False)
    (args.out / "input.bin").write_bytes(data)
    (args.out / "header.hex").write_text(header + "\n")
    print(
        f"Prepared block {number}, evaluation time {now}. Awaiting guest verification."
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry", required=True)
    parser.add_argument("--rpc", required=True)
    parser.add_argument("boot", type=Path)
    parser.add_argument("out", type=Path)
    prepare(parser.parse_args())
