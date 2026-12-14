# /// script
# requires-python = ">=3.11"
# dependencies = ["dcap-qvl==0.7.1", "cbor2==5.9.0", "pycryptodome==3.23.0", "bech32==1.2.0"]
# ///
"""Offline regression checks against the public December 2026 testnet receipt."""

import base64
import copy
import hashlib
import json
import runpy
import unittest
from datetime import UTC, datetime
from pathlib import Path
from unittest import mock

import cbor2
import dcap_qvl as dcap
from oasis_clock import (
    CLOCK,
    MARKER,
    check_clock,
    verify_deployment,
    verify_registration,
    verify_restart,
)

ROOT = Path(__file__).resolve().parents[1]
ARCHIVE = ROOT / "tdx/evidence/2026-12-14"
CHECKS = runpy.run_path(str(ROOT / "script/check-oasis.py"))
PROVIDER = CHECKS["PROVIDERS"]["testnet"][0]
ACCEPTABLE_PCK = {
    "dynamic_platform": "False",
    "cached_keys": "False",
    "smt_enabled": "False",
}


class PlatformPolicy(unittest.TestCase):
    def test_signed_cold_boot_fails_live_policy_with_valid_intel_signature(self):
        directory = ROOT / "tdx/evidence/2026-12-14-cold-boot"
        fixture = ROOT / "script/fixtures/intel-pcs-2026-12-14.json"
        collateral = dcap.QuoteCollateralV3.from_json(fixture.read_text())
        # Freeze only the external Intel response and clock. The quote, node
        # endorsement, deployment pins and runtime signatures are checked here.
        obtained = datetime(2026, 12, 14, 14, 29, 2, tzinfo=UTC)
        with (
            mock.patch("time.time", return_value=obtained.timestamp()),
            mock.patch.object(
                dcap,
                "get_collateral_from_pcs",
                new=mock.AsyncMock(return_value=collateral),
            ),
        ):
            result = CHECKS["replay_probe"](directory / "registration.json")
        self.assertEqual(result["verifiedAt"], obtained.isoformat())
        self.assertTrue(result["signatureVerified"])
        self.assertTrue(result["runtimeSignatureVerified"])
        self.assertTrue(result["modifiedReportDataRejected"])
        self.assertEqual(result["tcbStatus"], "UpToDate")
        self.assertEqual(result["advisories"], [])
        self.assertFalse(result["strictPolicyPassed"])
        self.assertFalse(result["strictPlatformPassed"])
        self.assertEqual(
            result["blockingPckFlags"],
            ["dynamic_platform", "cached_keys", "smt_enabled"],
        )
        self.assertFalse(result["authorizesEscrowPayment"])

    def test_live_host_and_restart_reject_an_incomplete_policy_result(self):
        sample = {
            "strictPolicyPassed": True,
            "strictPolicyRejection": None,
            "tcbStatus": "UpToDate",
            "advisories": [],
            "pck": ACCEPTABLE_PCK,
        }
        for missing in sample:
            with self.subTest(field=missing):
                partial = {k: v for k, v in sample.items() if k != missing}
                self.assertFalse(CHECKS["strict_platform"](partial))
                with self.assertRaisesRegex(ValueError, "strict"):
                    CHECKS["check_boot_progress"](
                        dict(sample, signedHeight=1), dict(partial, signedHeight=2)
                    )

    def test_provider_screen_explains_all_cold_boot_rejections(self):
        receipt = ROOT / "tdx/evidence/2026-12-14-cold-boot/attestation.json"
        report = json.loads(receipt.read_text())
        node = report["checks"][0]["node"]
        listing = {
            "address": report["provider"],
            "scheduler_app": report["scheduler"],
            "nodes": [node],
            "offers_count": 1,
        }
        # Exercise reporting with stored fields only. The live screen reads
        # scheduler quotes, never a saved application report.
        result = CHECKS["provider_screen"](report, [listing])
        self.assertEqual(result["candidatesForWorkloadCheck"], [])
        row = result["providers"][0]["nodes"][0]
        self.assertEqual(row["result"], "rejected")
        self.assertEqual(
            row["blockingPckFlags"], ["dynamic_platform", "cached_keys", "smt_enabled"]
        )

    def test_candidate_requires_a_complete_matching_scheduler_sample(self):
        def listing(address, nodes, scheduler="scheduler"):
            return {
                "address": address,
                "nodes": nodes,
                "scheduler_app": scheduler,
                "offers_count": 1,
            }

        passed = {
            "node": "a",
            "strictPolicyPassed": True,
            "strictPolicyRejection": None,
            "tcbStatus": "UpToDate",
            "advisories": [],
            "hash": "abc",
            "sha256": "sample",
            "verifiedAt": "2026-12-14T11:51:51Z",
            "pck": ACCEPTABLE_PCK,
        }
        rejected = dict(
            passed, node="b", strictPolicyPassed=False, strictPolicyRejection="rejected"
        )
        report = {
            "network": "testnet",
            "scheduler": "scheduler",
            "source": "public",
            "checks": [passed, rejected],
        }
        result = CHECKS["provider_screen"](
            report,
            [
                listing("full", ["a"]),
                listing("failed", ["a", "b"]),
                listing("incomplete", ["a", "c"]),
                listing("empty", []),
                listing("unrelated", ["a"], "other"),
            ],
        )
        self.assertEqual(result["candidatesForWorkloadCheck"], ["full"])
        self.assertEqual(result["providers"][1]["nodes"][1]["result"], "rejected")
        self.assertEqual(result["providers"][2]["nodes"][1]["result"], "unknown")
        self.assertEqual(result["providers"][4]["nodes"][0]["result"], "unknown")
        self.assertFalse(result["authorizesEscrowPayment"])
        self.assertFalse(result["escrowWorkloadVerified"])

        # A stale success summary must never override a missing or disallowed
        # flag, even with the same scheduler and a positive library verdict.
        for flag in ACCEPTABLE_PCK:
            for value in ("True", False, "Unknown", None):
                with self.subTest(flag=flag, value=value):
                    pck = {**ACCEPTABLE_PCK, flag: value}
                    if value is None:
                        del pck[flag]
                    sample = dict(passed, pck=pck, blockingPckFlags=[])
                    screened = CHECKS["provider_screen"](
                        dict(report, checks=[sample]), [listing("full", ["a"])]
                    )
                    self.assertEqual(screened["candidatesForWorkloadCheck"], [])
                    self.assertEqual(
                        screened["providers"][0]["nodes"][0]["blockingPckFlags"], [flag]
                    )


class OasisReceipt(unittest.TestCase):
    def setUp(self):
        self.probe = json.loads((ARCHIVE / "probe.json").read_text())
        self.record = json.loads((ARCHIVE / "registration.json").read_text())
        self.raw = (ARCHIVE / "registration.cbor").read_bytes()
        self.node = self.record["body"]["ect"]["node_endorsement"]["public_key"]
        self.current = {
            "node_id": self.node,
            "rak": self.record["body"]["ect"]["capability_tee"]["rak"],
            "metadata": self.record["body"]["metadata"],
        }
        old = self.probe["superseded"]
        self.previous = {
            "node_id": self.node,
            "rak": old["rak"],
            "metadata": {MARKER: old["marker"]},
        }

    def test_signed_receipt(self):
        verify_deployment(ARCHIVE, self.probe, PROVIDER)
        CHECKS["check_provider_label"](
            self.record["body"], PROVIDER, self.probe["machineId"]
        )
        actual = check_clock(self.probe, self.record, self.raw)
        self.assertEqual(actual["steamTime"], 1797230902)
        self.assertEqual(actual["registrationHash"], self.probe["registrationTx"])
        self.assertTrue(actual["deploymentChallengeMatched"])
        self.assertFalse(actual["steamTradeVerified"])

    def test_reject_different_challenge(self):
        with self.assertRaisesRegex(ValueError, "does not match"):
            check_clock(
                dict(self.probe, clockChallenge="be" * 32), self.record, self.raw
            )

    def test_reject_reused_observation(self):
        for issued in (1797230903, 1797230601):
            with self.assertRaisesRegex(ValueError, "outside deployment"):
                check_clock(
                    dict(self.probe, challengeIssuedAt=issued), self.record, self.raw
                )

    def test_reject_altered_steam_time_in_json(self):
        self.record["body"]["metadata"][CLOCK] = "1797230903-" + "00" * 32
        with self.assertRaisesRegex(ValueError, "differs from the runtime-signed"):
            check_clock(self.probe, self.record, self.raw)

    def test_reject_corrupt_registered_bytes(self):
        with self.assertRaisesRegex(ValueError, "hash mismatch"):
            verify_registration(self.raw[:-1], self.record["hash"], self.record["body"])

    def test_reject_altered_runtime_signature_even_with_recomputed_hash(self):
        message, proofs = cbor2.loads(self.raw)
        proofs[0]["signature"] = bytes(64)
        altered = cbor2.dumps([message, proofs], canonical=True)
        digest = hashlib.new("sha512_256", altered).hexdigest()
        with self.assertRaisesRegex(ValueError, "signature is not authentic"):
            verify_registration(altered, digest, self.record["body"])

    def test_reject_wrong_deployment_pins(self):
        for field in (
            "appId",
            "admin",
            "clockChallenge",
            "challengeTx",
            "deploymentTx",
            "manifestHash",
            "machineId",
            "expectedEnclaves",
            "binarySha256",
            "composeSha256",
        ):
            with self.subTest(field=field), self.assertRaises(ValueError):
                verify_deployment(ARCHIVE, {**self.probe, field: "incorrect"}, PROVIDER)

    def test_only_exact_previous_build_can_coexist(self):
        select = CHECKS["current_build"]
        for entries in (
            [self.previous, self.current],
            [self.current, self.previous],
            [self.current],
        ):
            self.assertEqual(select(entries, self.probe, self.node), self.current)
        wrong = copy.deepcopy(self.previous)
        wrong["metadata"][MARKER] = self.probe["marker"]
        for entries in (
            [self.previous],
            [self.current, self.current],
            [self.current, wrong],
            [self.current, dict(self.previous, rak="other")],
            [self.current, dict(self.previous, node_id="other")],
            [self.current, dict(self.current, rak="other")],
        ):
            with self.subTest(rows=len(entries)), self.assertRaises(ValueError):
                select(entries, self.probe, self.node)

    def test_testnet_only(self):
        with self.assertRaisesRegex(ValueError, "testnet probe"):
            CHECKS["main"]("mainnet", ARCHIVE / "probe.json")

    def test_wrong_machine_label(self):
        with self.assertRaisesRegex(ValueError, "provider or machine"):
            CHECKS["check_provider_label"](self.record["body"], PROVIDER, "00" * 8)


class PendingPairReceipt(unittest.TestCase):
    directory = ROOT / "tdx/evidence/2026-12-14-pair"

    def setUp(self):
        self.probe = json.loads((self.directory / "probe.json").read_text())
        self.record = json.loads((self.directory / "registration.json").read_text())
        self.raw = (self.directory / "registration.cbor").read_bytes()

    def test_registered_signer_and_deployment(self):
        self.assertEqual(self.record["hash"], self.probe["registrationTx"])
        verify_deployment(self.directory, self.probe, PROVIDER)
        CHECKS["check_provider_label"](
            self.record["body"], PROVIDER, self.probe["machineId"]
        )
        identity = CHECKS["verifier_identity"](self.record, self.raw)
        chain = json.loads((self.directory / "sapphire.json").read_text())
        self.assertEqual(identity["verifier"], chain["signer"])
        self.assertEqual(chain["chainId"], 23295)
        self.assertEqual(len(identity["cert"]), 64)

    def test_registration_binds_both_keys(self):
        for field in ("cert", "verifier"):
            edited = copy.deepcopy(self.record)
            edited["body"]["metadata"]["net.oasis.app." + field] = "0" * 64
            with self.subTest(field=field), self.assertRaises(ValueError):
                CHECKS["verifier_identity"](edited, self.raw)

    def test_pair_receipt_binds_manifest(self):
        with self.assertRaises(ValueError):
            verify_deployment(
                self.directory, dict(self.probe, manifestHash="00" * 32), PROVIDER
            )

    def test_two_known_previous_registrations(self):
        node = self.record["body"]["ect"]["node_endorsement"]["public_key"]
        current = {
            "node_id": node,
            "rak": self.record["body"]["ect"]["capability_tee"]["rak"],
            "metadata": self.record["body"]["metadata"],
        }
        old = [
            {"node_id": p["node"], "rak": p["rak"], "metadata": {MARKER: p["marker"]}}
            for p in self.probe["previous"]
        ]
        self.assertEqual(
            CHECKS["current_build"](old + [current], self.probe, node), current
        )
        old[0]["metadata"][MARKER] = "unknown"
        with self.assertRaises(ValueError):
            CHECKS["current_build"](old + [current], self.probe, node)


class NewLeaseReceipt(unittest.TestCase):
    directory = ROOT / "tdx/evidence/2026-12-14-cold-boot"
    original = ROOT / "tdx/evidence/2026-12-14-restart/after"

    def setUp(self):
        def load(folder, name):
            return json.loads((folder / f"{name}.json").read_text())

        self.before = load(self.original, "probe")
        self.after = load(self.directory, "probe")
        self.old = load(self.original, "registration")["body"]
        self.new = load(self.directory, "registration")["body"]
        self.cert = (self.directory / "server.der").read_bytes()

    def check_continuity(self):
        return CHECKS["check_new_lease"](
            self.before, self.old, self.after, self.new, self.cert
        )

    def test_new_lease_and_certificate_match_signed_records(self):
        for folder, pins, body in [
            (self.original, self.before, self.old),
            (self.directory, self.after, self.new),
        ]:
            verify_deployment(folder, pins, PROVIDER)
            verify_registration(
                (folder / "registration.cbor").read_bytes(),
                pins["registrationTx"],
                body,
            )
            CHECKS["check_provider_label"](body, PROVIDER, pins["machineId"])
        self.check_continuity()
        self.assertEqual(
            self.old["ect"]["node_endorsement"]["public_key"],
            self.new["ect"]["node_endorsement"]["public_key"],
        )

    def test_reject_reused_lease_or_changed_build(self):
        invalid = {
            "machineId": self.before["machineId"],
            "deploymentTx": self.before["deploymentTx"],
            "registrationTx": self.before["registrationTx"],
            "appId": "other",
            "bundleSha256": "other",
        }
        for name, value in invalid.items():
            with (
                self.subTest(field=name),
                mock.patch.dict(self.after, {name: value}),
                self.assertRaises(ValueError),
            ):
                self.check_continuity()

    def test_reject_reused_keys_or_changed_signer(self):
        cap = self.new["ect"]["capability_tee"]
        for key in ("rak", "rek"):
            reused = self.old["ect"]["capability_tee"][key]
            with (
                self.subTest(key=key),
                mock.patch.dict(cap, {key: reused}),
                self.assertRaises(ValueError),
            ):
                self.check_continuity()
        self.new["metadata"]["net.oasis.app.verifier"] = "0x" + "12" * 20
        with self.assertRaises(ValueError):
            self.check_continuity()

    def test_rental_must_return_the_registered_machine_id(self):
        deploy = json.loads((self.directory / "deployment.json").read_text())
        method = "roflmarket.InstanceCreate"
        machine = self.after["machineId"]
        for returned in (machine, self.before["machineId"]):
            raw = cbor2.dumps({"ok": bytes.fromhex(returned)})
            tx = dict(
                deploy,
                method=method,
                success=True,
                raw_result=base64.b64encode(raw).decode(),
            )
            with (
                self.subTest(result=returned),
                mock.patch(
                    "subprocess.check_output",
                    return_value=json.dumps({"transactions": [tx]}),
                ),
            ):
                if returned == machine:
                    self.assertEqual(
                        CHECKS["indexed_round"](deploy, method, machine=machine),
                        deploy["round"],
                    )
                else:
                    with self.assertRaisesRegex(ValueError, "machine label"):
                        CHECKS["indexed_round"](deploy, method, machine=machine)

    def test_reject_certificate_outside_signed_metadata(self):
        self.cert = self.cert[:-1]
        with self.assertRaisesRegex(ValueError, "certificate"):
            self.check_continuity()


class RestartReceipt(unittest.TestCase):
    directory = ROOT / "tdx/evidence/2026-12-14-restart"

    def setUp(self):
        def load(boot, name):
            return json.loads((self.directory / boot / f"{name}.json").read_text())

        self.probe = load("after", "probe")
        self.before = load("before", "registration")
        self.after = load("after", "registration")
        self.old = CHECKS["registered_replica"](self.before["body"])
        self.new = CHECKS["registered_replica"](self.after["body"])
        self.node = self.old["node_id"]

    def select(self, rows):
        return CHECKS["restarted_build"](rows, self.probe, self.node, self.old)

    def test_both_registrations_bind_one_signer(self):
        chain = json.loads((self.directory / "sapphire.json").read_text())
        for boot, record in (("before", self.before), ("after", self.after)):
            d = self.directory / boot
            pins = json.loads((d / "probe.json").read_text())
            self.assertEqual(pins, dict(self.probe, registrationTx=record["hash"]))
            verify_deployment(d, pins, PROVIDER)
            CHECKS["check_provider_label"](record["body"], PROVIDER, pins["machineId"])
            signer = CHECKS["verifier_identity"](
                record, (d / "registration.cbor").read_bytes()
            )
            self.assertEqual(signer["verifier"], chain["signer"])

    def test_pinned_restart_command(self):
        filename = self.directory / "restart.cbor"
        digest = json.loads((self.directory / "restart.json").read_text())["hash"]
        machine = self.probe["machineId"]
        verify_restart(filename, digest, machine, PROVIDER)
        for tx, mid, provider in (
            ("00" * 32, machine, PROVIDER),
            (digest, "00" * 8, PROVIDER),
            (digest, machine, "other"),
        ):
            with self.subTest(tx=tx, mid=mid), self.assertRaises(ValueError):
                verify_restart(filename, tx, mid, provider)

    def test_overlap_requires_previous_receipt(self):
        with self.assertRaises(ValueError):
            CHECKS["current_build"]([self.old, self.new], self.probe, self.node)
        for rows in ([self.old, self.new], [self.new, self.old], [self.new]):
            original = list(rows)
            self.assertEqual(self.select(rows), self.new)
            self.assertEqual(rows, original)

    def test_archived_platform_exception_never_passes_live_restart(self):
        def check(boot):
            return json.loads((self.directory / boot / "attestation.json").read_text())[
                "checks"
            ][0]

        earlier, current = check("before"), check("after")
        validate = CHECKS["check_boot_progress"]
        validate(earlier, current, archive=True)
        with self.assertRaisesRegex(ValueError, "strict"):
            validate(earlier, current)
        for previous, following in [(earlier, earlier), (current, earlier)]:
            with self.assertRaisesRegex(ValueError, "height"):
                validate(previous, following, archive=True)
        current["testnetDiagnostics"]["matchesTestnetProfile"] = False
        with self.assertRaises(ValueError):
            validate(earlier, current, archive=True)

    def test_live_restart_requires_two_strict_results(self):
        # Synthetic DCAP outputs exercise selection only, never hardware evidence.
        validate = CHECKS["check_boot_progress"]
        first = {
            "strictPolicyPassed": True,
            "strictPolicyRejection": None,
            "signedHeight": 1,
            "tcbStatus": "UpToDate",
            "advisories": [],
            "pck": ACCEPTABLE_PCK,
        }
        second = dict(first, signedHeight=2)
        validate(first, second)
        processor_ca = dict.fromkeys(ACCEPTABLE_PCK, "Undefined")
        validate(first, dict(second, pck=processor_ca))
        for patch in (
            {"strictPolicyPassed": False},
            {"strictPolicyRejection": "rejected"},
            {"tcbStatus": "OutOfDate"},
            {"advisories": ["advisory"]},
            {"pck": dict(ACCEPTABLE_PCK, cached_keys="True")},
            {"pck": None},
        ):
            with self.assertRaises(ValueError):
                validate(first, {**second, **patch})
            with self.assertRaises(ValueError):
                validate({**first, **patch}, second)

    def test_reject_missing_ambiguous_or_altered_boot(self):
        for rows in (
            [self.old],
            [self.old, self.old, self.new],
            [self.new, self.new],
            [self.old, self.new, dict(self.new, rak="unknown")],
            [self.new, dict(self.old, expiration=0)],
            [dict(self.new, node_id="another")],
            [dict(self.new, app="another")],
            [dict(self.new, rek=self.old["rek"])],
            [dict(self.new, rak=self.old["rak"])],
        ):
            with self.subTest(count=len(rows)), self.assertRaises(ValueError):
                self.select(rows)

    def test_reject_reused_certificate_or_new_signer(self):
        for key, value in (
            ("net.oasis.app.cert", self.old["metadata"]["net.oasis.app.cert"]),
            ("net.oasis.app.verifier", "0x" + "ab" * 20),
        ):
            altered = copy.deepcopy(self.new)
            altered["metadata"][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.select([self.old, altered])

    def test_other_deployment_cannot_exclude_a_registration(self):
        before = self.directory / "before/registration.json"
        for field in ("marker", "admin", "machineId", "manifestHash", "deploymentTx"):
            with (
                self.subTest(field=field),
                self.assertRaisesRegex(ValueError, "pinned deployment"),
            ):
                CHECKS["previous_registration"](before, {**self.probe, field: "other"})
        with self.assertRaises(ValueError):
            CHECKS["main"]("testnet", None, before)
        with self.assertRaises(ValueError):
            CHECKS["main"]("mainnet", self.directory / "after/probe.json", before)


if __name__ == "__main__":
    unittest.main(verbosity=2)
