// SPDX-License-Identifier: MIT
pragma solidity 0.8.33;

import {IERC20Metadata} from "@openzeppelin/contracts/token/ERC20/extensions/IERC20Metadata.sol";
import {SafeCast} from "@openzeppelin/contracts/utils/math/SafeCast.sol";
import {R7Messages as Terms} from "../src/R7Messages.sol";
import {VersionedEscrow, R7SteamTradeEscrow} from "../src/R7SteamTradeEscrow.sol";
import {VerifierRegistry, IRegistrationVerifier} from "../src/VerifierRegistry.sol";
import {DelegatedSeller, FixtureUSDC} from "./Fixtures.sol";
import {TdxFixtures} from "./TdxFixtures.sol";

contract Registry7Harness is VerifierRegistry {
    constructor(IRegistrationVerifier verifier) VerifierRegistry(verifier) {}
}

contract Sale7Harness is VersionedEscrow {
    constructor(IERC20Metadata money, VerifierRegistry verifier) VersionedEscrow(money, verifier) {}
}

/// Only the positive Groth16 result is substituted. Check both guest and Rust journal.
contract FixtureReceipts7 is IRegistrationVerifier {
    mapping(bytes32 => mapping(bytes32 => bool)) private allowed;
    bool public paused;

    function pause() external {
        paused = true;
    }

    function allow(bytes32 image, bytes32 journal) external {
        allowed[image][journal] = true;
    }

    function verify(bytes calldata, bytes32 image, bytes32 journal) external view {
        require(allowed[image][journal], "unknown receipt");
    }
}

abstract contract R7Cases is TdxFixtures {
    using SafeCast for uint256;
    Terms.Order order;
    uint256 constant BUYER_KEY = uint256(keccak256("tdx synthetic test only: buyer"));
    bytes32 constant FIRST = bytes32(type(uint256).max / 15);
    bytes32 constant SECOND = bytes32(type(uint256).max / 15 * 2);
    VersionedEscrow sale;
    VerifierRegistry catalog;
    FixtureReceipts7 proofs;
    bytes32 v1;
    bytes32 v2;
    string data;
    uint64 deadline;
    uint64 originalBoundAt;

    function _init(IERC20Metadata money) internal {
        _loadFixtures(money);
        proofs = new FixtureReceipts7();
        proofs.allow(FIRST, vm.parseJsonBytes32(vector, ".a.journalDigest"));
        proofs.allow(FIRST, vm.parseJsonBytes32(vector, ".b.journalDigest"));
        proofs.allow(SECOND, vm.parseJsonBytes32(vector, ".b.journalDigest"));
        deployCodeTo("R7.t.sol:Registry7Harness", abi.encode(proofs), REGISTRY);
        catalog = VerifierRegistry(REGISTRY);
        deployCodeTo("R7.t.sol:Sale7Harness", abi.encode(money, catalog), ESCROW);
        sale = VersionedEscrow(ESCROW);
        data = vm.readFile("test/r7-vectors.json");
        order.seller = vm.parseJsonAddress(data, ".r7.funding.opening.intent.seller");
        order.buyer = vm.parseJsonAddress(data, ".r7.funding.opening.intent.buyer");
        assertEq(order.seller, vm.addr(SELLER_KEY));
        assertEq(order.buyer, vm.addr(BUYER_KEY));
        order.sellerSteamId = _alias(".r7.funding.sellerSteamId");
        order.buyerSteamId = _alias(".r7.funding.buyerSteamId");
        order.offerId = _alias(".r7.funding.offerId");
        order.assetIds.push(_alias(".r7.funding.assetIds[0]"));
        order.assetIds.push(_alias(".r7.funding.assetIds[1]"));
        order.amount = vm.parseUint(vm.parseJsonString(data, ".r7.funding.opening.intent.units")).toUint96();
        order.nonce =
            vm.parseBytes32(string.concat("0x", vm.parseJsonString(data, ".r7.funding.opening.intent.challenge")));
        order.fundBy = _timestamp(".r7.funding.opening.intent.deadline");
        orderId = sale.hashOrder(order);
        assertEq(orderId, vm.parseJsonBytes32(data, ".r7.funding.opening.orderId"));
        vm.prank(makeAddr("independent publisher"));
        v1 = catalog.publish(FIRST, WORKLOAD);
        v2 = keccak256(abi.encode(SECOND, WORKLOAD));
        bytes memory header = _anchor(".bootA");
        catalog.register(v1, a, vm.parseJsonBytes32(vector, ".a.cert"), header, _seal());
        _anchor(".readA");
        deadline = uint64(block.timestamp + 10 days);
        vm.prank(order.buyer);
        token.approve(ESCROW, order.amount);
    }

    function _alias(string memory path) internal view returns (uint64) {
        return vm.parseUint(vm.parseJsonString(data, path)).toUint64();
    }

    function _timestamp(string memory path) internal view returns (uint64) {
        return vm.parseJsonUint(data, path).toUint64();
    }

    function _sig(uint256 key, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, digest);
        return abi.encodePacked(r, s, v);
    }

    function _deposit(bytes32 version, bytes memory sig) internal {
        bytes memory proof = bytes.concat(vm.parseJsonBytes(data, ".r7.funding.signature"), _header(".readA"));
        vm.prank(order.buyer);
        sale.fundAndBind(
            order,
            version,
            sig,
            _timestamp(".r7.funding.opening.started"),
            _timestamp(".r7.funding.opening.observed"),
            proof
        );
    }

    function _start() internal {
        _deposit(v1, _sig(SELLER_KEY, sale.hashQuote(order, v1)));
        originalBoundAt = uint64(block.timestamp);
        assertEq(token.balanceOf(ESCROW), order.amount);
        vm.prank(makeAddr("new publisher"));
        assertEq(catalog.publish(SECOND, WORKLOAD), v2);
        _pinned(v1, 0);
    }

    function _pinned(bytes32 expected, uint64 round) internal view {
        (bytes32 version, uint64 epoch,) = sale.policies(orderId);
        assertEq(version, expected);
        assertEq(epoch, round);
        (address seller, uint96 amount, address buyer, Terms.State state, uint64 boundAt, uint64 offerId) =
            sale.escrows(orderId);
        assertEq(seller, order.seller);
        assertEq(buyer, order.buyer);
        assertEq(amount, order.amount);
        assertEq(offerId, order.offerId);
        assertEq(boundAt, originalBoundAt);
        assertEq(uint8(state), uint8(Terms.State.Bound));
        assertEq(token.balanceOf(ESCROW), amount);
    }

    function _move(bytes32 target) internal {
        bytes32 hash = sale.hashMigration(orderId, target, deadline);
        vm.prank(makeAddr("arbitrary payer"));
        sale.migrate(orderId, target, deadline, _sig(SELLER_KEY, hash), _sig(BUYER_KEY, hash));
    }

    function _replace(bytes32 version) internal {
        bytes memory boot = _anchor(".bootB");
        assertFalse(catalog.active(v1, a));
        catalog.register(version, b, vm.parseJsonBytes32(vector, ".b.cert"), boot, _seal());
        _anchor(".readB");
    }

    function _result(string memory outcome, string memory label)
        internal
        view
        returns (Terms.SteamEvidence memory e, bytes memory proof)
    {
        string memory path = string.concat(".r7.", outcome);
        string memory key = string.concat(path, ".evidence.");
        e = Terms.SteamEvidence({
            offerId: _alias(string.concat(key, "offerId")),
            tradeId: _alias(string.concat(key, "tradeId")),
            tradeStartedAt: _timestamp(string.concat(key, "tradeStartedAt")),
            requestStartedAt: _timestamp(string.concat(key, "requestStartedAt")),
            observedAt: _timestamp(string.concat(key, "observedAt")),
            protectionEndsAt: _timestamp(string.concat(key, "protectionEndsAt")),
            outcome: Terms.Outcome(vm.parseJsonUint(data, string.concat(key, "outcome")))
        });
        proof = bytes.concat(vm.parseJsonBytes(data, string.concat(path, ".", label)), _header(".readB"));
    }

    function _finish(string memory outcome, string memory label, bool release) internal {
        (Terms.SteamEvidence memory e, bytes memory proof) = _result(outcome, label);
        address submitter = makeAddr("submitter");
        vm.prank(submitter);
        sale.settle(orderId, e, proof);
        assertEq(token.balanceOf(submitter), 0);
        assertEq(token.balanceOf(ESCROW), 0);
        assertEq(token.balanceOf(order.buyer), release ? 0 : order.amount);
        assertEq(token.balanceOf(order.seller), release ? order.amount : 0);
        vm.expectRevert(VersionedEscrow.InvalidState.selector);
        sale.settle(orderId, e, proof);
        bytes32 digest = sale.hashMigration(orderId, v1, deadline);
        vm.expectRevert(VersionedEscrow.InvalidState.selector);
        sale.migrate(orderId, v1, deadline, _sig(SELLER_KEY, digest), _sig(BUYER_KEY, digest));
    }

    function _migrated(string memory outcome, bool release) internal {
        _start();
        _move(v2);
        _pinned(v2, 1);
        _replace(v2);
        _finish(outcome, "changed", release);
    }
}

contract R7Test is R7Cases {
    function setUp() public {
        _init(new FixtureUSDC(vm.addr(BUYER_KEY), 12_345_678));
    }

    function testFundingDeadlineIsExclusive() public {
        bytes memory sig = _sig(SELLER_KEY, sale.hashQuote(order, v1));
        vm.warp(order.fundBy);
        vm.expectRevert(VersionedEscrow.Deadline.selector);
        _deposit(v1, sig);
        assertEq(token.balanceOf(order.buyer), order.amount);
    }

    function testFundingRequiresNonzeroNonce() public {
        order.nonce = 0;
        vm.expectRevert(VersionedEscrow.InvalidOrder.selector);
        _deposit(v1, "");
    }

    function testFundingBundleBoundary() public {
        for (uint64 i = 2; i < 64; i++) {
            order.assetIds.push(order.assetIds[i - 1] + 1);
        }
        // At 64 the order reaches authorization. The fixture signs two items only.
        vm.expectRevert(VersionedEscrow.InvalidSignature.selector);
        _deposit(v1, "");
        order.assetIds.push(order.assetIds[63] + 1);
        vm.expectRevert(VersionedEscrow.InvalidOrder.selector);
        _deposit(v1, "");
    }

    function testFundingAtReadWindowBoundary() public {
        vm.warp(_timestamp(".r7.funding.opening.started") + 300);
        _start();
    }

    function testFundingPastReadWindow() public {
        bytes memory sig = _sig(SELLER_KEY, sale.hashQuote(order, v1));
        vm.warp(_timestamp(".r7.funding.opening.started") + 301);
        vm.expectRevert(VerifierRegistry.InvalidAnchor.selector);
        _deposit(v1, sig);
        assertEq(token.balanceOf(order.buyer), order.amount);
    }

    function testBothParticipantsReserveOfferAcrossVersions() public {
        _start();
        assertTrue(sale.usedOffer(order.seller, order.offerId));
        assertTrue(sale.usedOffer(order.buyer, order.offerId));
        assertFalse(sale.usedOffer(makeAddr("unrelated"), order.offerId));
        // Offer check must precede proof verification and token transfer.
        order.nonce = bytes32(uint256(25));
        address originalSeller = order.seller;
        (address another, uint256 key) = makeAddrAndKey("other payout wallet");
        order.seller = another;
        bytes memory sig = _sig(key, sale.hashQuote(order, v2));
        vm.expectRevert(VersionedEscrow.InvalidOrder.selector);
        _deposit(v2, sig);
        order.seller = originalSeller;
        order.buyer = makeAddr("other payer");
        sig = _sig(SELLER_KEY, sale.hashQuote(order, v2));
        vm.expectRevert(VersionedEscrow.InvalidOrder.selector);
        _deposit(v2, sig);
    }

    function testMigrationAfterTradePreservesFundingTime() public {
        _start();
        (Terms.SteamEvidence memory e,) = _result("delivery", "changed");
        assertLt(originalBoundAt, e.tradeStartedAt);
        vm.warp(e.tradeStartedAt + 1 days);
        _move(v2);
        _pinned(v2, 1);
        _replace(v2);
        _finish("delivery", "changed", true);
    }

    function testStoppedVerifierStillAllowsMatchingJointRelease() public {
        _start();
        _move(v2);
        _replace(v2);
        proofs.pause();
        (Terms.SteamEvidence memory e, bytes memory proof) = _result("delivery", "changed");
        vm.expectRevert(VersionedEscrow.InvalidEvidence.selector);
        sale.settle(orderId, e, proof);
        bytes32 release = sale.hashResolution(orderId, true);
        bytes32 refund = sale.hashResolution(orderId, false);
        vm.expectRevert(VersionedEscrow.InvalidSignature.selector);
        sale.resolveByAgreement(orderId, true, _sig(SELLER_KEY, release), _sig(BUYER_KEY, refund));
        _pinned(v2, 1);
        sale.resolveByAgreement(orderId, true, _sig(SELLER_KEY, release), _sig(BUYER_KEY, release));
        assertEq(token.balanceOf(order.seller), order.amount);
        assertEq(token.balanceOf(ESCROW), 0);
        vm.expectRevert(VersionedEscrow.InvalidState.selector);
        sale.resolveByAgreement(orderId, false, _sig(SELLER_KEY, refund), _sig(BUYER_KEY, refund));
    }

    function testRejectedTransferRestoresOrderAndAllowsRetry() public {
        _start();
        _replace(v1);
        (Terms.SteamEvidence memory e, bytes memory proof) = _result("delivery", "initial");
        vm.mockCallRevert(
            address(token),
            abi.encodeWithSignature("transfer(address,uint256)", order.seller, order.amount),
            abi.encodeWithSignature("Error(string)", "transfer rejected")
        );
        vm.expectRevert(bytes("transfer rejected"));
        sale.settle(orderId, e, proof);
        _pinned(v1, 0);
        assertFalse(sale.usedTrade(order.seller, e.tradeId));
        vm.clearMockedCalls();
        _finish("delivery", "initial", true);
    }

    function testDepositRollbackRestoresNonceAndBothOfferSlots() public {
        vm.prank(order.buyer);
        token.approve(ESCROW, 0);
        bytes memory sig = _sig(SELLER_KEY, sale.hashQuote(order, v1));
        vm.expectRevert(
            abi.encodeWithSignature("ERC20InsufficientAllowance(address,uint256,uint256)", ESCROW, 0, order.amount)
        );
        _deposit(v1, sig);
        assertFalse(sale.usedOffer(order.seller, order.offerId));
        assertFalse(sale.usedOffer(order.buyer, order.offerId));
        assertFalse(sale.usedNonce(order.seller, order.nonce));
        (bytes32 version,,) = sale.policies(orderId);
        assertEq(version, 0);
        vm.prank(order.buyer);
        token.approve(ESCROW, order.amount);
        _start();
    }

    function testBothWalletsUseERC1271AndRejectReplayedConsent() public {
        vm.etch(order.seller, type(DelegatedSeller).runtimeCode);
        vm.etch(order.buyer, type(DelegatedSeller).runtimeCode);
        _start();
        bytes32 digest = sale.hashMigration(orderId, v2, deadline);
        bytes memory sellerSig = _sig(SELLER_KEY, digest);
        bytes memory buyerSig = _sig(BUYER_KEY, digest);
        sale.migrate(orderId, v2, deadline, sellerSig, buyerSig);
        _move(v1);
        vm.expectRevert(VersionedEscrow.InvalidSignature.selector);
        sale.migrate(orderId, v2, deadline, sellerSig, buyerSig);
        _pinned(v1, 2);
    }

    function testRetirementPreventsKeyReuseAcrossVersions() public {
        _start();
        _replace(v2);
        assertTrue(catalog.active(v2, b));
        catalog.retire(b, vm.parseJsonBytes(vector, ".b.retire"));
        assertFalse(catalog.active(v2, b));
        vm.expectRevert(VerifierRegistry.InvalidRegistration.selector);
        catalog.register(v1, b, vm.parseJsonBytes32(vector, ".b.cert"), _header(".bootB"), _seal());
        _pinned(v1, 0);
    }

    function testOnlySellerSelectedVersionCanBeFunded() public {
        bytes memory sig = _sig(SELLER_KEY, sale.hashQuote(order, v1));
        vm.expectRevert(VersionedEscrow.InvalidVersion.selector);
        _deposit(v2, sig);
        catalog.publish(SECOND, WORKLOAD);
        vm.expectRevert(VersionedEscrow.InvalidSignature.selector);
        _deposit(v2, sig);
        vm.expectRevert(VersionedEscrow.InvalidSignature.selector);
        _deposit(v1, _sig(SELLER_KEY, orderId));
        bytes memory secondSig = _sig(SELLER_KEY, sale.hashQuote(order, v2));
        vm.expectRevert(VersionedEscrow.InvalidEvidence.selector);
        _deposit(v2, secondSig);
        assertEq(token.balanceOf(ESCROW), 0);
    }

    function testPublishingIsIdempotentAndKeysAreScoped() public {
        assertEq(catalog.publish(FIRST, WORKLOAD), v1);
        bytes32 other = catalog.publish(FIRST, bytes32(uint256(1)));
        assertNotEq(other, v1);
        assertTrue(catalog.active(v1, a));
        assertFalse(catalog.active(other, a));
        bytes memory header = _anchor(".bootA");
        vm.expectRevert(bytes("unknown receipt"));
        catalog.register(other, a, vm.parseJsonBytes32(vector, ".a.cert"), header, _seal());
        vm.expectRevert(VerifierRegistry.InvalidVersion.selector);
        catalog.publish(0, WORKLOAD);
    }

    function testNeitherPartyCanChangeVersionAloneOrRedirectConsent() public {
        _start();
        bytes32 hash = sale.hashMigration(orderId, v2, deadline);
        bytes memory s = _sig(SELLER_KEY, hash);
        bytes memory u = _sig(BUYER_KEY, hash);
        vm.expectRevert(VersionedEscrow.InvalidSignature.selector);
        sale.migrate(orderId, v2, deadline, s, "");
        vm.expectRevert(VersionedEscrow.InvalidSignature.selector);
        sale.migrate(orderId, v2, deadline, "", u);
        vm.expectRevert(VersionedEscrow.InvalidVersion.selector);
        sale.migrate(orderId, v1, deadline, s, u);
        bytes32 other = keccak256(abi.encode(SECOND, FIRST));
        vm.expectRevert(VersionedEscrow.InvalidVersion.selector);
        sale.migrate(orderId, other, deadline, s, u);
        catalog.publish(SECOND, FIRST);
        vm.expectRevert(VersionedEscrow.InvalidSignature.selector);
        sale.migrate(orderId, other, deadline, s, u);
        vm.expectRevert(VersionedEscrow.InvalidSignature.selector);
        sale.migrate(orderId, v2, deadline + 1, s, u);
        vm.warp(deadline + 1);
        vm.expectRevert(VersionedEscrow.Deadline.selector);
        sale.migrate(orderId, v2, deadline, s, u);
        _pinned(v1, 0);
    }

    function testReturnToARejectsPriorProofConsentAndJointExit() public {
        _start();
        bytes32 old = sale.hashMigration(orderId, v2, deadline);
        bytes32 exit = sale.hashResolution(orderId, false);
        _move(v2);
        _move(v1);
        _pinned(v1, 2);
        vm.expectRevert(VersionedEscrow.InvalidSignature.selector);
        sale.migrate(orderId, v2, deadline, _sig(SELLER_KEY, old), _sig(BUYER_KEY, old));
        vm.expectRevert(VersionedEscrow.InvalidSignature.selector);
        sale.resolveByAgreement(orderId, false, _sig(SELLER_KEY, exit), _sig(BUYER_KEY, exit));
        _replace(v1);
        (Terms.SteamEvidence memory e, bytes memory proof) = _result("delivery", "initial");
        vm.expectRevert(VersionedEscrow.InvalidEvidence.selector);
        sale.settle(orderId, e, proof);
        _finish("delivery", "returned", true);
    }

    // Each bit chooses one of the two alternatives to the current version.
    // A registry publication or migration must never move the deposit.
    function testFuzzMigrationPreservesDepositUntilOneJointExit(uint16 choices, uint8 count, bool release) public {
        _start();
        bytes32[3] memory versions = [v1, v2, catalog.publish(FIRST, SECOND)];
        _pinned(v1, 0);
        uint256 index;
        uint64 moves = uint64(bound(count, 1, 12));
        for (uint64 step = 0; step < moves; ++step) {
            index = (index + 1 + ((choices >> step) & 1)) % versions.length;
            vm.warp(block.timestamp + 12);
            _move(versions[index]);
            _pinned(versions[index], step + 1);
            (,, uint64 changedAt) = sale.policies(orderId);
            assertEq(changedAt, block.timestamp);
        }

        bytes32 digest = sale.hashResolution(orderId, release);
        bytes memory sellerSig = _sig(SELLER_KEY, digest);
        bytes memory buyerSig = _sig(BUYER_KEY, digest);
        sale.resolveByAgreement(orderId, release, sellerSig, buyerSig);
        assertEq(token.balanceOf(ESCROW), 0);
        assertEq(token.balanceOf(order.buyer), release ? 0 : order.amount);
        assertEq(token.balanceOf(order.seller), release ? order.amount : 0);
        vm.expectRevert(VersionedEscrow.InvalidState.selector);
        sale.resolveByAgreement(orderId, release, sellerSig, buyerSig);
    }

    function testPredictedNextEpochStillRequiresNewRead() public {
        _start();
        _replace(v2);
        _move(v2);
        (Terms.SteamEvidence memory e, bytes memory proof) = _result("delivery", "changed");
        vm.expectRevert(VersionedEscrow.InvalidEvidence.selector);
        sale.settle(orderId, e, proof);
        _pinned(v2, 1);
    }

    function testJointExitIsStillAvailableAfterMigration() public {
        _start();
        _move(v2);
        bytes32 digest = sale.hashResolution(orderId, false);
        sale.resolveByAgreement(orderId, false, _sig(SELLER_KEY, digest), _sig(BUYER_KEY, digest));
        assertEq(token.balanceOf(order.buyer), order.amount);
        assertEq(token.balanceOf(ESCROW), 0);
    }

    function testUnchangedOrderSurvivesPublicationAndNodeReplacement() public {
        _start();
        _replace(v1);
        _finish("delivery", "initial", true);
    }

    function testDelivery() public {
        _migrated("delivery", true);
    }

    function testExpired() public {
        _migrated("expired", false);
    }

    function testDeclined() public {
        _migrated("declined", false);
    }

    function testGuardCancelled() public {
        _migrated("guard", false);
    }

    function testCancelled() public {
        _migrated("cancelled", false);
    }

    function testReversed() public {
        _migrated("reversal", false);
    }
}

contract R7ForkTest is R7Cases {
    IERC20Metadata constant USDC = IERC20Metadata(0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48);

    function setUp() public {
        string memory url = vm.envOr("STEAM_TEST_ETH_RPC", string(""));
        vm.skip(bytes(url).length == 0);
        vm.createSelectFork(url, vm.envUint("STEAM_TEST_ETH_BLOCK"));
        _init(USDC);
        deal(address(USDC), order.buyer, order.amount);
    }

    function testForkProductionVerifierRejectsSyntheticReceipt() public {
        R7SteamTradeEscrow actual = new R7SteamTradeEscrow();
        assertEq(address(actual.paymentToken()), address(USDC));
        VerifierRegistry live = actual.steamVerifier();
        bytes32 version = live.publish(IMAGE, WORKLOAD);
        bytes memory header = _anchor(".bootA");
        vm.expectRevert(bytes4(keccak256("VerificationFailed()")));
        live.register(version, a, vm.parseJsonBytes32(vector, ".a.cert"), header, _seal());
        assertFalse(live.active(version, a));
    }

    function testForkCircleDelivery() public {
        _migrated("delivery", true);
    }

    function testForkCircleCancelled() public {
        _migrated("cancelled", false);
    }

    function testForkCircleReversed() public {
        _migrated("reversal", false);
    }
}
