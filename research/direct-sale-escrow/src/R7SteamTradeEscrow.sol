// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.33;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {IERC20Metadata} from "@openzeppelin/contracts/token/ERC20/extensions/IERC20Metadata.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {SignatureChecker} from "@openzeppelin/contracts/utils/cryptography/SignatureChecker.sol";

import {R7Messages} from "./R7Messages.sol";
import {VerifierRegistry, EthereumVerifierRegistry} from "./VerifierRegistry.sol";

/// @notice R7 only. The original order and escrow address remain stable across migrations.
/// @dev Keep the R6 order/statement encoding for the Rust parser. Seller authorization
/// is a distinct EIP-712 type. No unversioned funding or settlement entry point.
abstract contract VersionedEscrow is R7Messages, ReentrancyGuard {
    using SafeERC20 for IERC20;

    struct Policy {
        bytes32 version;
        uint64 epoch;
        uint64 changedAt;
    }

    uint256 public constant MAX_ITEMS = 64;

    IERC20 public immutable paymentToken;
    VerifierRegistry public immutable steamVerifier;

    mapping(bytes32 => Policy) public policies;
    mapping(bytes32 => Escrow) public escrows;
    mapping(address => mapping(bytes32 => bool)) public usedNonce;
    // Both participants reserve the alias across versions, including a change
    // of counterparty wallet. Unrelated wallets cannot consume another pair's slot.
    mapping(address => mapping(uint64 => bool)) public usedOffer;
    // Trade aliases are salted per offer. This is a seller-local consistency
    // check, not a global index of Steam trade IDs.
    mapping(address => mapping(uint64 => bool)) public usedTrade;

    event VersionPinned(bytes32 indexed orderId, bytes32 indexed version, uint64 epoch);
    event FundedAndBound(
        bytes32 indexed orderId, address indexed seller, address indexed buyer, uint96 amount, uint64 offerId
    );
    event Resolved(bytes32 indexed orderId, State state, uint64 indexed tradeId);

    error InvalidConfiguration();
    error InvalidVersion();
    error InvalidOrder();
    error InvalidState();
    error InvalidSignature();
    error Deadline();
    error InvalidEvidence();
    error UnexpectedDeposit();

    constructor(IERC20Metadata token, VerifierRegistry verifier) {
        require(
            address(token).code.length != 0 && address(verifier).code.length != 0 && token.decimals() == 6,
            InvalidConfiguration()
        );
        paymentToken = token;
        steamVerifier = verifier;
    }

    function hashResolution(bytes32 orderId, bool release) public view returns (bytes32) {
        Policy memory p = policies[orderId];
        return _hashTypedDataV4(keccak256(abi.encode(RESOLUTION_TYPEHASH, orderId, p.version, p.epoch, release)));
    }

    function hashMigration(bytes32 orderId, bytes32 target, uint64 deadline) public view returns (bytes32) {
        Policy memory p = policies[orderId];
        return
            _hashTypedDataV4(keccak256(abi.encode(MIGRATION_TYPEHASH, orderId, p.version, target, p.epoch, deadline)));
    }

    /// @notice Any submitter can relay both wallets' matching consent. No token movement.
    function migrate(
        bytes32 orderId,
        bytes32 target,
        uint64 deadline,
        bytes calldata sellerSig,
        bytes calldata buyerSig
    ) external nonReentrant {
        Escrow storage order = _bound(orderId);
        require(block.timestamp <= deadline, Deadline());
        Policy memory p = policies[orderId];
        require(target != p.version && steamVerifier.exists(target), InvalidVersion());
        _requireBothSignatures(order, hashMigration(orderId, target, deadline), sellerSig, buyerSig);
        uint64 nextEpoch = p.epoch + 1;
        policies[orderId] = Policy(target, nextEpoch, uint64(block.timestamp));
        emit VersionPinned(orderId, target, nextEpoch);
    }

    /// @notice The named buyer funds the exact bundle and version signed by the seller.
    function fundAndBind(
        Order calldata order,
        bytes32 version,
        bytes calldata sellerSignature,
        uint64 requestStartedAt,
        uint64 observedAt,
        bytes calldata proof
    ) external nonReentrant returns (bytes32 orderId) {
        _checkOrder(order);
        require(steamVerifier.exists(version), InvalidVersion());
        // Both signatures must cover the exact same ordered bundle.
        bytes32 itemsHash = keccak256(abi.encodePacked(order.assetIds));
        bytes32 terms = _terms(order, itemsHash);
        orderId = _hashTypedDataV4(terms);
        require(
            SignatureChecker.isValidSignatureNowCalldata(order.seller, _quote(terms, version), sellerSignature),
            InvalidSignature()
        );
        _checkRead(requestStartedAt, observedAt);
        bytes32 statement = _hashPendingOffer(order, orderId, itemsHash, requestStartedAt, observedAt);
        require(steamVerifier.verify(version, 0, statement, requestStartedAt, proof), InvalidEvidence());
        _deposit(orderId, order, version);
    }

    function _checkOrder(Order calldata order) private view {
        require(msg.sender == order.buyer && order.seller != address(0) && order.seller != order.buyer, InvalidOrder());
        require(
            order.sellerSteamId != 0 && order.buyerSteamId != 0 && order.sellerSteamId != order.buyerSteamId,
            InvalidOrder()
        );
        require(order.offerId != 0 && order.amount != 0, InvalidOrder());
        require(order.assetIds.length != 0 && order.assetIds.length <= MAX_ITEMS, InvalidOrder());
        require(order.nonce != 0 && !usedNonce[order.seller][order.nonce], InvalidOrder());
        require(!usedOffer[order.seller][order.offerId] && !usedOffer[order.buyer][order.offerId], InvalidOrder());
        require(block.timestamp < order.fundBy, Deadline());
        uint64 previous;
        for (uint256 i; i < order.assetIds.length; ++i) {
            require(order.assetIds[i] > previous, InvalidOrder());
            previous = order.assetIds[i];
        }
    }

    function _deposit(bytes32 orderId, Order calldata order, bytes32 version) private {
        policies[orderId] = Policy(version, 0, 0);
        emit VersionPinned(orderId, version, 0);
        usedNonce[order.seller][order.nonce] = true;
        usedOffer[order.seller][order.offerId] = true;
        usedOffer[order.buyer][order.offerId] = true;
        escrows[orderId] = Escrow({
            seller: order.seller,
            amount: order.amount,
            buyer: order.buyer,
            state: State.Bound,
            boundAt: uint64(block.timestamp),
            offerId: order.offerId
        });
        uint256 expectedBalance = paymentToken.balanceOf(address(this)) + order.amount;
        paymentToken.safeTransferFrom(msg.sender, address(this), order.amount);
        require(paymentToken.balanceOf(address(this)) == expectedBalance, UnexpectedDeposit());
        emit FundedAndBound(orderId, order.seller, order.buyer, order.amount, order.offerId);
    }

    /// @notice Any submitter, fixed recipient. Steam evidence must match the current pin.
    function settle(bytes32 orderId, SteamEvidence calldata evidence, bytes calldata proof) external nonReentrant {
        Escrow storage order = _bound(orderId);
        require(evidence.offerId == order.offerId && !usedTrade[order.seller][evidence.tradeId], InvalidEvidence());
        _checkOutcome(evidence, order.boundAt);
        _verifyEvidence(orderId, evidence, proof, order.boundAt);

        if (evidence.tradeId != 0) usedTrade[order.seller][evidence.tradeId] = true;
        _resolve(orderId, order, evidence.outcome == Outcome.Delivered, evidence.tradeId);
    }

    function _checkOutcome(SteamEvidence calldata evidence, uint64 boundAt) private pure {
        require(evidence.outcome != Outcome.LiveOffer, InvalidEvidence());
        if (evidence.outcome == Outcome.FailedOffer) {
            // No trade took place.
            require(
                evidence.tradeId == 0 && evidence.tradeStartedAt == 0 && evidence.protectionEndsAt == 0,
                InvalidEvidence()
            );
            return;
        }

        // A completed or reversed trade must start between funding and the new Steam read.
        require(evidence.tradeId != 0, InvalidEvidence());
        require(
            evidence.tradeStartedAt >= boundAt && evidence.tradeStartedAt <= evidence.requestStartedAt,
            InvalidEvidence()
        );
        if (evidence.outcome == Outcome.Reversed) {
            require(evidence.protectionEndsAt == 0, InvalidEvidence());
            return;
        }

        // Steam supplies the settlement time. A read started before it cannot authorize release.
        require(
            evidence.tradeStartedAt <= evidence.protectionEndsAt
                && evidence.protectionEndsAt <= evidence.requestStartedAt,
            InvalidEvidence()
        );
    }

    /// @notice Either outcome can be relayed when both parties sign the same resolution.
    function resolveByAgreement(
        bytes32 orderId,
        bool release,
        bytes calldata sellerSignature,
        bytes calldata buyerSignature
    ) external nonReentrant {
        Escrow storage order = _bound(orderId);
        _requireBothSignatures(order, hashResolution(orderId, release), sellerSignature, buyerSignature);
        _resolve(orderId, order, release, 0);
    }

    function _bound(bytes32 orderId) private view returns (Escrow storage order) {
        order = escrows[orderId];
        require(order.state == State.Bound, InvalidState());
    }

    function _requireBothSignatures(
        Escrow storage order,
        bytes32 digest,
        bytes calldata sellerSignature,
        bytes calldata buyerSignature
    ) private view {
        require(SignatureChecker.isValidSignatureNowCalldata(order.seller, digest, sellerSignature), InvalidSignature());
        require(SignatureChecker.isValidSignatureNowCalldata(order.buyer, digest, buyerSignature), InvalidSignature());
    }

    // The registry binds started to a canonical header and enforces READ_WINDOW
    // for both paths. This check orders the remaining timestamps.
    function _checkRead(uint64 started, uint64 observed) private view {
        require(started <= observed && observed <= block.timestamp, InvalidEvidence());
    }

    function _verifyEvidence(
        bytes32 orderId,
        SteamEvidence calldata evidence,
        bytes calldata proof,
        uint64 earliestRequest
    ) private view {
        require(evidence.requestStartedAt >= earliestRequest, InvalidEvidence());
        _checkRead(evidence.requestStartedAt, evidence.observedAt);
        Policy memory p = policies[orderId];
        // The client can predict a future epoch. Require a new canonical read after migration too.
        require(evidence.requestStartedAt > p.changedAt, InvalidEvidence());
        require(
            steamVerifier.verify(p.version, p.epoch, hashEvidence(orderId, evidence), evidence.requestStartedAt, proof),
            InvalidEvidence()
        );
    }

    function _resolve(bytes32 orderId, Escrow storage order, bool release, uint64 tradeId) private {
        order.state = release ? State.Released : State.Refunded;
        paymentToken.safeTransfer(release ? order.seller : order.buyer, order.amount);
        emit Resolved(orderId, order.state, tradeId);
    }
}

contract R7SteamTradeEscrow is VersionedEscrow {
    constructor()
        VersionedEscrow(IERC20Metadata(0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48), new EthereumVerifierRegistry())
    {}
}
