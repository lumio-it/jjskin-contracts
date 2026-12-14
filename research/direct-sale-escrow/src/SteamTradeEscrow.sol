// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.33;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {IERC20Metadata} from "@openzeppelin/contracts/token/ERC20/extensions/IERC20Metadata.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {SignatureChecker} from "@openzeppelin/contracts/utils/cryptography/SignatureChecker.sol";

interface ISteamEvidenceVerifier {
    /// @dev Authenticate the Steam evidence and verify the exact typed statement constructed by the escrow.
    function verify(bytes32 statement, bytes calldata proof) external view returns (bool);
}

/// @notice Research prototype for bilateral CS2 trades with a zero protocol fee.
contract SteamTradeEscrow is EIP712, ReentrancyGuard {
    using SafeERC20 for IERC20;

    enum State {
        None,
        Bound,
        Released,
        Refunded
    }

    enum Outcome {
        LiveOffer,
        Delivered,
        FailedOffer,
        Reversed
    }

    struct Order {
        address seller;
        address buyer;
        uint64 sellerSteamId;
        uint64 buyerSteamId;
        uint64 offerId;
        uint64[] assetIds;
        uint96 amount;
        bytes32 nonce;
        uint64 fundBy;
    }

    struct SteamEvidence {
        uint64 offerId;
        uint64 tradeId;
        uint64 tradeStartedAt;
        uint64 requestStartedAt;
        uint64 observedAt;
        uint64 protectionEndsAt;
        Outcome outcome;
    }

    struct Escrow {
        address seller;
        uint96 amount;
        address buyer;
        State state;
        uint64 boundAt;
        uint64 offerId;
    }

    bytes32 public constant ORDER_TYPEHASH = keccak256(
        "Order(address seller,address buyer,uint64 sellerSteamId,uint64 buyerSteamId,uint64 offerId,uint64[] assetIds,uint96 amount,bytes32 nonce,uint64 fundBy)"
    );
    // Authenticate the pending buyer-created offer independently of its optional Steam message.
    // Both lists use original CS2 asset IDs in app 730, context 2, sorted ascending.
    bytes32 public constant OFFER_TYPEHASH = keccak256(
        "PendingOffer(bytes32 orderId,uint64 offerId,uint64 sellerSteamId,uint64 buyerSteamId,bytes32 sellerItemsHash,bytes32 buyerItemsHash,uint64 requestStartedAt,uint64 observedAt)"
    );
    bytes32 public constant EVIDENCE_TYPEHASH = keccak256(
        "SteamEvidence(bytes32 orderId,uint64 offerId,uint64 tradeId,uint64 tradeStartedAt,uint64 requestStartedAt,uint64 observedAt,uint64 protectionEndsAt,uint8 outcome)"
    );
    bytes32 public constant RESOLUTION_TYPEHASH = keccak256("Resolution(bytes32 orderId,bool release)");
    uint256 public constant MAX_EVIDENCE_AGE = 1 hours;
    uint256 public constant MIN_PROTECTION = 7 days;
    uint256 public constant FINALITY_MARGIN = 5 minutes;

    IERC20 public immutable paymentToken;
    ISteamEvidenceVerifier public immutable steamVerifier;

    mapping(bytes32 => Escrow) public escrows;
    mapping(address => mapping(bytes32 => bool)) public usedNonce;
    mapping(uint64 => bool) public usedOffer;
    mapping(uint64 => bool) public usedTrade;

    event FundedAndBound(
        bytes32 indexed orderId, address indexed seller, address indexed buyer, uint96 amount, uint64 offerId
    );
    event Resolved(bytes32 indexed orderId, State state, uint64 indexed tradeId);

    error InvalidConfiguration();
    error InvalidOrder();
    error InvalidState();
    error InvalidSignature();
    error Deadline();
    error InvalidEvidence();
    error UnexpectedDeposit();

    constructor(IERC20Metadata token, ISteamEvidenceVerifier verifier) EIP712("CS2 Steam Trade Escrow", "3") {
        if (address(token).code.length == 0 || address(verifier).code.length == 0 || token.decimals() != 6) {
            revert InvalidConfiguration();
        }
        paymentToken = token;
        steamVerifier = verifier;
    }

    function hashOrder(Order calldata order) public view returns (bytes32) {
        return _hashTypedDataV4(
            keccak256(
                abi.encode(
                    ORDER_TYPEHASH,
                    order.seller,
                    order.buyer,
                    order.sellerSteamId,
                    order.buyerSteamId,
                    order.offerId,
                    keccak256(abi.encodePacked(order.assetIds)),
                    order.amount,
                    order.nonce,
                    order.fundBy
                )
            )
        );
    }

    function hashEvidence(bytes32 orderId, SteamEvidence calldata evidence) public view returns (bytes32) {
        return _hashTypedDataV4(keccak256(abi.encode(EVIDENCE_TYPEHASH, orderId, evidence)));
    }

    function hashResolution(bytes32 orderId, bool release) public view returns (bytes32) {
        return _hashTypedDataV4(keccak256(abi.encode(RESOLUTION_TYPEHASH, orderId, release)));
    }

    function fundAndBind(
        Order calldata order,
        bytes calldata sellerSignature,
        uint64 requestStartedAt,
        uint64 observedAt,
        bytes calldata proof
    ) external nonReentrant returns (bytes32 orderId) {
        if (
            msg.sender != order.buyer || order.seller == address(0) || order.seller == order.buyer
                || order.sellerSteamId == 0 || order.buyerSteamId == 0 || order.sellerSteamId == order.buyerSteamId
                || order.offerId == 0 || order.assetIds.length == 0 || order.amount == 0
                || usedNonce[order.seller][order.nonce]
        ) revert InvalidOrder();
        uint64 offerId = order.offerId;
        if (block.timestamp > order.fundBy) revert Deadline();
        uint64 previous;
        for (uint256 i; i < order.assetIds.length; ++i) {
            if (order.assetIds[i] <= previous) revert InvalidOrder();
            previous = order.assetIds[i];
        }

        orderId = hashOrder(order);
        if (!SignatureChecker.isValidSignatureNow(order.seller, orderId, sellerSignature)) revert InvalidSignature();
        if (
            usedOffer[offerId] || requestStartedAt > observedAt || observedAt > block.timestamp
                || block.timestamp - requestStartedAt > MAX_EVIDENCE_AGE
        ) revert InvalidEvidence();

        bytes32 statement = _hashTypedDataV4(
            keccak256(
                abi.encode(
                    OFFER_TYPEHASH,
                    orderId,
                    offerId,
                    order.sellerSteamId,
                    order.buyerSteamId,
                    keccak256(abi.encodePacked(order.assetIds)),
                    keccak256(""),
                    requestStartedAt,
                    observedAt
                )
            )
        );
        if (!steamVerifier.verify(statement, proof)) revert InvalidEvidence();

        usedNonce[order.seller][order.nonce] = true;
        usedOffer[offerId] = true;
        escrows[orderId] = Escrow({
            seller: order.seller,
            amount: order.amount,
            buyer: order.buyer,
            state: State.Bound,
            boundAt: uint64(block.timestamp),
            offerId: offerId
        });
        uint256 expectedBalance = paymentToken.balanceOf(address(this)) + order.amount;
        paymentToken.safeTransferFrom(msg.sender, address(this), order.amount);
        if (paymentToken.balanceOf(address(this)) != expectedBalance) revert UnexpectedDeposit();
        emit FundedAndBound(orderId, order.seller, order.buyer, order.amount, offerId);
    }

    function settle(bytes32 orderId, SteamEvidence calldata evidence, bytes calldata proof) external nonReentrant {
        Escrow storage order = escrows[orderId];
        if (order.state != State.Bound) revert InvalidState();
        if (evidence.offerId != order.offerId || evidence.outcome == Outcome.LiveOffer) revert InvalidEvidence();

        bool release = evidence.outcome == Outcome.Delivered;
        bool completedTrade = release || evidence.outcome == Outcome.Reversed;
        if (completedTrade != (evidence.tradeId != 0) || usedTrade[evidence.tradeId]) {
            revert InvalidEvidence();
        }
        // Steam time_init must follow the deposit, even for a delayed proof of an old trade.
        if (completedTrade) {
            if (evidence.tradeStartedAt < order.boundAt || evidence.tradeStartedAt > evidence.requestStartedAt) {
                revert InvalidEvidence();
            }
        } else if (evidence.tradeStartedAt != 0) {
            revert InvalidEvidence();
        }
        if (release) {
            if (
                evidence.protectionEndsAt < uint256(evidence.tradeStartedAt) + MIN_PROTECTION
                    || evidence.requestStartedAt < uint256(evidence.protectionEndsAt) + FINALITY_MARGIN
            ) revert InvalidEvidence();
        } else if (evidence.protectionEndsAt != 0) {
            revert InvalidEvidence();
        }
        _verifyEvidence(orderId, evidence, proof, order.boundAt);

        if (completedTrade) usedTrade[evidence.tradeId] = true;
        _resolve(orderId, order, release, evidence.tradeId);
    }

    /// @notice Either outcome can be relayed when both parties sign the same resolution.
    function resolveByAgreement(
        bytes32 orderId,
        bool release,
        bytes calldata sellerSignature,
        bytes calldata buyerSignature
    ) external nonReentrant {
        Escrow storage order = escrows[orderId];
        if (order.state != State.Bound) revert InvalidState();
        bytes32 digest = hashResolution(orderId, release);
        if (
            !SignatureChecker.isValidSignatureNow(order.seller, digest, sellerSignature)
                || !SignatureChecker.isValidSignatureNow(order.buyer, digest, buyerSignature)
        ) revert InvalidSignature();
        _resolve(orderId, order, release, 0);
    }

    function _verifyEvidence(
        bytes32 orderId,
        SteamEvidence calldata evidence,
        bytes calldata proof,
        uint64 earliestRequest
    ) private view {
        if (
            evidence.requestStartedAt < earliestRequest || evidence.requestStartedAt > evidence.observedAt
                || evidence.observedAt > block.timestamp || block.timestamp - evidence.observedAt > MAX_EVIDENCE_AGE
                || !steamVerifier.verify(hashEvidence(orderId, evidence), proof)
        ) revert InvalidEvidence();
    }

    function _resolve(bytes32 orderId, Escrow storage order, bool release, uint64 tradeId) private {
        order.state = release ? State.Released : State.Refunded;
        paymentToken.safeTransfer(release ? order.seller : order.buyer, order.amount);
        emit Resolved(orderId, order.state, tradeId);
    }
}
