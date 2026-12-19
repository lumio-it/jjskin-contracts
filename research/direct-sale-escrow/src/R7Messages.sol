// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.33;

import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";

/// @dev R7 wire types and EIP-712 encoders. No mutable storage or token access.
/// The order ID is stable. Only the quote authorizes its initial version.
abstract contract R7Messages is EIP712 {
    constructor() EIP712("CS2 Steam Trade Escrow", "3") {}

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

    string private constant ORDER_TYPE =
        "Order(address seller,address buyer,uint64 sellerSteamId,uint64 buyerSteamId,uint64 offerId,uint64[] assetIds,uint96 amount,bytes32 nonce,uint64 fundBy)";
    bytes32 public constant ORDER_TYPEHASH = keccak256(bytes(ORDER_TYPE));
    // Authenticate the pending buyer-created offer independently of its optional Steam message.
    // IDs are sorted aliases of the original CS2 assets. The buyer item list is empty.
    bytes32 public constant OFFER_TYPEHASH = keccak256(
        "PendingOffer(bytes32 orderId,uint64 offerId,uint64 sellerSteamId,uint64 buyerSteamId,bytes32 sellerItemsHash,bytes32 buyerItemsHash,uint64 requestStartedAt,uint64 observedAt)"
    );
    bytes32 public constant EVIDENCE_TYPEHASH = keccak256(
        "SteamEvidence(bytes32 orderId,uint64 offerId,uint64 tradeId,uint64 tradeStartedAt,uint64 requestStartedAt,uint64 observedAt,uint64 protectionEndsAt,uint8 outcome)"
    );
    bytes32 public constant QUOTE_TYPEHASH =
        keccak256(abi.encodePacked("Quote(Order order,bytes32 version)", ORDER_TYPE));
    bytes32 public constant MIGRATION_TYPEHASH =
        keccak256("Migration(bytes32 orderId,bytes32 fromVersion,bytes32 toVersion,uint64 epoch,uint64 deadline)");
    bytes32 public constant RESOLUTION_TYPEHASH =
        keccak256("Resolution(bytes32 orderId,bytes32 version,uint64 epoch,bool release)");

    function hashOrder(Order calldata order) public view returns (bytes32) {
        return _hashTypedDataV4(_terms(order, keccak256(abi.encodePacked(order.assetIds))));
    }

    function _terms(Order calldata order, bytes32 itemsHash) internal pure returns (bytes32) {
        return keccak256(
            abi.encode(
                ORDER_TYPEHASH,
                order.seller,
                order.buyer,
                order.sellerSteamId,
                order.buyerSteamId,
                order.offerId,
                itemsHash,
                order.amount,
                order.nonce,
                order.fundBy
            )
        );
    }

    function hashEvidence(bytes32 orderId, SteamEvidence calldata evidence) public view returns (bytes32) {
        return _hashTypedDataV4(keccak256(abi.encode(EVIDENCE_TYPEHASH, orderId, evidence)));
    }

    function hashQuote(Order calldata order, bytes32 version) external view returns (bytes32) {
        return _quote(_terms(order, keccak256(abi.encodePacked(order.assetIds))), version);
    }

    function _quote(bytes32 terms, bytes32 version) internal view returns (bytes32) {
        return _hashTypedDataV4(keccak256(abi.encode(QUOTE_TYPEHASH, terms, version)));
    }

    function _hashPendingOffer(
        Order calldata order,
        bytes32 orderId,
        bytes32 itemsHash,
        uint64 requestStartedAt,
        uint64 observedAt
    ) internal view returns (bytes32) {
        return _hashTypedDataV4(
            keccak256(
                abi.encode(
                    OFFER_TYPEHASH,
                    orderId,
                    order.offerId,
                    order.sellerSteamId,
                    order.buyerSteamId,
                    itemsHash,
                    keccak256(""), // The buyer sends no Steam items.
                    requestStartedAt,
                    observedAt
                )
            )
        );
    }
}
