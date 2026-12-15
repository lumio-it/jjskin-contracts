// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.33;

import {Test} from "forge-std/Test.sol";
import {SteamTradeEscrow} from "../src/SteamTradeEscrow.sol";
import {ProbeToken, ProbeVerifier} from "./SapphireProbe.sol";

/// @dev The Rust tests recreate this vector using synthetic Steam responses.
/// Solidity never signs pending or final evidence. Only the seller quote is signed here.
contract VerifierSettlementTest is Test {
    uint64 private constant START = 1_900_000_000;
    uint256 private constant SELLER_KEY = 0x2222222222222222222222222222222222222222222222222222222222222222;
    address private constant BUYER = 0x1111111111111111111111111111111111111111;
    address private constant ESCROW = 0x3333333333333333333333333333333333333333;

    SteamTradeEscrow private escrow;
    ProbeToken private token;
    bytes32 private id;
    string private vector;

    function setUp() public {
        vm.chainId(23295);
        vm.warp(START);
        vector = vm.readFile("test/settlement-vector.json");
        ProbeVerifier verifier = new ProbeVerifier(vm.parseJsonAddress(vector, ".verifier"));
        token = new ProbeToken(BUYER);
        deployCodeTo("SteamTradeEscrow.sol:SteamTradeEscrow", abi.encode(token, verifier), ESCROW);
        escrow = SteamTradeEscrow(ESCROW);
        uint256[] memory assets = vm.parseJsonUintArray(vector, ".assets");
        uint64[] memory ids = new uint64[](assets.length);
        for (uint256 i; i < ids.length; i++) {
            ids[i] = uint64(assets[i]);
        }
        SteamTradeEscrow.Order memory order = SteamTradeEscrow.Order({
            seller: vm.addr(SELLER_KEY),
            buyer: BUYER,
            sellerSteamId: uint64(vm.parseJsonUint(vector, ".sellerSteamId")),
            buyerSteamId: uint64(vm.parseJsonUint(vector, ".buyerSteamId")),
            offerId: uint64(vm.parseJsonUint(vector, ".offer")),
            assetIds: ids,
            amount: 1e6,
            nonce: 0x4444444444444444444444444444444444444444444444444444444444444444,
            fundBy: START + 900
        });
        id = escrow.hashOrder(order);
        assertEq(id, vm.parseJsonBytes32(vector, ".orderId"));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SELLER_KEY, id);
        bytes memory pending = vm.parseJsonBytes(vector, ".pending");
        vm.startPrank(BUYER);
        token.approve(ESCROW, 1e6);
        assertEq(escrow.fundAndBind(order, abi.encodePacked(r, s, v), START - 2, START, pending), id);
        vm.stopPrank();
        assertEq(token.balanceOf(ESCROW), 1e6);
        assertEq(token.allowance(BUYER, ESCROW), 0);
    }

    function testRustSellerDeliveryPaysWithoutBuyer() public {
        _resolve(".delivery", true);
    }

    function testRustBuyerReversalRefundsWithoutSeller() public {
        _resolve(".reversal", false);
    }

    function testRustBuyerCancellationRefundsWithoutSeller() public {
        _resolve(".cancelled", false);
    }

    function _resolve(string memory path, bool release) private {
        string memory field = string.concat(path, ".evidence.");
        SteamTradeEscrow.SteamEvidence memory e = SteamTradeEscrow.SteamEvidence({
            offerId: uint64(vm.parseJsonUint(vector, string.concat(field, "offerId"))),
            tradeId: uint64(vm.parseJsonUint(vector, string.concat(field, "tradeId"))),
            tradeStartedAt: uint64(vm.parseJsonUint(vector, string.concat(field, "tradeStartedAt"))),
            requestStartedAt: uint64(vm.parseJsonUint(vector, string.concat(field, "requestStartedAt"))),
            observedAt: uint64(vm.parseJsonUint(vector, string.concat(field, "observedAt"))),
            protectionEndsAt: uint64(vm.parseJsonUint(vector, string.concat(field, "protectionEndsAt"))),
            outcome: SteamTradeEscrow.Outcome(vm.parseJsonUint(vector, string.concat(field, "outcome")))
        });
        bytes memory proof = vm.parseJsonBytes(vector, string.concat(path, ".proof"));
        assertEq(id, vm.parseJsonBytes32(vector, string.concat(path, ".orderId")));
        vm.warp(e.observedAt + 1);
        address relay = makeAddr("independent relay");
        vm.prank(relay);
        escrow.settle(id, e, proof);
        assertEq(token.balanceOf(relay), 0);
        assertEq(token.balanceOf(ESCROW), 0);
        assertEq(token.balanceOf(vm.addr(SELLER_KEY)), release ? 1e6 : 0);
        assertEq(token.balanceOf(BUYER), release ? 0 : 1e6);
        vm.expectRevert(SteamTradeEscrow.InvalidState.selector);
        escrow.settle(id, e, proof);
    }
}
