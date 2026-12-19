// SPDX-License-Identifier: MIT
pragma solidity 0.8.33;

import {Test} from "forge-std/Test.sol";
import {IERC20Metadata} from "@openzeppelin/contracts/token/ERC20/extensions/IERC20Metadata.sol";

abstract contract TdxFixtures is Test {
    uint256 constant SELLER_KEY = uint256(keccak256("tdx synthetic test only: seller"));
    address constant BUYER = 0x79f61a96862f673D21B5AB952d5A5511b34D037D;
    address constant ESCROW = 0xE29CE052e616B647f974795a0F38c2a16B2A6863;
    address constant REGISTRY = 0x81e25B6B96A95fE97bF5029ee89d6183520C0573;
    bytes32 constant WORKLOAD = 0x8888888888888888888888888888888888888888888888888888888888888888;
    bytes32 constant IMAGE = 0x32a7fcaadea43adb32e986ae541e345b120e4fad54bbeac959a460b9eda54148;

    IERC20Metadata token;
    string vector;
    string headers;
    address a;
    address b;
    bytes32 orderId;

    function _loadFixtures(IERC20Metadata money) internal {
        vm.chainId(1);
        headers = vm.readFile("test/tdx-headers.json");
        vector = vm.readFile("test/tdx-vectors.json");
        token = money;
        a = vm.parseJsonAddress(vector, ".a.signer");
        b = vm.parseJsonAddress(vector, ".b.signer");
        assertNotEq(a, b);
    }

    function _seal() internal pure returns (bytes memory) {
        return abi.encodePacked(bytes4(0xe71e6620), new bytes(256));
    }

    function _header(string memory label) internal view returns (bytes memory) {
        return vm.parseJsonBytes(headers, string.concat(label, ".header"));
    }

    function _anchor(string memory label) internal returns (bytes memory header) {
        header = _header(label);
        uint256 n = vm.parseJsonUint(headers, string.concat(label, ".n"));
        uint256 t = vm.parseJsonUint(headers, string.concat(label, ".timestamp"));
        bytes32 h = vm.parseJsonBytes32(headers, string.concat(label, ".hash"));
        assertEq(keccak256(header), h);
        vm.roll(n + 1);
        vm.warp(t + 12);
        vm.setBlockhash(n, h);
    }
}
