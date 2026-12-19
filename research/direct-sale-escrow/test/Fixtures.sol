// SPDX-License-Identifier: MIT
pragma solidity 0.8.33;

import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";

/// @dev Model the ERC-1271 interface of a delegated address. No vendor SDK is needed.
contract DelegatedSeller is IERC1271 {
    function isValidSignature(bytes32 digest, bytes calldata signature) external view returns (bytes4) {
        return ECDSA.recover(digest, signature) == address(this) ? IERC1271.isValidSignature.selector : bytes4(0);
    }
}

contract FixtureUSDC is ERC20("Fixture USDC", "fUSDC") {
    constructor(address buyer, uint256 amount) {
        _mint(buyer, amount);
    }

    function decimals() public pure override returns (uint8) {
        return 6;
    }
}
