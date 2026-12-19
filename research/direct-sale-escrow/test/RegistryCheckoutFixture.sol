// SPDX-License-Identifier: MIT
pragma solidity 0.8.33;

import {IRegistrationVerifier} from "../src/VerifierRegistry.sol";

/// @dev Local wallet integration only. Synthetic seals echo the exact computed
/// journal and guest ID. Never used by the production escrow constructor.
contract CheckoutTestReceipts is IRegistrationVerifier {
    function paused() external pure returns (bool) {
        return false;
    }

    function verify(bytes calldata seal, bytes32 image, bytes32 journal) external pure {
        require(bytes32(seal[4:36]) == image && bytes32(seal[36:68]) == journal, "test receipt mismatch");
    }
}
