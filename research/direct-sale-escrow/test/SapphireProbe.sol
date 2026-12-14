// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.33;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {SteamTradeEscrow, ISteamEvidenceVerifier} from "../src/SteamTradeEscrow.sol";

/// @dev Single, fixed test deposit. No mint authority, no real collateral.
contract ProbeToken is ERC20 {
    constructor(address buyer) ERC20("Sapphire escrow test only", "fUSDC") {
        require(block.chainid == 23295);
        _mint(buyer, 1_000_000);
    }

    function decimals() public pure override returns (uint8) {
        return 6;
    }
}

/// @dev The operator checks the ROFL registration off chain before setting signer.
/// This does not validate hardware attestation on chain.
contract ProbeVerifier is ISteamEvidenceVerifier {
    address public immutable signer;

    constructor(address testSigner) {
        require(block.chainid == 23295 && testSigner != address(0));
        signer = testSigner;
    }

    function verify(bytes32 statement, bytes calldata proof) external view returns (bool) {
        return ECDSA.recover(statement, proof) == signer;
    }
}

contract SapphireProbe {
    ProbeToken public immutable token;
    ProbeVerifier public immutable verifier;
    SteamTradeEscrow public immutable escrow;

    constructor(address testSigner) {
        token = new ProbeToken(msg.sender);
        verifier = new ProbeVerifier(testSigner);
        escrow = new SteamTradeEscrow(token, verifier);
    }
}
