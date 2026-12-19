// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.33;

import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {Memory} from "@openzeppelin/contracts/utils/Memory.sol";
import {SafeCast} from "@openzeppelin/contracts/utils/math/SafeCast.sol";
import {RLP} from "@openzeppelin/contracts/utils/RLP.sol";

interface IRegistrationVerifier {
    function verify(bytes calldata seal, bytes32 imageId, bytes32 journalDigest) external view;
    function paused() external view returns (bool);
}

/// @notice Publication is permissionless. Selection is per order, never global.
/// @dev Inherits the R6 journal format, anchor validation and key lifetimes.
/// The verifier for receipts is fixed. Publishers supply data, never executable addresses.
abstract contract VerifierRegistry {
    struct Version {
        bytes32 guestId;
        bytes32 workload;
    }

    mapping(bytes32 => Version) public versions;
    event Published(bytes32 indexed version, bytes32 indexed guestId, bytes32 indexed workload);
    error InvalidVersion();

    bytes4 public constant SELECTOR = 0xe71e6620;
    uint64 public constant KEY_LIFETIME = 1 hours;
    uint64 public constant PROOF_WINDOW = 30 minutes;
    uint64 public constant READ_WINDOW = 5 minutes;

    struct Observer {
        bytes32 certificateSha256;
        uint64 registeredAt;
        uint64 expiresAt;
    }

    IRegistrationVerifier public immutable RECEIPTS;
    mapping(bytes32 => mapping(address => Observer)) public observers;
    // Retirement is global for a key. Untrusted versions cannot retire another key.
    mapping(address => bool) public retired;

    event Registered(
        bytes32 indexed version, address indexed signer, bytes32 indexed certificateSha256, uint64 expiresAt
    );
    event Retired(address indexed signer);

    error InvalidConfiguration();
    error InvalidAnchor();
    error InvalidRegistration();
    error InvalidRetirement();

    constructor(IRegistrationVerifier verifier) {
        if (block.chainid != 1 || address(verifier).code.length == 0) {
            revert InvalidConfiguration();
        }
        RECEIPTS = verifier;
    }

    function publish(bytes32 guestId, bytes32 workload) external returns (bytes32 version) {
        version = keccak256(abi.encode(guestId, workload));
        if (guestId == 0 || workload == 0 || version == 0) revert InvalidVersion();
        // Idempotent so a third party publishing identical inputs first is harmless.
        if (!exists(version)) {
            versions[version] = Version(guestId, workload);
            emit Published(version, guestId, workload);
        }
    }

    function exists(bytes32 version) public view returns (bool) {
        return versions[version].guestId != 0;
    }

    // No pre-read transaction or trusted RPC timestamp. Both fields are inside a
    // canonical Ethereum execution header. Invalid RLP fails closed.
    function _anchor(bytes calldata header, uint64 window) private view returns (bytes32 challenge, uint64 time) {
        if (header.length == 0 || header.length > 2048) revert InvalidAnchor();
        challenge = keccak256(header);
        Memory.Slice[] memory fields = RLP.decodeList(header);
        if (fields.length < 15) revert InvalidAnchor();
        uint256 number = RLP.readUint256(fields[8]);
        uint256 timestamp = RLP.readUint256(fields[11]);
        if (
            challenge == 0 || blockhash(number) != challenge || timestamp == 0 || timestamp > block.timestamp
                || block.timestamp - timestamp > window
        ) revert InvalidAnchor();
        time = SafeCast.toUint64(timestamp);
    }

    /// @notice Any account can pay for enrolling the TD's own key and TLS certificate.
    function register(
        bytes32 version,
        address signer,
        bytes32 certificateSha256,
        bytes calldata header,
        bytes calldata seal
    ) external {
        if (
            !exists(version) || retired[signer] || signer == address(0) || certificateSha256 == 0
                || observers[version][signer].expiresAt != 0 || seal.length != 260 || bytes4(seal[:4]) != SELECTOR
                || RECEIPTS.paused()
        ) revert InvalidRegistration();
        (bytes32 challenge, uint64 time) = _anchor(header, PROOF_WINDOW);
        bytes32 identity =
            sha256(abi.encodePacked("JJSKIN/TDX/register/v1", block.chainid, address(this), signer, certificateSha256));
        // Guest commits exactly 104 bytes: measurement, full REPORTDATA, appraisal time.
        Version memory policy = versions[version];
        bytes32 journal = sha256(abi.encodePacked(policy.workload, identity, challenge, time));
        RECEIPTS.verify(seal, policy.guestId, journal);
        uint64 expiry = time + KEY_LIFETIME;
        observers[version][signer] = Observer({
            certificateSha256: certificateSha256, registeredAt: SafeCast.toUint64(block.timestamp), expiresAt: expiry
        });
        emit Registered(version, signer, certificateSha256, expiry);
    }

    /// @notice Anyone can submit a permanent retirement authorized by this key alone.
    function retire(address signer, bytes calldata authorization) external {
        bytes32 digest = keccak256(abi.encodePacked("JJSKIN/TDX/retire/v1", block.chainid, address(this), signer));
        (address recovered, ECDSA.RecoverError error,) = ECDSA.tryRecoverCalldata(digest, authorization);
        if (error != ECDSA.RecoverError.NoError || recovered != signer || retired[signer]) {
            revert InvalidRetirement();
        }
        retired[signer] = true;
        emit Retired(signer);
    }

    function active(bytes32 version, address signer) public view returns (bool) {
        return !retired[signer] && block.timestamp < observers[version][signer].expiresAt && !RECEIPTS.paused();
    }

    /// @dev proof = compact wire concatenation of r || s || v || canonical RLP header.
    /// The measured program fixes the anchor before opening MPC-TLS and uses
    /// the same timestamp inside the escrow's EIP-712 statement.
    function verify(bytes32 version, uint64 epoch, bytes32 statement, uint64 started, bytes calldata proof)
        external
        view
        returns (bool)
    {
        if (proof.length <= 65) return false;
        (bytes32 challenge, uint64 time) = _anchor(proof[65:], READ_WINDOW);
        if (time != started) return false;
        bytes32 digest = keccak256(
            abi.encodePacked(
                "JJSKIN/TDX/observe/r7", version, epoch, block.chainid, address(this), challenge, time, statement
            )
        );
        (address signer, ECDSA.RecoverError error,) = ECDSA.tryRecoverCalldata(digest, proof[:65]);
        return error == ECDSA.RecoverError.NoError && active(version, signer)
            && observers[version][signer].registeredAt <= time;
    }
}

contract EthereumVerifierRegistry is VerifierRegistry {
    // RISC Zero 3.1.0. Keep its one-way emergency stop in the trust boundary.
    address private constant STOP = 0x5144A37e65fd032F628663Cb21E16490378a8630;
    address private constant GROTH16 = 0x8c915b5071206C6E328BC18529586c513408aB3b;

    constructor() VerifierRegistry(IRegistrationVerifier(STOP)) {
        if (
            STOP.codehash != 0x79f5fa006e3ce08e49984495ffd9dc4d17379e5118696c8ac13b94545b3f1e21
                || GROTH16.codehash != 0x8639f10cacfaa87a9e4f18db3a357ae496a9c835e74ab43ac0c63143226bc59a
                || RECEIPTS.paused()
        ) revert InvalidConfiguration();
    }
}
