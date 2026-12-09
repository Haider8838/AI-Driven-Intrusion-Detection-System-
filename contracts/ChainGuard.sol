// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title ChainGuard - append-only audit trail for IDS alerts
/// @notice Stores the SHA-256 hash and minimal metadata of every intrusion
///         alert. Records can be added by authorized IDS nodes only and can
///         never be edited or removed.
contract ChainGuard {
    struct Record {
        bytes32 alertHash;      // SHA-256 of the canonical off-chain alert
        uint64 timestamp;       // block timestamp when the record was written
        address reporter;       // IDS node that submitted the alert
        uint16 confidenceBps;   // model confidence, 0..10000 (basis points)
        string attackType;      // e.g. "DoS", "Probe", "R2L", "U2R"
    }

    address public owner;
    mapping(address => bool) public authorized;

    Record[] private records;
    // alertHash => record id + 1 (0 means "not stored")
    mapping(bytes32 => uint256) private idPlusOne;

    event AlertLogged(
        uint256 indexed id,
        bytes32 indexed alertHash,
        address indexed reporter,
        string attackType,
        uint16 confidenceBps,
        uint256 timestamp
    );
    event NodeAuthorized(address indexed node, bool allowed);

    modifier onlyOwner() {
        require(msg.sender == owner, "ChainGuard: not owner");
        _;
    }

    modifier onlyAuthorized() {
        require(authorized[msg.sender], "ChainGuard: node not authorized");
        _;
    }

    constructor() {
        owner = msg.sender;
        authorized[msg.sender] = true;
        emit NodeAuthorized(msg.sender, true);
    }

    /// @notice Allow or block an IDS node from writing alerts.
    function setAuthorized(address node, bool allowed) external onlyOwner {
        authorized[node] = allowed;
        emit NodeAuthorized(node, allowed);
    }

    /// @notice Append one alert hash. Returns the new record id.
    function logAlert(
        bytes32 alertHash,
        string calldata attackType,
        uint16 confidenceBps
    ) external onlyAuthorized returns (uint256 id) {
        require(alertHash != bytes32(0), "ChainGuard: empty hash");
        require(idPlusOne[alertHash] == 0, "ChainGuard: duplicate alert");
        require(confidenceBps <= 10000, "ChainGuard: bad confidence");

        id = records.length;
        records.push(
            Record({
                alertHash: alertHash,
                timestamp: uint64(block.timestamp),
                reporter: msg.sender,
                confidenceBps: confidenceBps,
                attackType: attackType
            })
        );
        idPlusOne[alertHash] = id + 1;

        emit AlertLogged(id, alertHash, msg.sender, attackType, confidenceBps, block.timestamp);
    }

    /// @notice Number of alerts stored so far.
    function count() external view returns (uint256) {
        return records.length;
    }

    /// @notice Read one record by id.
    function getRecord(uint256 id)
        external
        view
        returns (
            bytes32 alertHash,
            uint64 timestamp,
            address reporter,
            uint16 confidenceBps,
            string memory attackType
        )
    {
        require(id < records.length, "ChainGuard: no such record");
        Record storage r = records[id];
        return (r.alertHash, r.timestamp, r.reporter, r.confidenceBps, r.attackType);
    }

    /// @notice Read a page of hashes and timestamps (used by the verifier).
    function getHashes(uint256 start, uint256 limit)
        external
        view
        returns (bytes32[] memory hashes, uint64[] memory timestamps)
    {
        uint256 total = records.length;
        if (start >= total) {
            return (new bytes32[](0), new uint64[](0));
        }
        uint256 end = start + limit;
        if (end > total) {
            end = total;
        }
        hashes = new bytes32[](end - start);
        timestamps = new uint64[](end - start);
        for (uint256 i = start; i < end; i++) {
            hashes[i - start] = records[i].alertHash;
            timestamps[i - start] = records[i].timestamp;
        }
    }

    /// @notice Check whether a hash is on-chain. Returns (found, id).
    function findHash(bytes32 alertHash) external view returns (bool found, uint256 id) {
        uint256 v = idPlusOne[alertHash];
        if (v == 0) {
            return (false, 0);
        }
        return (true, v - 1);
    }
}
