// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract WalletSecurity {
    address public owner;

    struct WalletCertificate {
        address walletAddress;
        string pqcPublicKey; // Registered Post-Quantum Cryptographic public key
        bool isActive;
        uint256 registeredAt;
    }

    struct ScamReport {
        address reportedAddress;
        address reporter;
        string reason;
        string description;
        uint256 timestamp;
    }

    struct TransactionProof {
        address sender;
        address recipient;
        uint8 riskScore;
        bytes pqcSignature; // Post-Quantum signature bytes
        uint256 timestamp;
    }

    // Mappings
    mapping(address => WalletCertificate) public certificates;
    mapping(address => ScamReport[]) public scamReports;
    mapping(address => uint256) public reportsCount;
    mapping(bytes32 => TransactionProof) public proofs;

    // Events
    event WalletRegistered(address indexed wallet, string pqcPublicKey);
    event ScamReported(address indexed reportedAddress, address indexed reporter, string reason);
    event ProofStored(bytes32 indexed proofHash, address indexed sender, address indexed recipient, uint8 riskScore);

    modifier onlyOwner() {
        require(msg.sender == owner, "Only the owner can execute this action");
        _;
    }

    constructor() {
        owner = msg.sender;
    }

    /**
     * @dev Registers the Post-Quantum Cryptography public key for a user wallet.
     * This public key is used to verify quantum-resistant signatures.
     */
    function registerWallet(string memory _pqcPublicKey) external {
        require(bytes(_pqcPublicKey).length > 0, "Public key cannot be empty");
        
        certificates[msg.sender] = WalletCertificate({
            walletAddress: msg.sender,
            pqcPublicKey: _pqcPublicKey,
            isActive: true,
            registeredAt: block.timestamp
        });

        emit WalletRegistered(msg.sender, _pqcPublicKey);
    }

    /**
     * @dev Submits a report about a scam or malicious address.
     */
    function reportScam(address _reportedAddress, string memory _reason, string memory _description) external {
        require(_reportedAddress != address(0), "Cannot report zero address");
        require(bytes(_reason).length > 0, "Reason cannot be empty");

        scamReports[_reportedAddress].push(ScamReport({
            reportedAddress: _reportedAddress,
            reporter: msg.sender,
            reason: _reason,
            description: _description,
            timestamp: block.timestamp
        }));

        reportsCount[_reportedAddress] += 1;

        emit ScamReported(_reportedAddress, msg.sender, _reason);
    }

    /**
     * @dev Stores a proof of transaction security verification and the client's PQC signature.
     */
    function storeTransactionProof(
        address _recipient,
        uint8 _riskScore,
        bytes memory _pqcSignature
    ) external returns (bytes32) {
        require(_recipient != address(0), "Recipient cannot be zero address");
        
        bytes32 proofHash = keccak256(abi.encodePacked(msg.sender, _recipient, _riskScore, block.timestamp));
        
        proofs[proofHash] = TransactionProof({
            sender: msg.sender,
            recipient: _recipient,
            riskScore: _riskScore,
            pqcSignature: _pqcSignature,
            timestamp: block.timestamp
        });

        emit ProofStored(proofHash, msg.sender, _recipient, _riskScore);
        return proofHash;
    }

    /**
     * @dev Gets a wallet's registered post-quantum public key.
     */
    function getWalletPublicKey(address _wallet) external view returns (string memory) {
        require(certificates[_wallet].isActive, "Wallet has no active certificate");
        return certificates[_wallet].pqcPublicKey;
    }

    /**
     * @dev Mock validation of Post-Quantum Signatures on-chain.
     * Dilithium/Falcon signature verification is too computationally expensive for current standard EVM.
     * A production implementation would use precompiles or cryptographic zk-SNARKs.
     */
    function verifyQuantumSignature(
        address _wallet,
        bytes32 _messageHash,
        bytes memory _signature
    ) external view returns (bool) {
        require(certificates[_wallet].isActive, "Signer does not have a registered certificate");
        
        // Simulates verifying the signature with the registered PQC public key.
        // If signature starts with 0x00, mock verify as failed (for test cases), otherwise succeed.
        if (_signature.length > 0 && _signature[0] == 0x00) {
            return false;
        }
        
        return true;
    }
}
