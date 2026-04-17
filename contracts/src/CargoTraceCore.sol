// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

import "@openzeppelin/contracts/access/AccessControlEnumerable.sol";
import "@openzeppelin/contracts/security/Pausable.sol";
import "@openzeppelin/contracts/security/ReentrancyGuard.sol";
import "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import "@openzeppelin/contracts/utils/structs/EnumerableSet.sol";
import "./libraries/MerkleProof.sol";

/**
 * @title CargoTraceCore
 * @author CargoTrace Team
 * @notice Production-ready supply chain tracking with batch Merkle aggregation
 * @dev Implements L2-GasOpt research paper specifications
 */
contract CargoTraceCore is AccessControlEnumerable, Pausable, ReentrancyGuard, EIP712 {
    using EnumerableSet for EnumerableSet.AddressSet;
    using EnumerableSet for EnumerableSet.Bytes32Set;

    // ============ Constants ============
    
    bytes32 public constant MANUFACTURER_ROLE = keccak256("MANUFACTURER_ROLE");
    bytes32 public constant VERIFIER_ROLE = keccak256("VERIFIER_ROLE");
    bytes32 public constant ADMIN_ROLE = keccak256("ADMIN_ROLE");
    bytes32 public constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");
    
    uint256 public constant MAX_BATCH_SIZE = 10000;      // Max 10k products per batch
    uint256 public constant MIN_BATCH_SIZE = 1;
    uint256 public constant BATCH_COOLDOWN = 1 hours;    // Anti-spam
    
    // ============ Structs ============
    
    struct Batch {
        bytes32 merkleRoot;           // Root of product hashes
        string ipfsCid;               // IPFS content identifier
        uint256 timestamp;            // Creation timestamp
        address manufacturer;         // Who created this batch
        uint8 status;                 // 0=Active, 1=Shipped, 2=Delivered, 3=Disputed
        uint256 productCount;         // Number of products in batch
        bytes32 previousBatchHash;    // For chain integrity
        uint256 totalTransfers;       // Number of custody transfers
    }
    
    struct Product {
        uint256 batchId;
        uint256 index;                // Index within batch
        bytes32 productHash;          // Unique product identifier
        address currentOwner;         // Current custodian
        uint256 lastUpdate;
        uint8 status;
    }
    
    struct CustodyTransfer {
        uint256 productId;
        address from;
        address to;
        uint256 timestamp;
        string proofCid;              // Delivery photo/signature
        bytes32 signature;            // EIP-712 signature
    }
    
    // ============ State Variables ============
    
    mapping(uint256 => Batch) public batches;
    mapping(uint256 => Product) public products;
    mapping(uint256 => CustodyTransfer[]) public productHistory;
    mapping(bytes32 => bool) public usedProductHashes;
    mapping(address => uint256) public lastBatchTime;
    
    EnumerableSet.AddressSet private authorizedVerifiers;
    EnumerableSet.Bytes32Set private activeBatches;
    
    uint256 public batchCounter;
    uint256 public productCounter;
    uint256 public transferCounter;
    
    uint256 public baseGasFee;        // Dynamic fee adjustment
    uint256 public totalBatchesSubmitted;
    uint256 public totalProductsTracked;
    
    // ============ Events ============
    
    event BatchCreated(
        uint256 indexed batchId,
        bytes32 merkleRoot,
        string ipfsCid,
        address indexed manufacturer,
        uint256 productCount,
        uint256 timestamp
    );
    
    event ProductVerified(
        uint256 indexed productId,
        uint256 indexed batchId,
        bytes32 productHash,
        address verifier
    );
    
    event CustodyTransferred(
        uint256 indexed transferId,
        uint256 indexed productId,
        address indexed from,
        address to,
        string proofCid,
        uint256 timestamp
    );
    
    event BatchStatusUpdated(
        uint256 indexed batchId,
        uint8 oldStatus,
        uint8 newStatus,
        address updater
    );
    
    event FeeUpdated(uint256 oldFee, uint256 newFee);
    event VerifierAdded(address indexed verifier);
    event VerifierRemoved(address indexed verifier);
    
    // ============ Constructor ============
    
    constructor() 
        EIP712("CargoTrace", "1.0.0") 
    {
        _grantRole(DEFAULT_ADMIN_ROLE, msg.sender);
        _grantRole(ADMIN_ROLE, msg.sender);
        _grantRole(MANUFACTURER_ROLE, msg.sender);
        _grantRole(UPGRADER_ROLE, msg.sender);
        
        baseGasFee = 0.001 ether;
    }
    
    // ============ Batch Management ============
    
    /**
     * @notice Create a new batch of products (L2-GasOpt core innovation)
     * @param _merkleRoot Root hash of product Merkle tree
     * @param _ipfsCid IPFS CID containing product data
     * @param _productCount Number of products in this batch
     * @return batchId The newly created batch ID
     */
    function createBatch(
        bytes32 _merkleRoot,
        string memory _ipfsCid,
        uint256 _productCount
    ) 
        external 
        nonReentrant 
        whenNotPaused 
        onlyRole(MANUFACTURER_ROLE) 
        returns (uint256)
    {
        require(_productCount >= MIN_BATCH_SIZE, "Batch too small");
        require(_productCount <= MAX_BATCH_SIZE, "Batch exceeds max size");
        require(block.timestamp >= lastBatchTime[msg.sender] + BATCH_COOLDOWN, "Cooldown active");
        require(bytes(_ipfsCid).length > 0, "IPFS CID required");
        require(_merkleRoot != bytes32(0), "Invalid merkle root");
        
        lastBatchTime[msg.sender] = block.timestamp;
        
        batchCounter++;
        bytes32 previousHash = batchCounter > 1 ? 
            keccak256(abi.encodePacked(batches[batchCounter - 1].merkleRoot)) : 
            bytes32(0);
        
        batches[batchCounter] = Batch({
            merkleRoot: _merkleRoot,
            ipfsCid: _ipfsCid,
            timestamp: block.timestamp,
            manufacturer: msg.sender,
            status: 0,
            productCount: _productCount,
            previousBatchHash: previousHash,
            totalTransfers: 0
        });
        
        activeBatches.add(bytes32(batchCounter));
        totalBatchesSubmitted++;
        totalProductsTracked += _productCount;
        
        emit BatchCreated(
            batchCounter, 
            _merkleRoot, 
            _ipfsCid, 
            msg.sender, 
            _productCount, 
            block.timestamp
        );
        
        return batchCounter;
    }
    
    /**
     * @notice Verify a product using Merkle proof (gas-optimized)
     * @param _batchId Batch ID containing the product
     * @param _proof Merkle proof array
     * @param _leafHash Hash of the product
     * @param _index Index of product in batch
     */
    function verifyProduct(
        uint256 _batchId,
        bytes32[] calldata _proof,
        bytes32 _leafHash,
        uint256 _index
    ) 
        external 
        view 
        returns (bool)
    {
        require(_batchId <= batchCounter && _batchId > 0, "Invalid batch");
        
        Batch memory batch = batches[_batchId];
        require(batch.timestamp > 0, "Batch does not exist");
        
        bool isValid = MerkleProof.verify(_proof, batch.merkleRoot, _leafHash, _index);
        
        return isValid;
    }
    
    /**
     * @notice Register a product with proof (creates product record)
     * @param _batchId Batch ID
     * @param _productHash Unique product identifier
     * @param _proof Merkle proof
     * @param _index Index in batch
     */
    function registerProduct(
        uint256 _batchId,
        bytes32 _productHash,
        bytes32[] calldata _proof,
        uint256 _index
    ) 
        external 
        nonReentrant 
        whenNotPaused 
        returns (uint256 productId)
    {
        require(!usedProductHashes[_productHash], "Product already registered");
        require(verifyProduct(_batchId, _proof, _productHash, _index), "Invalid proof");
        
        usedProductHashes[_productHash] = true;
        productCounter++;
        
        products[productCounter] = Product({
            batchId: _batchId,
            index: _index,
            productHash: _productHash,
            currentOwner: batches[_batchId].manufacturer,
            lastUpdate: block.timestamp,
            status: 0
        });
        
        emit ProductVerified(productCounter, _batchId, _productHash, msg.sender);
        
        return productCounter;
    }
    
    // ============ Custody Management ============
    
    /**
     * @notice Transfer product custody with proof
     * @param _productId Product ID
     * @param _to New custodian address
     * @param _proofCid IPFS CID of delivery proof (photo/signature)
     * @param _signature EIP-712 signature for authorization
     */
    function transferCustody(
        uint256 _productId,
        address _to,
        string memory _proofCid,
        bytes memory _signature
    ) 
        external 
        nonReentrant 
        whenNotPaused 
        returns (uint256 transferId)
    {
        Product storage product = products[_productId];
        require(product.productHash != bytes32(0), "Product not found");
        require(product.currentOwner == msg.sender, "Not current owner");
        require(_to != address(0), "Invalid recipient");
        
        // Verify signature
        bytes32 digest = _hashTypedDataV4(
            keccak256(
                abi.encode(
                    keccak256("Transfer(uint256 productId,address to,string proofCid)"),
                    _productId,
                    _to,
                    keccak256(bytes(_proofCid))
                )
            )
        );
        
        address signer = ECDSA.recover(digest, _signature);
        require(signer == msg.sender, "Invalid signature");
        
        transferCounter++;
        transferId = transferCounter;
        
        productHistory[_productId].push(CustodyTransfer({
            productId: _productId,
            from: msg.sender,
            to: _to,
            timestamp: block.timestamp,
            proofCid: _proofCid,
            signature: bytes32(_signature)
        }));
        
        product.currentOwner = _to;
        product.lastUpdate = block.timestamp;
        
        // Update batch transfer count
        batches[product.batchId].totalTransfers++;
        
        emit CustodyTransferred(
            transferId,
            _productId,
            msg.sender,
            _to,
            _proofCid,
            block.timestamp
        );
    }
    
    // ============ Batch Operations ============
    
    /**
     * @notice Update batch status (e.g., Shipped, Delivered)
     */
    function updateBatchStatus(uint256 _batchId, uint8 _newStatus) 
        external 
        onlyRole(MANUFACTURER_ROLE) 
    {
        require(_batchId <= batchCounter, "Invalid batch");
        require(_newStatus <= 3, "Invalid status");
        
        Batch storage batch = batches[_batchId];
        require(batch.manufacturer == msg.sender, "Not manufacturer");
        
        uint8 oldStatus = batch.status;
        batch.status = _newStatus;
        
        emit BatchStatusUpdated(_batchId, oldStatus, _newStatus, msg.sender);
    }
    
    /**
     * @notice Get complete product history
     */
    function getProductHistory(uint256 _productId) 
        external 
        view 
        returns (CustodyTransfer[] memory) 
    {
        return productHistory[_productId];
    }
    
    /**
     * @notice Get batch details
     */
    function getBatchDetails(uint256 _batchId) 
        external 
        view 
        returns (
            bytes32 merkleRoot,
            string memory ipfsCid,
            address manufacturer,
            uint8 status,
            uint256 productCount,
            uint256 totalTransfers,
            uint256 timestamp
        ) 
    {
        Batch memory batch = batches[_batchId];
        return (
            batch.merkleRoot,
            batch.ipfsCid,
            batch.manufacturer,
            batch.status,
            batch.productCount,
            batch.totalTransfers,
            batch.timestamp
        );
    }
    
    // ============ Admin Functions ============
    
    function addVerifier(address _verifier) external onlyRole(ADMIN_ROLE) {
        require(authorizedVerifiers.add(_verifier), "Already verifier");
        _grantRole(VERIFIER_ROLE, _verifier);
        emit VerifierAdded(_verifier);
    }
    
    function removeVerifier(address _verifier) external onlyRole(ADMIN_ROLE) {
        require(authorizedVerifiers.remove(_verifier), "Not verifier");
        _revokeRole(VERIFIER_ROLE, _verifier);
        emit VerifierRemoved(_verifier);
    }
    
    function updateBaseFee(uint256 _newFee) external onlyRole(ADMIN_ROLE) {
        uint256 oldFee = baseGasFee;
        baseGasFee = _newFee;
        emit FeeUpdated(oldFee, _newFee);
    }
    
    function pause() external onlyRole(ADMIN_ROLE) {
        _pause();
    }
    
    function unpause() external onlyRole(ADMIN_ROLE) {
        _unpause();
    }
    
    // ============ View Functions ============
    
    function getTotalProductsTracked() external view returns (uint256) {
        return totalProductsTracked;
    }
    
    function getTotalBatches() external view returns (uint256) {
        return batchCounter;
    }
    
    function isVerifier(address _address) external view returns (bool) {
        return authorizedVerifiers.contains(_address);
    }
    
    function getActiveBatches() external view returns (bytes32[] memory) {
        return activeBatches.values();
    }
    
    function getBatchProductCount(uint256 _batchId) external view returns (uint256) {
        return batches[_batchId].productCount;
    }
}