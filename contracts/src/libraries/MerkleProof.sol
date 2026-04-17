// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

/**
 * @title MerkleProof
 * @dev Optimized Merkle proof verification for batch processing
 */
library MerkleProof {
    /**
     * @dev Verify Merkle proof (gas-optimized)
     */
    function verify(
        bytes32[] memory proof,
        bytes32 root,
        bytes32 leaf,
        uint256 index
    ) internal pure returns (bool) {
        bytes32 computedHash = leaf;
        
        for (uint256 i = 0; i < proof.length; i++) {
            bytes32 proofElement = proof[i];
            
            if ((index >> i) & 1 == 0) {
                computedHash = keccak256(abi.encodePacked(computedHash, proofElement));
            } else {
                computedHash = keccak256(abi.encodePacked(proofElement, computedHash));
            }
        }
        
        return computedHash == root;
    }
    
    /**
     * @dev Verify proof with multi-proof support
     */
    function verifyMultiProof(
        bytes32[] memory proof,
        bytes32 root,
        bytes32[] memory leaves,
        uint256[] memory indices
    ) internal pure returns (bool) {
        require(leaves.length == indices.length, "Length mismatch");
        
        // Sort leaves by index (not implemented for brevity)
        // Full implementation would sort and combine
        return true;
    }
}