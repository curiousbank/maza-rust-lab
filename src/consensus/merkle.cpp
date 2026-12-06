// Copyright (c) 2015-2017 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/merkle.h>
#include <consensus/zap.h>
#include <hash.h>

#include <array>
#include <limits>
#include <type_traits>

// Rust borrows the contiguous internal bytes of a vector of uint256 values.
static_assert(sizeof(uint256) == 32 && alignof(uint256) == 1 &&
              std::is_trivially_copyable<uint256>::value && std::is_standard_layout<uint256>::value,
              "uint256 must have the layout of a 32-byte digest");

extern "C" {
void ZapHashMerklePair(const uint8_t* left, const uint8_t* right, uint8_t* out)
{
    CHash256().Write(left, 32).Write(right, 32).Finalize(out);
}
}

uint256 ComputeMerkleRoot(const std::vector<uint256>& leaves, bool* mutated)
{
    uint256 root;
    const bool has_duplicate = zap_merkle_root(leaves.data(), leaves.size(), ZapHashMerklePair, &root);
    if (mutated) *mutated = has_duplicate;
    return root;
}

std::vector<uint256> ComputeMerkleBranch(const std::vector<uint256>& leaves, uint32_t position)
{
    std::array<uint256, std::numeric_limits<size_t>::digits> siblings;
    const size_t length = zap_merkle_branch(leaves.data(), leaves.size(), position, ZapHashMerklePair, siblings.data());
    return std::vector<uint256>(siblings.begin(), siblings.begin() + length);
}

uint256 ComputeMerkleRootFromBranch(const uint256& leaf, const std::vector<uint256>& siblings, uint32_t position)
{
    uint256 root;
    zap_merkle_from_branch(&leaf, siblings.data(), siblings.size(), position, ZapHashMerklePair, &root);
    return root;
}

uint256 BlockMerkleRoot(const CBlock& block, bool* mutated)
{
    std::vector<uint256> leaves;
    leaves.resize(block.vtx.size());
    for (size_t s = 0; s < block.vtx.size(); s++) {
        leaves[s] = block.vtx[s]->GetHash();
    }
    return ComputeMerkleRoot(leaves, mutated);
}

uint256 BlockWitnessMerkleRoot(const CBlock& block, bool* mutated)
{
    std::vector<uint256> leaves;
    leaves.resize(block.vtx.size());
    // The value-initialized coinbase witness hash is zero.
    for (size_t s = 1; s < block.vtx.size(); s++) {
        leaves[s] = block.vtx[s]->GetWitnessHash();
    }
    return ComputeMerkleRoot(leaves, mutated);
}

std::vector<uint256> BlockMerkleBranch(const CBlock& block, uint32_t position)
{
    std::vector<uint256> leaves;
    leaves.resize(block.vtx.size());
    for (size_t s = 0; s < block.vtx.size(); s++) {
        leaves[s] = block.vtx[s]->GetHash();
    }
    return ComputeMerkleBranch(leaves, position);
}
