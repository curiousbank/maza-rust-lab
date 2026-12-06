// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2017 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <merkleblock.h>

#include <consensus/zap.h>
#include <consensus/consensus.h>

CMerkleBlock::CMerkleBlock(const CBlock& block, CBloomFilter* filter, const std::set<uint256>* txids)
{
    header = block.GetBlockHeader();

    std::vector<bool> vMatch;
    std::vector<uint256> vHashes;

    vMatch.reserve(block.vtx.size());
    vHashes.reserve(block.vtx.size());

    for (unsigned int i = 0; i < block.vtx.size(); i++)
    {
        const uint256& hash = block.vtx[i]->GetHash();
        if (txids && txids->count(hash)) {
            vMatch.push_back(true);
        } else if (filter && filter->IsRelevantAndUpdate(*block.vtx[i])) {
            vMatch.push_back(true);
            vMatchedTxn.emplace_back(i, hash);
        } else {
            vMatch.push_back(false);
        }
        vHashes.push_back(hash);
    }

    txn = CPartialMerkleTree(vHashes, vMatch);
}

CPartialMerkleTree::CPartialMerkleTree(const std::vector<uint256>& leaves, const std::vector<bool>& selected)
    : nTransactions(0), fBad(true)
{
    if (leaves.empty() || leaves.size() > MAX_BLOCK_WEIGHT / MIN_TRANSACTION_WEIGHT || leaves.size() != selected.size())
        return;

    nTransactions = leaves.size();
    const std::vector<uint8_t> mask(selected.begin(), selected.end());
    vFlags.resize((3 * leaves.size() + 7) / 8);
    vHash.resize(leaves.size());
    size_t hashes = 0;
    const size_t bytes = zap_partial_build(leaves.data(), mask.data(), leaves.size(), ZapHashMerklePair,
                                           vFlags.data(), vHash.data(), &hashes);
    vFlags.resize(bytes);
    vHash.resize(hashes);
    fBad = false;
}

CPartialMerkleTree::CPartialMerkleTree() : nTransactions(0), fBad(true) {}

uint256 CPartialMerkleTree::ExtractMatches(std::vector<uint256>& matches, std::vector<unsigned int>& indices)
{
    matches.clear();
    if (fBad || nTransactions == 0 || nTransactions > MAX_BLOCK_WEIGHT / MIN_TRANSACTION_WEIGHT ||
        vHash.empty() || vHash.size() > nTransactions || vFlags.empty())
        return uint256();

    uint256 root;
    size_t found = 0;
    matches.resize(vHash.size());
    std::vector<uint32_t> positions(vHash.size());
    if (!zap_partial_extract(nTransactions, vHash.data(), vHash.size(), vFlags.data(), vFlags.size(),
                             ZapHashMerklePair, &root, matches.data(), positions.data(), &found)) {
        matches.clear();
        return uint256();
    }
    matches.resize(found);
    indices.insert(indices.end(), positions.begin(), positions.begin() + found);
    return root;
}
