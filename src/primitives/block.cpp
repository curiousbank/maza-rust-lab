// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2017 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/zap.h>
#include <algorithm>
#include <primitives/block.h>

#include <hash.h>
#include <streams.h>
#include <tinyformat.h>
#include <utilstrencodings.h>
#include <crypto/common.h>
#include <chainparams.h>    // Maza: Hive

#include <crypto/minotaurx/minotaur.h>  // Maza: MinotaurX+Hive1.2
#include <validation.h>                 // Maza: MinotaurX+Hive1.2
#include <util.h>                       // Maza: MinotaurX+Hive1.2

uint256 CBlockHeader::GetHash() const
{
    return SerializeHash(*this);
}

/*
// Maza: MinotaurX+Hive1.2: Hash arbitrary data, using internally-managed thread-local memory for YP
uint256 CBlockHeader::MinotaurXHashArbitrary(const char* data) {
    return Minotaur(data, data + strlen(data), true);
}

// Maza: MinotaurX+Hive1.2: Hash a string with MinotaurX, using provided YP thread-local memory
uint256 CBlockHeader::MinotaurXHashStringWithLocal(std::string data, yespower_local_t *local) {
    return Minotaur(data.begin(), data.end(), true, local);
}*/

// Maza: MinotaurX+Hive1.2: Hash arbitrary data with classical Minotaur
uint256 CBlockHeader::MinotaurHashArbitrary(const char* data) {
    return Minotaur(data, data + strlen(data), false);
}

// Maza: MinotaurX+Hive1.2: Hash a string with classical Minotaur
uint256 CBlockHeader::MinotaurHashString(std::string data) {
    return Minotaur(data.begin(), data.end(), false);
}

// Maza: MinotaurX+Hive1.2: Get pow hash based on block type and UASF activation
// Keep the hash implementations and their thread-local workspace on the native
// side. The Rust graph receives no C++ exception, including on allocation failure.
static bool ZapHashPrimitive(void* context, uint32_t algorithm, uint8_t* digest) noexcept
{
    uint512 input;
    std::copy_n(digest, input.size(), input.begin());
    try {
        const uint512 result = GetHash(input, static_cast<TortureGarden*>(context), algorithm, nullptr);
        std::copy_n(result.begin(), result.size(), digest);
        return true;
    } catch (...) {
        return false;
    }
}

POW_TYPE CBlockHeader::GetPoWType() const
{
    const auto& params = Params().GetConsensus();
    if (params.pqRegtest || params.IsZapHeader(nVersion)) return POW_TYPE_MINOTAURX;
    const uint32_t type = (uint32_t(nVersion) >> 16) & 0xff;
    return type < NUM_BLOCK_TYPES ? static_cast<POW_TYPE>(type) : NUM_BLOCK_TYPES;
}

std::string CBlockHeader::GetPoWTypeName() const
{
    if (!Params().GetConsensus().pqRegtest && !Params().GetConsensus().IsZapHeader(nVersion) && nVersion >= 0x20000000)
        return POW_TYPE_NAMES[POW_TYPE_SHA256];
    const auto type = GetPoWType();
    return type < NUM_BLOCK_TYPES ? POW_TYPE_NAMES[type] : "unrecognised";
}

uint256 CBlockHeader::GetPoWHash() const
{
    if (Params().GetConsensus().pqRegtest || Params().GetConsensus().IsZapHeader(nVersion)) {
        CDataStream header(SER_NETWORK, PROTOCOL_VERSION);
        header << *this;
        TortureGarden context;
        uint512 initial;
        sph_sha512_init(&context.context_sha2);
        sph_sha512(&context.context_sha2, &header[0], header.size());
        sph_sha512_close(&context.context_sha2, initial.begin());
        uint256 result;
        if (!zap_minotaurx(initial.begin(), result.begin(), &context, ZapHashPrimitive))
            throw std::runtime_error("ZAP MinotaurX hash primitive unavailable");
        return result;
    }

        if (nTime <= Params().GetConsensus().powForkTime)                                 // Check for MinotaurX activation (Note: This is a safe check, so long as we are only considering blocks since LCC forked from LTC)
            return GetHash();                                       // MinotaurX not activated; definitely sha256

        switch (GetPoWType()) {                                     // Call appropriate hash for blockType
            case POW_TYPE_SHA256:
                return GetHash();
                break;
            case POW_TYPE_MINOTAURX:
                return Minotaur(BEGIN(nVersion), END(nNonce), true);
                break;
            default:                                                // Don't crash the client on invalid blockType, just return a bad hash
                return HIGH_HASH;
        }
    
}

std::string CBlock::ToString() const
{
    std::stringstream s;
    // Maza: Hive: Include type
    bool isHive = IsHiveMined(Params().GetConsensus());
    s << strprintf("CBlock(type=%s, hash=%s, powHash=%s, powType=%s, ver=0x%08x, hashPrevBlock=%s, hashMerkleRoot=%s, nTime=%u, nBits=%08x, nNonce=%u, vtx=%u)\n",
        isHive ? "hive" : "pow",
        GetHash().ToString(),
        GetPoWHash().ToString(),
        isHive ? "n/a" : GetPoWTypeName(),  // Maza: MinotaurX+Hive1.2: Include pow type name
        nVersion,
        hashPrevBlock.ToString(),
        hashMerkleRoot.ToString(),
        nTime, nBits, nNonce,
        vtx.size());
    for (const auto& tx : vtx) {
        s << "  " << tx->ToString() << "\n";
    }
    return s.str();
}
