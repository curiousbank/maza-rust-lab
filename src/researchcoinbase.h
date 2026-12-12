#ifndef MAZA_RESEARCHCOINBASE_H
#define MAZA_RESEARCHCOINBASE_H
#include <researchnetwork.h>
#include <consensus/params.h>
#include <script/script.h>

// The mandatory network tag after BIP34 height gives each test chain its own
// coinbase outpoints, even when the height, miner and extra nonce match.
inline CScript ResearchCoinbasePrefix(int height)
{
    const std::string network(MAZA_RESEARCH_NETWORK);
    return CScript() << height << std::vector<unsigned char>(network.begin(), network.end());
}

inline CScript MiningCoinbasePrefix(int height, const Consensus::Params& params)
{
    if (params.IsZapHeight(height))
        return CScript() << height << std::vector<unsigned char>(params.zapChainId.begin(), params.zapChainId.end());
    if (params.pqRegtest)
        return ResearchCoinbasePrefix(height);
    return CScript() << height;
}
#endif
