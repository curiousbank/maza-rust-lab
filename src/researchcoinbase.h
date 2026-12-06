#ifndef MAZA_RESEARCHCOINBASE_H
#define MAZA_RESEARCHCOINBASE_H
#include <researchnetwork.h>
#include <script/script.h>

// The mandatory network tag after BIP34 height gives each test chain its own
// coinbase outpoints, even when the height, miner and extra nonce match.
inline CScript ResearchCoinbasePrefix(int height)
{
    const std::string network(MAZA_RESEARCH_NETWORK);
    return CScript() << height << std::vector<unsigned char>(network.begin(), network.end());
}
#endif
