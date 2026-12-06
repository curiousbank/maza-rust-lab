#ifndef MAZA_CONSENSUS_ZAP_H
#define MAZA_CONSENSUS_ZAP_H

#ifdef HAVE_CONFIG_H
#include <config/bitcoin-config.h>
#endif

#ifdef ENABLE_ZAP_RUST
#include <cstddef>
#include <cstdint>

class uint256;

// Hash buffers have Core's internal, little-endian order. The 24 difficulty
// samples run newest first. Arrays passed into Rust remain valid for the call.
extern "C" {
bool zap_valid_work(const uint8_t hash[32], uint32_t bits, const uint8_t limit[32]);
uint32_t zap_retarget(const uint32_t bits[24], int64_t elapsed, uint32_t spacing, const uint8_t limit[32]);
int64_t zap_subsidy(int32_t height, int32_t interval, int64_t coin);
using ZapHashRound = bool (*)(void*, uint32_t, uint8_t*);
bool zap_minotaurx(const uint8_t initial[64], uint8_t output[32], void* context, ZapHashRound round);

using ZapMerklePair = void (*)(const uint8_t*, const uint8_t*, uint8_t*);
bool zap_merkle_root(const uint256* leaves, size_t count, ZapMerklePair pair, uint256* root);
// The caller supplies one writable sibling slot per bit in size_t.
size_t zap_merkle_branch(const uint256* leaves, size_t count, uint32_t index, ZapMerklePair pair, uint256* siblings);
void zap_merkle_from_branch(const uint256* leaf, const uint256* siblings, size_t count, uint32_t index, ZapMerklePair pair, uint256* root);
}
#endif
#endif
