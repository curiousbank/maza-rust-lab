#ifndef MAZA_CONSENSUS_ZAP_H
#define MAZA_CONSENSUS_ZAP_H

#ifdef HAVE_CONFIG_H
#include <config/bitcoin-config.h>
#endif

#ifdef ENABLE_ZAP_RUST
#include <cstdint>

// Hash buffers have Core's internal, little-endian order. The 24 difficulty
// samples run newest first. Arrays passed into Rust remain valid for the call.
extern "C" {
bool zap_valid_work(const uint8_t hash[32], uint32_t bits, const uint8_t limit[32]);
uint32_t zap_retarget(const uint32_t bits[24], int64_t elapsed, uint32_t spacing, const uint8_t limit[32]);
int64_t zap_subsidy(int32_t height, int32_t interval, int64_t coin);
using ZapHashRound = bool (*)(void*, uint32_t, uint8_t*);
bool zap_minotaurx(const uint8_t initial[64], uint8_t output[32], void* context, ZapHashRound round);
}
#endif
#endif
