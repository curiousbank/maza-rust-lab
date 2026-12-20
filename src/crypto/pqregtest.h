// Copyright (c) 2026 The MAZA post-quantum fork contributors
// Distributed under the MIT software license, see COPYING.
#ifndef MAZA_CRYPTO_PQREGTEST_H
#define MAZA_CRYPTO_PQREGTEST_H

#define MAZA_PQ_WITNESS_VERSION 2
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif
/* Parse only canonical native v2 programs. The final 32 bytes commit to the key. */
int maza_pqregtest_profile(const unsigned char *program, size_t program_size);
unsigned int maza_pqregtest_cost(int profile);
int maza_pqregtest_valid_sizes(int profile, size_t key_size, size_t signature_size);
int maza_zap_verify(int profile, const unsigned char *key, size_t key_size,
                    const unsigned char *signature, size_t signature_size, const unsigned char *digest);
int maza_pqregtest_verify(int profile, const unsigned char *key, size_t key_size,
                          const unsigned char *signature, size_t signature_size,
                          const unsigned char *digest);
#ifdef __cplusplus
}
#endif
#endif
