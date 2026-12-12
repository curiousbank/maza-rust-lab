// Copyright (c) 2026 The MAZA post-quantum fork contributors
// Distributed under the MIT software license, see COPYING.
#include "pqregtest.h"
#include <researchnetwork.h>

/* Upstream's portable multi-level build, with only the verifier enabled. */
#define MLD_CONFIG_NO_KEYPAIR_API
#define MLD_CONFIG_NO_SIGN_API
#define MLD_CONFIG_NO_RANDOMIZED_API
#define MLD_CONFIG_MULTILEVEL_BUILD
#define MLD_CONFIG_NAMESPACE_PREFIX maza_mldsa
#define MLD_CONFIG_MULTILEVEL_WITH_SHARED
#define MLD_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS
#define MLD_CONFIG_PARAMETER_SET 44
#include "vendor/mldsa-native/mldsa/mldsa_native.c"
#undef MLD_CONFIG_PARAMETER_SET
#undef MLD_CONFIG_MULTILEVEL_WITH_SHARED
#define MLD_CONFIG_MULTILEVEL_NO_SHARED
#define MLD_CONFIG_PARAMETER_SET 65
#include "vendor/mldsa-native/mldsa/mldsa_native.c"
#undef MLD_CONFIG_PARAMETER_SET
#undef MLD_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS
#define MLD_CONFIG_PARAMETER_SET 87
#include "vendor/mldsa-native/mldsa/mldsa_native.c"

#define MLD_CONFIG_CONSTANTS_ONLY
#include "vendor/mldsa-native/mldsa/mldsa_native.h"

int maza_pqregtest_profile(const unsigned char *program, size_t size)
{
    if (size == 32) return 65; /* Original untagged research output. */
    if (size == 33 && (program[0] == 44 || program[0] == 87)) return program[0];
    return 0;
}

unsigned int maza_pqregtest_cost(int profile)
{
    /* Provisional consensus costs. Preserve the original ML-DSA-65 limit. */
    return profile == 87 ? 128 : 64;
}

int maza_pqregtest_valid_sizes(int profile, size_t key_size, size_t signature_size)
{
    switch (profile) {
    case 44: return key_size == MLDSA44_PUBLICKEYBYTES && signature_size == MLDSA44_BYTES;
    case 65: return key_size == MLDSA65_PUBLICKEYBYTES && signature_size == MLDSA65_BYTES;
    case 87: return key_size == MLDSA87_PUBLICKEYBYTES && signature_size == MLDSA87_BYTES;
    default: return 0;
    }
}

int maza_zap_verify(int profile, const unsigned char *key, size_t key_size,
                    const unsigned char *signature, size_t signature_size, const unsigned char *digest)
{
    static const unsigned char ctx44[] = "QuantumPinball/ZAP/ML-DSA/44/v1";
    static const unsigned char ctx65[] = "QuantumPinball/ZAP/ML-DSA/65/v1";
    static const unsigned char ctx87[] = "QuantumPinball/ZAP/ML-DSA/87/v1";
    if (!maza_pqregtest_valid_sizes(profile, key_size, signature_size)) return -1;
    switch (profile) {
    case 44: return maza_mldsa44_verify(signature, digest, 32, ctx44, sizeof(ctx44) - 1, key);
    case 65: return maza_mldsa65_verify(signature, digest, 32, ctx65, sizeof(ctx65) - 1, key);
    case 87: return maza_mldsa87_verify(signature, digest, 32, ctx87, sizeof(ctx87) - 1, key);
    default: return -1;
    }
}

int maza_pqregtest_verify(int profile, const unsigned char *key, size_t key_size,
                          const unsigned char *signature, size_t signature_size,
                          const unsigned char *digest)
{
    static const unsigned char ctx44[] = "MAZA/" MAZA_RESEARCH_NETWORK "/v2/44/" MAZA_RESEARCH_GENESIS;
    static const unsigned char ctx65[] = "MAZA/" MAZA_RESEARCH_NETWORK "/v1/" MAZA_RESEARCH_GENESIS;
    static const unsigned char ctx87[] = "MAZA/" MAZA_RESEARCH_NETWORK "/v2/87/" MAZA_RESEARCH_GENESIS;
    if (!maza_pqregtest_valid_sizes(profile, key_size, signature_size)) return -1;
    switch (profile) {
    case 44:
        return maza_mldsa44_verify(signature, digest, 32, ctx44, sizeof(ctx44) - 1, key);
    case 65:
        return maza_mldsa65_verify(signature, digest, 32, ctx65, sizeof(ctx65) - 1, key);
    case 87:
        return maza_mldsa87_verify(signature, digest, 32, ctx87, sizeof(ctx87) - 1, key);
    default:
        return -1;
    }
}
