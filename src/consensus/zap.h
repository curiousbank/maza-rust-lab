#ifndef MAZA_CONSENSUS_ZAP_H
#define MAZA_CONSENSUS_ZAP_H

#ifdef HAVE_CONFIG_H
#include <config/bitcoin-config.h>
#endif

#include <cstddef>
#include <cstdint>

class uint256;

// Hash buffers have Core's internal, little-endian order. The 24 difficulty
// samples run newest first. Arrays passed into Rust remain valid for the call.
extern "C" {
size_t zap_base58_encode(const uint8_t* data, size_t length, uint8_t* out, size_t capacity);
bool zap_base58_decode(const uint8_t* text, size_t length, uint8_t* out, size_t* written);
bool zap_bech32_encode(const uint8_t* hrp, size_t prefix_len, const uint8_t* values, size_t length, bool bip350, uint8_t* tail);
bool zap_bech32_decode(const uint8_t* text, size_t length, bool bip350, uint8_t* hrp90, uint8_t* values90,
                       size_t* prefix_len, size_t* value_len);
bool zap_pb_encode(bool test, const uint8_t program[32], uint8_t* text, size_t length);
bool zap_pb_decode(bool test, const uint8_t* text, size_t length, uint8_t program[32]);

// The Rust decoder controls field order and all CompactSize values. The stream
// adapter reads opaque script bytes directly into their final native containers.
struct ZapTxReader {
    void* context;
    bool (*read)(void*, uint8_t*, size_t);
    bool (*input)(void*, const uint8_t*, uint32_t, size_t);
    bool (*output)(void*, int64_t, size_t);
    bool (*witness)(void*, size_t, size_t);
    bool (*domain)(void*, const uint8_t*, size_t);
};
enum class ZapTxReadError : uint8_t { Ok, Stream, NoncanonicalSize, SizeLimit, UnknownFlags, InvalidDomain };
ZapTxReadError zap_read_transaction(const ZapTxReader*, bool allow_witness, bool child_version, uint32_t max_size,
                                    uint32_t* locktime);

struct ZapWitnessComponents {
    bool prevouts, sequences, all_outputs, single_output;
};
ZapWitnessComponents zap_witness_components(uint32_t hash_type, bool has_indexed_output);

// Each hash points to 32 bytes in wire order. The script is borrowed for this call.
struct ZapWitnessPreimage {
    int32_t version;
    const uint8_t *prevouts, *sequences, *previous_txid;
    uint32_t previous_vout;
    const uint8_t* script;
    size_t script_size;
    int64_t amount;
    uint32_t sequence;
    const uint8_t* outputs;
    uint32_t locktime, hash_type;
};
using ZapDigestWrite = void (*)(void*, const uint8_t*, size_t);
void zap_write_witness_preimage(const ZapWitnessPreimage*, void* sink, ZapDigestWrite);

using ZapInputSequence = uint32_t (*)(const void*, size_t);
using ZapMedianTime = int64_t (*)(const void*, int32_t);
bool zap_tx_final(uint32_t lock, int32_t height, int64_t time, const void* tx, size_t count, ZapInputSequence seq);
void zap_tx_sequence_limits(int32_t version, bool enforce, const void* tx, int32_t* heights, size_t count,
                            ZapInputSequence seq, const void* block, ZapMedianTime median, int32_t* min_height, int64_t* min_time);
bool zap_tx_sequence_final(int32_t height, int64_t median, int32_t min_height, int64_t min_time);

uint64_t zap_compress_amount(uint64_t amount);
uint64_t zap_decompress_amount(uint64_t encoded);
size_t zap_special_script_size(uint32_t tag);
using ZapValidatePubkey = bool (*)(const uint8_t*);
using ZapExpandPubkey = bool (*)(const uint8_t*, uint8_t*);
size_t zap_compress_script(const uint8_t* script, size_t length, ZapValidatePubkey valid, uint8_t* out33);
size_t zap_decompress_script(uint32_t tag, const uint8_t* payload, size_t length, ZapExpandPubkey expand, uint8_t* out67);

bool zap_script_next(const uint8_t* script, size_t length, size_t* consumed, size_t* data_len, uint8_t* opcode);
uint32_t zap_script_sigops(const uint8_t* script, size_t length, bool accurate, uint32_t multisig_limit);
uint32_t zap_redeem_sigops(const uint8_t* script, size_t length, uint32_t multisig_limit);
bool zap_script_push_only(const uint8_t* script, size_t length);
bool zap_script_valid_ops(const uint8_t* script, size_t length, uint8_t max_opcode, size_t max_element);
enum class ZapSignatureForm : uint8_t { InvalidDer, KnownHashType, UnknownHashType };
enum class ZapPublicKeyForm : uint8_t { Invalid, Compressed, Uncompressed };
ZapSignatureForm zap_script_signature(const uint8_t* data, size_t length);
ZapPublicKeyForm zap_script_public_key(const uint8_t* data, size_t length);
bool zap_script_truth(const uint8_t* data, size_t length);
bool zap_script_minimal_push(const uint8_t* data, size_t length, uint8_t opcode);
bool zap_script_p2sh(const uint8_t* script, size_t length);
int32_t zap_script_witness_version(const uint8_t* script, size_t length);

bool zap_valid_work(const uint8_t hash[32], uint32_t bits, const uint8_t limit[32]);
uint32_t zap_retarget(const uint32_t bits[24], int64_t elapsed, uint32_t spacing, const uint8_t limit[32]);
int64_t zap_subsidy(int32_t height, int32_t interval, int64_t coin);
using ZapHashRound = bool (*)(void*, uint32_t, uint8_t*);
bool zap_minotaurx(const uint8_t initial[64], uint8_t output[32], void* context, ZapHashRound round);

using ZapMerklePair = void (*)(const uint8_t*, const uint8_t*, uint8_t*);
void ZapHashMerklePair(const uint8_t* left, const uint8_t* right, uint8_t* out);
size_t zap_partial_build(const uint256* leaves, const uint8_t* mask, size_t count, ZapMerklePair pair,
                         uint8_t* flags, uint256* hashes, size_t* hash_count);
bool zap_partial_extract(uint32_t count, const uint256* hashes, size_t hash_count, const uint8_t* flags,
                         size_t flag_bytes, ZapMerklePair pair, uint256* root, uint256* matches,
                         uint32_t* indices, size_t* found);
bool zap_merkle_root(const uint256* leaves, size_t count, ZapMerklePair pair, uint256* root);
// The caller supplies one writable sibling slot per bit in size_t.
size_t zap_merkle_branch(const uint256* leaves, size_t count, uint32_t index, ZapMerklePair pair, uint256* siblings);
void zap_merkle_from_branch(const uint256* leaf, const uint256* siblings, size_t count, uint32_t index, ZapMerklePair pair, uint256* root);
}
#endif
