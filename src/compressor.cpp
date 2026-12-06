// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2017 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <compressor.h>

#include <consensus/zap.h>
#include <pubkey.h>

#include <algorithm>

extern "C" {
static bool ValidUncompressedPubkey(const uint8_t* key) noexcept
{
    return CPubKey(key, key + CPubKey::PUBLIC_KEY_SIZE).IsFullyValid();
}

static bool ExpandCompressedPubkey(const uint8_t* key, uint8_t* out) noexcept
{
    CPubKey pubkey(key, key + CPubKey::COMPRESSED_PUBLIC_KEY_SIZE);
    if (!pubkey.Decompress()) return false;
    std::copy(pubkey.begin(), pubkey.end(), out);
    return true;
}
}

bool CScriptCompressor::Compress(std::vector<unsigned char>& out) const
{
    uint8_t encoded[33] = {};
    const size_t size = zap_compress_script(script.data(), script.size(), ValidUncompressedPubkey, encoded);
    if (!size) return false;
    out.assign(encoded, encoded + size);
    return true;
}

unsigned int CScriptCompressor::GetSpecialSize(unsigned int tag) const
{
    return zap_special_script_size(tag);
}

bool CScriptCompressor::Decompress(unsigned int tag, const std::vector<unsigned char>& in)
{
    uint8_t decoded[67] = {};
    const size_t size = zap_decompress_script(tag, in.data(), in.size(), ExpandCompressedPubkey, decoded);
    if (!size) return false;
    script.assign(decoded, decoded + size);
    return true;
}

uint64_t CTxOutCompressor::CompressAmount(uint64_t amount)
{
    return zap_compress_amount(amount);
}

uint64_t CTxOutCompressor::DecompressAmount(uint64_t encoded)
{
    return zap_decompress_amount(encoded);
}
