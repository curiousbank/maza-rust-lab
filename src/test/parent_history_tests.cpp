// Copyright (c) 2026 The MAZAP developers
// Distributed under the MIT software license, see the accompanying file COPYING.
#include <chainparams.h>
#include <consensus/validation.h>
#include <core_io.h>
#include <crypto/sha256.h>
#include <key.h>
#include <rpc/server.h>
#include <script/interpreter.h>
#include <script/standard.h>
#include <streams.h>
#include <test/test_bitcoin.h>
#include <txdb.h>
#include <utilstrencodings.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>
#include <array>
#include <cstdlib>
#include <fstream>
#include <iterator>

namespace {
struct ParentFixture : TestingSetup {
    ParentFixture() : TestingSetup(CBaseChainParams::MAIN) {}
};
}

BOOST_FIXTURE_TEST_SUITE(parent_history_tests, ParentFixture)

BOOST_AUTO_TEST_CASE(first_parent_block)
{
    // MAZA256 block 1. Its coinbase uses the original BIP34 height encoding.
    const auto raw = ParseHex(
        "020000000cc638e2c6b5b4b1446d36145627e30becc60f3fe1da784160ced8737c0c0000"
        "2cfd97fe5158c8748551e677d02d030941d66e0bdd5c901a2738b4a5d3711127a508f552"
        "ffff031dc4dfed0d0101000000010000000000000000000000000000000000000000000000"
        "000000000000000000ffffffff0b51026902062f503253482fffffffff010088526a74000000"
        "23210266b0340ed11cbab2307b946c89ac67624af9d604c85917d7d6e841aec69e9450ac00000000");
    CDataStream stream(raw, SER_NETWORK, PROTOCOL_VERSION);
    auto block = std::make_shared<CBlock>();
    stream >> *block;
    BOOST_REQUIRE(stream.empty());
    BOOST_REQUIRE(block->GetHash() == Params().GetConsensus().BIP34Hash);
    BOOST_REQUIRE(ProcessNewBlock(Params(), block, true, nullptr));
    BOOST_REQUIRE(chainActive.Tip()->GetBlockHash() == block->GetHash());
    Coin output;
    BOOST_REQUIRE(pcoinsTip->GetCoin(COutPoint(block->vtx[0]->GetHash(), 0), output));
    BOOST_CHECK(output.out == block->vtx[0]->vout[0]);
    BOOST_CHECK(output.IsCoinBase());
    BOOST_CHECK_EQUAL(output.nHeight, 1U);
    CBlockHeader header;
    header.nVersion = 2;
    BOOST_CHECK_EQUAL(header.GetPoWType(), POW_TYPE_SHA256);
    header.nVersion = 1 << 16;
    BOOST_CHECK_EQUAL(header.GetPoWType(), POW_TYPE_MINOTAURX);
    header.nVersion = 255 << 16;
    BOOST_CHECK_EQUAL(header.GetPoWType(), NUM_BLOCK_TYPES);
}

BOOST_AUTO_TEST_CASE(proposed_child_signing_domain)
{
    // A signing experiment only. No production validator selects this fork ID.
    constexpr int wireMode = 0x40 | SIGHASH_ALL;
    constexpr int candidateDomain = (0x5a4150 << 8) | wireMode;
    const CAmount value = 7000;
    CKey key;
    key.MakeNewKey(true);
    const CPubKey pub = key.GetPubKey();
    const CScript script = GetScriptForDestination(pub.GetID());
    CMutableTransaction spend;
    spend.vin.emplace_back(COutPoint(uint256S("1234"), 0));
    spend.vout.emplace_back(value - 100, script);
    const CTransaction tx(spend);
    const auto child = SignatureHash(script, tx, 0, candidateDomain, value, SIGVERSION_WITNESS_V0);
    std::vector<unsigned char> childSig;
    BOOST_REQUIRE(key.Sign(child, childSig));
    BOOST_REQUIRE(pub.Verify(child, childSig));
    BOOST_CHECK(!pub.Verify(SignatureHash(script, tx, 0, candidateDomain, value + 1, SIGVERSION_WITNESS_V0), childSig));
    for (auto mode : {SIGVERSION_BASE, SIGVERSION_WITNESS_V0}) {
        const auto parent = SignatureHash(script, tx, 0, SIGHASH_ALL, value, mode);
        std::vector<unsigned char> parentSig;
        BOOST_REQUIRE(key.Sign(parent, parentSig));
        BOOST_REQUIRE(pub.Verify(parent, parentSig));
        BOOST_CHECK(!pub.Verify(child, parentSig));
        // The original checker can see only the low signature byte on the wire.
        BOOST_CHECK(!pub.Verify(SignatureHash(script, tx, 0, wireMode, value, mode), childSig));
    }
}

BOOST_AUTO_TEST_CASE(replay_reference_checkpoint)
{
    const char* path = std::getenv("ZAP_PARENT_ARCHIVE");
    const char* result = std::getenv("ZAP_PARENT_REFERENCE");
    if (!path && !result) {
        BOOST_TEST_MESSAGE("External MAZA checkpoint not supplied");
        return;
    }
    BOOST_REQUIRE(path && result);
    std::ifstream reference(result);
    BOOST_REQUIRE(reference.good());
    const std::string contents{std::istreambuf_iterator<char>(reference), std::istreambuf_iterator<char>()};
    UniValue expected;
    BOOST_REQUIRE(expected.read(contents));
    BOOST_REQUIRE(hashAssumeValid.IsNull());
    // The quadratic block-index consistency diagnostic is for small unit fixtures.
    // Full block, transaction, work, script and UTXO validation remain active.
    struct IndexDiagnostic {
        bool prior = fCheckBlockIndex;
        ~IndexDiagnostic() { fCheckBlockIndex = prior; }
    } indexDiagnostic;
    fCheckBlockIndex = false;
    CAutoFile input(fsbridge::fopen(path, "rb"), SER_DISK, PROTOCOL_VERSION);
    BOOST_REQUIRE(!input.IsNull());
    CSHA256 sha;
    std::array<unsigned char, 65536> chunk;
    int64_t bytes = 0;
    while (const auto count = std::fread(chunk.data(), 1, chunk.size(), input.Get())) {
        sha.Write(chunk.data(), count);
        bytes += count;
    }
    BOOST_REQUIRE(!std::ferror(input.Get()));
    std::array<unsigned char, CSHA256::OUTPUT_SIZE> digest;
    sha.Finalize(digest.data());
    BOOST_REQUIRE_EQUAL(bytes, expected["archive_bytes"].get_int64());
    BOOST_REQUIRE_EQUAL(HexStr(digest), expected["archive_sha256"].get_str());
    BOOST_REQUIRE_EQUAL(std::fseek(input.Get(), 0, SEEK_SET), 0);
    // LoadExternalBlockFile takes ownership of this same file handle.
    BOOST_REQUIRE(LoadExternalBlockFile(Params(), input.release()));
    CValidationState state;
    BOOST_REQUIRE_MESSAGE(ActivateBestChain(state, Params()), state.GetRejectReason());
    BOOST_REQUIRE_EQUAL(chainActive.Height(), expected["height"].get_int());
    BOOST_REQUIRE_EQUAL(chainActive.Tip()->GetBlockHash().GetHex(), expected["bestblock"].get_str());
    const auto stats = tableRPC["gettxoutsetinfo"]->actor(JSONRPCRequest());
    BOOST_CHECK_EQUAL(stats["transactions"].get_int64(), expected["transactions"].get_int64());
    BOOST_CHECK_EQUAL(stats["txouts"].get_int64(), expected["txouts"].get_int64());
    BOOST_CHECK_EQUAL(AmountFromValue(stats["total_amount"]), AmountFromValue(expected["total_amount"]));
    BOOST_CHECK_EQUAL(stats["hash_serialized_2"].get_str(), expected["hash_serialized_2"].get_str());
    BOOST_REQUIRE(CVerifyDB().VerifyDB(Params(), pcoinsTip.get(), 4, 0));
}

BOOST_AUTO_TEST_SUITE_END()
