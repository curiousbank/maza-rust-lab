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
    ParentFixture() : TestingSetup("maza-parent-rehearsal") {}
};
struct SelectedParentFixture : TestingSetup {
    SelectedParentFixture() : TestingSetup(CBaseChainParams::MAIN) {}
};
}

BOOST_FIXTURE_TEST_SUITE(parent_history_tests, ParentFixture)

BOOST_AUTO_TEST_CASE(sealed_import_has_no_spend_or_mining_path)
{
    const auto* cutoff = Params().ParentImportLimit();
    BOOST_REQUIRE(cutoff);
    BOOST_CHECK(cutoff->Allows(cutoff->height - 1, uint256()));
    BOOST_CHECK(cutoff->Allows(cutoff->height, cutoff->block));
    BOOST_CHECK(!cutoff->Allows(cutoff->height, uint256()));
    BOOST_CHECK(!cutoff->Allows(cutoff->height + 1, cutoff->block));
    BOOST_CHECK(!CreateChainParams(CBaseChainParams::PQREGTEST)->ParentImportLimit());

    CMutableTransaction spend;
    spend.vin.emplace_back(COutPoint(uint256S("01"), 0));
    spend.vout.emplace_back(1000, CScript() << OP_TRUE);
    CValidationState state;
    LOCK(cs_main);
    BOOST_CHECK(!AcceptToMemoryPool(mempool, state, MakeTransactionRef(spend), nullptr, nullptr, true, 0));
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "parent-history-read-only");
    BOOST_CHECK_EQUAL(mempool.size(), 0U);

    struct InterruptedImport final : CCoinsView {
        std::vector<uint256> GetHeadBlocks() const override { return {uint256S("02"), uint256()}; }
    } interrupted;
    BOOST_CHECK(!ReplayBlocks(Params(), &interrupted));
}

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

BOOST_AUTO_TEST_SUITE_END()

// A supply total may exceed the per-transaction MoneyRange limit.
// Keep every payu when comparing gettxoutsetinfo with a decimal reference.
static bool ParseLedgerTotal(const UniValue& value, CAmount& payus)
{
    return (value.isNum() || value.isStr()) &&
           ParseFixedPoint(value.getValStr(), 8, &payus) && payus >= 0;
}

static void ReplayParentCheckpoint(const char* path, const char* result, bool requireCutoff)
{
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
    const auto& cutoff = *Params().ParentImportLimit();
    if (requireCutoff) {
        BOOST_REQUIRE_EQUAL(expected["height"].get_int(), cutoff.height);
        BOOST_REQUIRE_EQUAL(expected["bestblock"].get_str(), cutoff.block.GetHex());
    }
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
    CAmount actualTotal, expectedTotal;
    BOOST_REQUIRE(ParseLedgerTotal(stats["total_amount"], actualTotal));
    BOOST_REQUIRE(ParseLedgerTotal(expected["total_amount"], expectedTotal));
    BOOST_CHECK_EQUAL(actualTotal, expectedTotal);
    BOOST_CHECK_EQUAL(stats["hash_serialized_2"].get_str(), expected["hash_serialized_2"].get_str());
    BOOST_REQUIRE(CVerifyDB().VerifyDB(Params(), pcoinsTip.get(), 4, 0));
    if (cutoff.height == 100100 && chainActive.Height() == cutoff.height) {
        // Real MAZA block 100,101 is valid on its parent and lies past this import.
        const auto next = std::make_shared<CBlock>();
        BOOST_REQUIRE(DecodeHexBlk(*next,
            "02000000041904f46e3aaf8fb25495ada6d519964e641c1748d6c721161d000000000000"
            "ce09f31ddfd5a7572698d8effc2af110471311000a7dd201cdbc326b5bc7d012850eb753"
            "db02231a56f44ac401010000000100000000000000000000000000000000000000000000"
            "00000000000000000000ffffffff2703058701062f503253482f04bd0eb7530857ffffd0"
            "066b00000d2f6e6f64655374726174756d2f000000000100e87648170000001976a914"
            "045c7674c31cfc73d18c7a7ef8714cf860c6a53f88ac00000000"));
        BOOST_REQUIRE(next->hashPrevBlock == cutoff.block);
        BOOST_REQUIRE(next->GetHash() == uint256S("0000000000000d02ef7d71f47d957623a1df46aaf92f18c5916cdc082fa6cde0"));
        CValidationState headerState, templateState;
        BOOST_CHECK(!ProcessNewBlockHeaders({next->GetBlockHeader()}, headerState, Params()));
        BOOST_CHECK_EQUAL(headerState.GetRejectReason(), "parent-history-cutoff");
        {
            LOCK(cs_main);
            BOOST_CHECK(!TestBlockValidity(templateState, Params(), *next, chainActive.Tip()));
        }
        BOOST_CHECK_EQUAL(templateState.GetRejectReason(), "parent-history-cutoff");
        BOOST_CHECK(!ProcessNewBlock(Params(), next, true, nullptr));
        auto duplicate = std::make_shared<CBlock>();
        BOOST_REQUIRE(ReadBlockFromDisk(*duplicate, chainActive.Tip(), Params().GetConsensus()));
        BOOST_REQUIRE(ProcessNewBlock(Params(), duplicate, true, nullptr));
        BOOST_CHECK(chainActive.Tip()->GetBlockHash() == cutoff.block);
        const auto after = tableRPC["gettxoutsetinfo"]->actor(JSONRPCRequest());
        for (const auto key : {"height", "bestblock", "transactions", "txouts", "hash_serialized_2", "total_amount"})
            BOOST_CHECK_EQUAL(after[key].write(), stats[key].write());

        // Simulate reopening an index from a longer parent chain with the coins
        // still at the accepted cutoff. The stored header must stay ineligible.
        LOCK(cs_main);
        const uint256 nextHash = next->GetHash();
        CBlockIndex stale(next->GetBlockHeader());
        stale.pprev = chainActive.Tip();
        stale.phashBlock = &nextHash;
        stale.nHeight = cutoff.height + 1;
        stale.nStatus = BLOCK_VALID_TREE;
        BOOST_REQUIRE(pblocktree->WriteBatchSync({}, 0, {&stale}));
        BOOST_CHECK(!LoadBlockIndex(Params()));
        BOOST_REQUIRE(pindexBestHeader);
        BOOST_CHECK(pindexBestHeader->GetBlockHash() == cutoff.block);
    }
}

BOOST_FIXTURE_TEST_SUITE(parent_history_tests, ParentFixture)

BOOST_AUTO_TEST_CASE(replay_reference_checkpoint)
{
    ReplayParentCheckpoint(std::getenv("ZAP_PARENT_ARCHIVE"), std::getenv("ZAP_PARENT_REFERENCE"), false);
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_FIXTURE_TEST_SUITE(parent_fork_tests, SelectedParentFixture)

BOOST_AUTO_TEST_CASE(exact_aggregate_total)
{
    CAmount total;
    BOOST_REQUIRE(ParseLedgerTotal(UniValue(UniValue::VNUM, "2409805818.74998776"), total));
    BOOST_CHECK_EQUAL(total, 240980581874998776LL);
    BOOST_CHECK(!MoneyRange(total));
    BOOST_REQUIRE(ParseLedgerTotal(UniValue("2409805818.74998777"), total));
    BOOST_CHECK_EQUAL(total, 240980581874998777LL);
    BOOST_CHECK(!ParseLedgerTotal(UniValue("-1.0"), total));
    BOOST_CHECK(!ParseLedgerTotal(UniValue("0.000000001"), total));
    BOOST_CHECK(!ParseLedgerTotal(UniValue("garbled"), total));
    BOOST_CHECK(!ParseLedgerTotal(UniValue(UniValue::VNULL), total));
}

BOOST_AUTO_TEST_CASE(last_shared_and_first_independent_height)
{
    const auto* limit = Params().ParentImportLimit();
    BOOST_REQUIRE(limit);
    BOOST_CHECK_EQUAL(limit->height, 4510630);
    const auto bytes = ParseHex(
        "0000000030faceb117b27c7f9f78d6ca1564e563145429ac87646ff00fa41d27a6c3c160"
        "e6f834373221d1bcc32a2fa4e32b3bae8d833b4b6090fb80ca679d1f18027495090a166b8850081dc0000000"
        "00000100be128580d441322b690959ea2151e61d752d480b709313f99dba61ab16ea46f0"
        "57513c4603024335930b8347a50f3b78154148abf6c4ef41b3b009780c43e8e24a0a166b1f04041d83e996c1");
    CDataStream headers(bytes, SER_NETWORK, PROTOCOL_VERSION);
    CBlockHeader last, next;
    headers >> last >> next;
    BOOST_REQUIRE(headers.empty());
    BOOST_CHECK(last.GetHash() == limit->block);
    BOOST_CHECK(next.hashPrevBlock == last.GetHash());
    BOOST_CHECK(next.GetHash() == uint256S("6e0891855d630e3a9b5d72a6368904f6bac1c22c7b0c30fff6536701aec9d643"));
    BOOST_CHECK(limit->Allows(4510630, last.GetHash()));
    BOOST_CHECK(!limit->Allows(4510630, next.GetHash()));
    BOOST_CHECK(!limit->Allows(4510631, next.GetHash()));
    BOOST_CHECK(Params().GenesisBlock().GetHash() ==
                uint256S("00000c7c73d8ce604178dae13f0fc6ec0be3275614366d44b1b4b5c6e238c60c"));
}

BOOST_AUTO_TEST_CASE(replay_selected_checkpoint)
{
    ReplayParentCheckpoint(std::getenv("ZAP_SELECTED_ARCHIVE"), std::getenv("ZAP_SELECTED_REFERENCE"), true);
}

BOOST_AUTO_TEST_SUITE_END()
