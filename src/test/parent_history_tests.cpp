// Copyright (c) 2026 The MAZAP developers
// Distributed under the MIT software license, see the accompanying file COPYING.
#include <chainparams.h>
#include <base58.h>
#include <consensus/validation.h>
#include <consensus/merkle.h>
#include <consensus/tx_verify.h>
#include <core_io.h>
#include <crypto/sha256.h>
#include <key.h>
#include <miner.h>
#include <policy/policy.h>
#include <pow.h>
#include <rpc/server.h>
#include <script/interpreter.h>
#include <script/sign.h>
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
struct ZapRehearsalFixture : TestingSetup {
    ZapRehearsalFixture() : TestingSetup("zap-child-rehearsal") {}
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

BOOST_FIXTURE_TEST_SUITE(zap_child_tests, ZapRehearsalFixture)

BOOST_AUTO_TEST_CASE(recipient_network_and_child_difficulty)
{
    const auto& params = Params().GetConsensus();
    WitnessV0KeyHash keyHash;
    WitnessV0ScriptHash scriptHash;
    for (const CTxDestination& dest : {CTxDestination(keyHash), CTxDestination(scriptHash)}) {
        const auto address = EncodeDestination(dest);
        BOOST_REQUIRE(!address.empty());
        BOOST_CHECK(GetScriptForDestination(DecodePaymentDestination(address)) == GetScriptForDestination(dest));
        BOOST_CHECK(!IsValidDestination(DecodePaymentDestination("maza" + address.substr(address.find('1')))));
    }
    BOOST_CHECK(!IsValidDestination(DecodePaymentDestination(EncodeDestination(CKeyID()))));

    std::array<CBlockIndex, 25> blocks;
    for (size_t i = 0; i < blocks.size(); ++i) {
        auto& block = blocks[i];
        block.nHeight = params.zapParentHeight + i;
        block.nTime = 1700000000 + i * params.nPowTargetSpacing;
        block.nBits = i ? 0x1f03ffff : 0x1c123456;
        if (i) block.pprev = &blocks[i - 1];
        if (i < 24) BOOST_CHECK_EQUAL(GetNextWorkRequired(&block, nullptr, params), 0x1f03ffffU);
    }
    const auto firstRetarget = GetNextWorkRequired(&blocks.back(), nullptr, params);
    BOOST_CHECK(firstRetarget > 0 && firstRetarget < 0x1f03ffffU);
    blocks.front().nTime = 1;
    blocks.front().nBits = 0x1b654321;
    BOOST_CHECK_EQUAL(GetNextWorkRequired(&blocks.back(), nullptr, params), firstRetarget);
    blocks.back().nTime += 10 * params.nPowTargetSpacing;
    BOOST_CHECK(GetNextWorkRequired(&blocks.back(), nullptr, params) > firstRetarget);
}

BOOST_AUTO_TEST_CASE(funded_transaction_round_trip_and_signing)
{
    const auto& params = Params().GetConsensus();
    const int first = params.zapParentHeight + 1;
    CKey key;
    key.MakeNewKey(true);
    const auto pub = key.GetPubKey();
    const auto source = GetScriptForDestination(pub.GetID());
    const CScript receiver = CScript() << OP_2 << std::vector<unsigned char>(32, 0x52);
    CMutableTransaction before;
    before.vin.emplace_back(COutPoint(uint256S("1234"), 1));
    before.vout.emplace_back(6500, receiver);
    CMutableTransaction child(before);
    child.SetZapDomain(params.zapChainId);
    BOOST_CHECK(!CTransaction(before).HasExpectedDomain(params, first));
    BOOST_CHECK(CTransaction(child).HasExpectedDomain(params, first));
    BOOST_CHECK(!CTransaction(child).HasExpectedDomain(params, first - 1));
    std::string reason;
    BOOST_CHECK(IsStandardTx(CTransaction(child), reason, true));
    for (int hashType : {1, 2, 3, 129, 130, 131}) {
        auto digest = SignatureHash(source, CTransaction(child), 0, hashType, 7500, SIGVERSION_BASE);
        std::vector<unsigned char> signature;
        BOOST_REQUIRE(key.Sign(digest, signature));
        BOOST_CHECK(pub.Verify(digest, signature));
        BOOST_CHECK(!pub.Verify(SignatureHash(source, CTransaction(before), 0, hashType, 7500, SIGVERSION_BASE), signature));
        BOOST_CHECK(!pub.Verify(SignatureHash(source, CTransaction(child), 0, hashType, 7501, SIGVERSION_BASE), signature));
        CMutableTransaction foreign(child);
        foreign.zapDomain[1] ^= 1;
        BOOST_CHECK(!CTransaction(foreign).HasExpectedDomain(params, first));
        BOOST_CHECK(!pub.Verify(SignatureHash(source, CTransaction(foreign), 0, hashType, 7500, SIGVERSION_BASE), signature));
    }
    child.vin[0].scriptWitness.stack = {{1}, {2}};
    for (const int flags : {0, SERIALIZE_TRANSACTION_NO_WITNESS}) {
        CDataStream encoded(SER_NETWORK, PROTOCOL_VERSION | flags);
        encoded << child;
        CMutableTransaction decoded;
        encoded >> decoded;
        BOOST_CHECK(encoded.empty());
        BOOST_CHECK(decoded.zapDomain == child.zapDomain);
        BOOST_CHECK(decoded.GetHash() == child.GetHash());
        BOOST_CHECK(decoded.HasWitness() == (flags == 0));
    }
}

BOOST_AUTO_TEST_CASE(mine_across_a_real_parent_checkpoint)
{
    const char* archive = std::getenv("ZAP_CHILD_REHEARSAL_ARCHIVE");
    if (!archive) {
        BOOST_TEST_MESSAGE("External funded rehearsal archive not supplied");
        return;
    }
    struct IndexDiagnostic {
        bool prior = fCheckBlockIndex;
        ~IndexDiagnostic() { fCheckBlockIndex = prior; }
    } diagnostic;
    fCheckBlockIndex = false;
    const auto& params = Params().GetConsensus();
    const CScript receiver = CScript() << OP_2 << std::vector<unsigned char>(32, 0x52);
    BOOST_CHECK_THROW(BlockAssembler(Params()).CreateNewBlock(receiver), std::runtime_error);
    CAutoFile input(fsbridge::fopen(archive, "rb"), SER_DISK, PROTOCOL_VERSION);
    BOOST_REQUIRE(!input.IsNull());
    BOOST_REQUIRE(LoadExternalBlockFile(Params(), input.release()));
    CValidationState loaded;
    BOOST_REQUIRE(ActivateBestChain(loaded, Params()));
    BOOST_REQUIRE_EQUAL(chainActive.Height(), params.zapParentHeight);
    BOOST_REQUIRE(chainActive.Tip()->GetBlockHash() == params.zapParentHash);
    const auto stats = tableRPC["gettxoutsetinfo"]->actor(JSONRPCRequest());
    BOOST_CHECK_EQUAL(stats["txouts"].get_int64(), 324426);
    BOOST_CHECK_EQUAL(stats["hash_serialized_2"].get_str(), "6f6494fc7732b28bbf87f9a75e182a80beb8a053c68986805941bf5ddaee93de");
    auto block = std::make_shared<CBlock>(BlockAssembler(Params()).CreateNewBlock(receiver)->block);
    unsigned int extra = 0;
    IncrementExtraNonce(block.get(), chainActive.Tip(), extra);
    BOOST_CHECK(block->hashPrevBlock == params.zapParentHash);
    BOOST_CHECK(params.IsZapHeader(block->nVersion));
    BOOST_CHECK_EQUAL(block->nBits, 0x1f03ffffU);
    BOOST_CHECK(block->vtx[0]->HasExpectedDomain(params, params.zapParentHeight + 1));
    BOOST_CHECK(block->vtx[0]->vout[0].scriptPubKey == receiver);
    BOOST_CHECK_EQUAL(block->vtx[0]->GetValueOut(), GetBlockSubsidy(params.zapParentHeight + 1, params));
    {
        LOCK(cs_main);
        CBlock wrong(*block);
        wrong.nVersion = 4;
        CValidationState header;
        BOOST_CHECK(!TestBlockValidity(header, Params(), wrong, chainActive.Tip(), false, false));
        BOOST_CHECK_EQUAL(header.GetRejectReason(), "wrong-zap-block-version");
        CMutableTransaction tx(*block->vtx[0]);
        tx.zapDomain.clear();
        wrong = *block;
        wrong.vtx[0] = MakeTransactionRef(std::move(tx));
        CValidationState domain;
        BOOST_CHECK(!TestBlockValidity(domain, Params(), wrong, chainActive.Tip(), false, false));
        BOOST_CHECK_EQUAL(domain.GetRejectReason(), "wrong-transaction-domain");
    }
    while (block->nNonce < 1000000U && !CheckHeaderProofOfWork(*block, params)) ++block->nNonce;
    BOOST_REQUIRE(block->nNonce < 1000000U);
    BOOST_REQUIRE(ProcessNewBlock(Params(), block, true, nullptr));
    BOOST_REQUIRE_EQUAL(chainActive.Height(), params.zapParentHeight + 1);
    BOOST_REQUIRE(chainActive.Tip()->GetBlockHash() == block->GetHash());
    Coin reward;
    BOOST_REQUIRE(pcoinsTip->GetCoin(COutPoint(block->vtx[0]->GetHash(), 0), reward));
    BOOST_CHECK(reward.IsCoinBase());
    BOOST_CHECK(reward.out.scriptPubKey == receiver);
    BOOST_CHECK_EQUAL(reward.out.nValue, GetBlockSubsidy(chainActive.Height(), params));
    CBlock readBack;
    BOOST_CHECK(ReadBlockFromDisk(readBack, chainActive.Tip(), params));
    BOOST_CHECK(readBack.GetHash() == block->GetHash());
    {
        LOCK(cs_main);
        CValidationState protectedParent;
        BOOST_CHECK(!InvalidateBlock(protectedParent, Params(), chainActive[params.zapParentHeight]));
        BOOST_CHECK_EQUAL(protectedParent.GetRejectReason(), "cannot-invalidate-zap-parent");
        CValidationState detach;
        auto* child = chainActive.Tip();
        BOOST_REQUIRE(InvalidateBlock(detach, Params(), child));
        BOOST_REQUIRE(chainActive.Tip()->GetBlockHash() == params.zapParentHash);
        BOOST_REQUIRE(ResetBlockFailureFlags(child));
    }
    CValidationState restored;
    BOOST_REQUIRE(ActivateBestChain(restored, Params()));
    BOOST_CHECK(chainActive.Tip()->GetBlockHash() == block->GetHash());
    BOOST_TEST_MESSAGE("Isolated ZAP rehearsal first child " << block->GetHash().GetHex());

    const auto mineOn = [&](int count, const uint256& parent) {
        JSONRPCRequest request;
        request.params = UniValue(UniValue::VARR);
        request.params.push_back(count);
        request.params.push_back(EncodeDestination(WitnessV0KeyHash()));
        request.params.push_back(1000000);
        request.params.push_back(parent.GetHex());
        return tableRPC["generatetoaddress"]->actor(request);
    };
    BOOST_CHECK_THROW(mineOn(2, block->GetHash()), UniValue);
    BOOST_CHECK_EQUAL(mineOn(1, params.zapParentHash).size(), 0U);
    BOOST_CHECK(chainActive.Tip()->GetBlockHash() == block->GetHash());
    auto next = mineOn(1, block->GetHash());
    BOOST_REQUIRE_EQUAL(next.size(), 1U);
    BOOST_CHECK(chainActive.Tip()->pprev->GetBlockHash() == block->GetHash());
    BOOST_CHECK_EQUAL(chainActive.Tip()->GetBlockHash().GetHex(), next[0].get_str());
}

BOOST_AUTO_TEST_CASE(inherited_witness_rules_and_signature_cost)
{
    const int cutoff = Params().GetConsensus().zapParentHeight;
    const unsigned int flags = SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_PQREGTEST;
    const CScript script = CScript() << OP_2 << std::vector<unsigned char>(32, 0x41);
    CMutableTransaction draft;
    draft.SetZapDomain(Params().GetConsensus().zapChainId);
    draft.vin.emplace_back(COutPoint(uint256S("1234"), 0));
    draft.vout.emplace_back(1000, script);
    const CTransaction tx(draft);
    CScriptWitness empty;
    for (int height : {cutoff, cutoff + 1}) {
        CCoinsView base;
        CCoinsViewCache inputs(&base);
        inputs.AddCoin(draft.vin[0].prevout, Coin(CTxOut(2000, script), height, false), false);
        ScriptError error;
        BOOST_CHECK_EQUAL(VerifyScript({}, script, &empty, CoinSpendFlags(flags, height, cutoff),
                                      TransactionSignatureChecker(&tx, 0, 2000), &error), height == cutoff);
        BOOST_CHECK_EQUAL(GetTransactionSigOpCost(tx, inputs, flags, cutoff), height == cutoff ? 0 : 64);
    }
}

BOOST_AUTO_TEST_CASE(raw_signer_uses_recorded_amount)
{
    const auto& params = Params().GetConsensus();
    CKey key;
    key.MakeNewKey(true);
    const CScript source = GetScriptForDestination(key.GetPubKey().GetID());
    CMutableTransaction draft;
    draft.SetZapDomain(params.zapChainId);
    const COutPoint prev(uint256S("04"), 0);
    draft.vin.emplace_back(prev);
    draft.vout.emplace_back(6500, source);
    LOCK(cs_main);
    pcoinsTip->AddCoin(prev, Coin(CTxOut(7500, source), params.zapParentHeight, false), false);
    UniValue description(UniValue::VOBJ);
    description.pushKV("txid", prev.hash.GetHex());
    description.pushKV("vout", 0);
    description.pushKV("scriptPubKey", HexStr(source));
    const auto sign = [&](const UniValue& output) {
        JSONRPCRequest request;
        request.params = UniValue(UniValue::VARR);
        request.params.push_back(EncodeHexTx(CTransaction(draft)));
        UniValue previous(UniValue::VARR), keys(UniValue::VARR);
        previous.push_back(output);
        keys.push_back(CBitcoinSecret(key).ToString());
        request.params.push_back(previous);
        request.params.push_back(keys);
        return tableRPC["signrawtransaction"]->actor(request);
    };
    const auto result = sign(description);
    BOOST_REQUIRE(result["complete"].get_bool());
    CMutableTransaction decoded;
    BOOST_REQUIRE(DecodeHexTx(decoded, result["hex"].get_str(), false, true));
    const CTransaction signedTx(decoded);
    ScriptError error;
    BOOST_CHECK(VerifyScript(signedTx.vin[0].scriptSig, source, nullptr, STANDARD_SCRIPT_VERIFY_FLAGS,
                            TransactionSignatureChecker(&signedTx, 0, 7500), &error));
    description.pushKV("amount", UniValue(UniValue::VNUM, "0.00007600"));
    BOOST_CHECK_THROW(sign(description), UniValue);
}

BOOST_AUTO_TEST_CASE(verify_wallet_signatures_and_change)
{
    const char* path = std::getenv("ZAP_CHILD_SIGNING_VECTOR");
    if (!path) {
        BOOST_TEST_MESSAGE("External funded wallet vectors not supplied");
        return;
    }
    std::ifstream file(path);
    BOOST_REQUIRE(file.good());
    const std::string bytes{std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
    UniValue vectors;
    BOOST_REQUIRE(vectors.read(bytes));
    BOOST_REQUIRE_EQUAL(vectors.size(), 3U);
    const auto publicNetwork = CreateChainParams(CBaseChainParams::ZAP);
    const auto& params = publicNetwork->GetConsensus();
    for (unsigned int i = 0; i < vectors.size(); ++i) {
        const auto& v = vectors[i];
        CMutableTransaction decoded;
        BOOST_REQUIRE(DecodeHexTx(decoded, v["raw"].get_str(), false, true));
        const CTransaction tx(decoded);
        const auto input = ParseHex(v["script"].get_str());
        const CScript script(input.begin(), input.end());
        const auto amount = v["payus"].get_int64();
        BOOST_REQUIRE_EQUAL(tx.vin.size(), 1U);
        BOOST_REQUIRE_EQUAL(tx.vout.size(), 2U);
        BOOST_CHECK_EQUAL(tx.GetHash().GetHex(), v["txid"].get_str());
        BOOST_CHECK(tx.HasExpectedDomain(params, params.zapParentHeight + 1));
        BOOST_CHECK(!tx.HasExpectedDomain(Params().GetConsensus(), Params().GetConsensus().zapParentHeight + 1));
        BOOST_CHECK_EQUAL(tx.vout[0].nValue, 55000);
        BOOST_CHECK_EQUAL(tx.vout[1].nValue, 144000);
        BOOST_CHECK(tx.vout[1].scriptPubKey == script);
        const auto digest = SignatureHash(script, tx, 0, SIGHASH_ALL, amount, SIGVERSION_WITNESS_V0);
        BOOST_CHECK_EQUAL(HexStr(digest.begin(), digest.end()), v["digest"].get_str());
        const unsigned int flags = STANDARD_SCRIPT_VERIFY_FLAGS | SCRIPT_VERIFY_PQREGTEST;
        ScriptError err;
        BOOST_CHECK(VerifyScript({}, script, &tx.vin[0].scriptWitness, flags, TransactionSignatureChecker(&tx, 0, amount), &err));
        SignatureData existing;
        existing.scriptWitness = tx.vin[0].scriptWitness;
        const auto merged = CombineSignatures(script, TransactionSignatureChecker(&tx, 0, amount), SignatureData(), existing);
        BOOST_CHECK(merged.scriptWitness.stack == existing.scriptWitness.stack);
        BOOST_CHECK(!VerifyScript({}, script, &tx.vin[0].scriptWitness, flags, TransactionSignatureChecker(&tx, 0, amount + 1), &err));
        decoded.zapDomain[1] ^= 1;
        const CTransaction foreign(decoded);
        BOOST_CHECK(!VerifyScript({}, script, &foreign.vin[0].scriptWitness, flags, TransactionSignatureChecker(&foreign, 0, amount), &err));
    }
}

BOOST_AUTO_TEST_SUITE_END()
