// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2017 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <primitives/transaction.h>

#include <consensus/zap.h>
#include <crypto/common.h>
#include <hash.h>
#include <tinyformat.h>
#include <utilstrencodings.h>

#include <algorithm>
#include <exception>

namespace {
struct TransactionReader {
    CMutableTransaction& tx;
    void* stream;
    TransactionReadBytes read;
    std::exception_ptr error;

    // Never unwind through Rust. Propagate the original stream or allocation
    // exception after the Rust decoder returns.
    template<typename Operation>
    static bool Run(void* context, Operation op) noexcept {
        auto& self = *static_cast<TransactionReader*>(context);
        try {
            op(self);
            return true;
        } catch (...) {
            self.error = std::current_exception();
            return false;
        }
    }

    template<class Bytes>
    void ReadBytes(Bytes& dest, size_t size) {
        // Match serialize.h's vector reader. A truncated stream must not
        // allocate the entire declared length before any data arrives.
        while (dest.size() < size) {
            const size_t start = dest.size();
            const size_t count = std::min(size - start, size_t(5000000));
            dest.resize(start + count);
            read(stream, reinterpret_cast<char*>(&dest[start]), count);
        }
    }

};

extern "C" {
static bool ReadTxBytes(void* ctx, uint8_t* out, size_t size) {
    return TransactionReader::Run(ctx, [&](TransactionReader& r) { r.read(r.stream, reinterpret_cast<char*>(out), size); });
}

static bool ReadTxInput(void* ctx, const uint8_t* hash, uint32_t index, size_t length) {
    return TransactionReader::Run(ctx, [&](TransactionReader& r) {
        r.tx.vin.emplace_back();
        auto& input = r.tx.vin.back();
        std::copy_n(hash, 32, input.prevout.hash.begin());
        input.prevout.n = index;
        r.ReadBytes(input.scriptSig, length);
        uint8_t sequence[4];
        r.read(r.stream, reinterpret_cast<char*>(sequence), sizeof(sequence));
        input.nSequence = ReadLE32(sequence);
    });
}

static bool ReadTxOutput(void* ctx, int64_t value, size_t length) {
    return TransactionReader::Run(ctx, [&](TransactionReader& r) {
        r.tx.vout.emplace_back();
        auto& output = r.tx.vout.back();
        output.nValue = value;
        r.ReadBytes(output.scriptPubKey, length);
    });
}

static bool ReadTxWitness(void* ctx, size_t input, size_t length) {
    return TransactionReader::Run(ctx, [&](TransactionReader& r) {
        auto& stack = r.tx.vin.at(input).scriptWitness.stack;
        stack.emplace_back();
        r.ReadBytes(stack.back(), length);
    });
}

static bool ReadTxDomain(void* ctx, const uint8_t* data, size_t size) {
    return TransactionReader::Run(ctx, [&](TransactionReader& r) {
        r.tx.zapDomain.assign(data, data + size);
    });
}
} // extern "C"
} // namespace

void ReadTransactionBody(CMutableTransaction& tx, bool allow_witness, void* stream, TransactionReadBytes read)
{
    TransactionReader reader{tx, stream, read, {}};
    const ZapTxReader io{&reader, ReadTxBytes, ReadTxInput, ReadTxOutput, ReadTxWitness, ReadTxDomain};
    uint32_t locktime = 0;
    switch (zap_read_transaction(&io, allow_witness, tx.nVersion == ZAP_CHILD_TX_VERSION, MAX_SIZE, &locktime)) {
    case ZapTxReadError::Ok:
        tx.nLockTime = locktime;
        return;
    case ZapTxReadError::InvalidDomain: throw std::ios_base::failure("Invalid ZAP transaction domain");
    case ZapTxReadError::Stream: std::rethrow_exception(reader.error);
    case ZapTxReadError::NoncanonicalSize: throw std::ios_base::failure("non-canonical ReadCompactSize()");
    case ZapTxReadError::SizeLimit: throw std::ios_base::failure("ReadCompactSize(): size too large");
    case ZapTxReadError::UnknownFlags: throw std::ios_base::failure("Unknown transaction optional data");
    }
    throw std::ios_base::failure("Unknown transaction read error");
}

std::string COutPoint::ToString() const
{
    return strprintf("COutPoint(%s, %u)", hash.ToString().substr(0,10), n);
}

CTxIn::CTxIn(COutPoint prevoutIn, CScript scriptSigIn, uint32_t nSequenceIn)
{
    prevout = prevoutIn;
    scriptSig = scriptSigIn;
    nSequence = nSequenceIn;
}

CTxIn::CTxIn(uint256 hashPrevTx, uint32_t nOut, CScript scriptSigIn, uint32_t nSequenceIn)
{
    prevout = COutPoint(hashPrevTx, nOut);
    scriptSig = scriptSigIn;
    nSequence = nSequenceIn;
}

std::string CTxIn::ToString() const
{
    std::string str;
    str += "CTxIn(";
    str += prevout.ToString();
    if (prevout.IsNull())
        str += strprintf(", coinbase %s", HexStr(scriptSig));
    else
        str += strprintf(", scriptSig=%s", HexStr(scriptSig).substr(0, 24));
    if (nSequence != SEQUENCE_FINAL)
        str += strprintf(", nSequence=%u", nSequence);
    str += ")";
    return str;
}

CTxOut::CTxOut(const CAmount& nValueIn, CScript scriptPubKeyIn)
{
    nValue = nValueIn;
    scriptPubKey = scriptPubKeyIn;
}

std::string CTxOut::ToString() const
{
    return strprintf("CTxOut(nValue=%d.%08d, scriptPubKey=%s)", nValue / COIN, nValue % COIN, HexStr(scriptPubKey).substr(0, 30));   // Maza: Updated num decimals
}

CMutableTransaction::CMutableTransaction() : nVersion(CTransaction::CURRENT_VERSION), nLockTime(0) {}

void CMutableTransaction::SetZapDomain(const uint256& id)
{
    if (id.IsNull()) throw std::invalid_argument("Missing ZAP chain ID");
    nVersion = ZAP_CHILD_TX_VERSION;
    zapDomain.assign(1, 1);
    zapDomain.insert(zapDomain.end(), id.begin(), id.end());
    zapDomain.push_back(0);
}

bool CTransaction::HasExpectedDomain(const Consensus::Params& params, int height) const
{
    if (!params.IsZapHeight(height)) return zapDomain.empty();
    if (nVersion != ZAP_CHILD_TX_VERSION || params.zapChainId.IsNull()) return false;
    if (zapDomain.size() != 34 && zapDomain.size() != 102) return false;
    return zapDomain.front() == 1 && zapDomain[33] == (zapDomain.size() == 102 ? 1 : 0) &&
           std::equal(params.zapChainId.begin(), params.zapChainId.end(), zapDomain.begin() + 1);
}
CMutableTransaction::CMutableTransaction(const CTransaction& tx) : vin(tx.vin), vout(tx.vout), nVersion(tx.nVersion), nLockTime(tx.nLockTime), zapDomain(tx.zapDomain) {}

uint256 CMutableTransaction::GetHash() const
{
    return SerializeHash(*this, SER_GETHASH, SERIALIZE_TRANSACTION_NO_WITNESS);
}

uint256 CTransaction::ComputeHash() const
{
    return SerializeHash(*this, SER_GETHASH, SERIALIZE_TRANSACTION_NO_WITNESS);
}

uint256 CTransaction::GetWitnessHash() const
{
    if (!HasWitness()) {
        return GetHash();
    }
    return SerializeHash(*this, SER_GETHASH, 0);
}

/* For backward compatibility, the hash is initialized to 0. TODO: remove the need for this default constructor entirely. */
CTransaction::CTransaction() : vin(), vout(), nVersion(CTransaction::CURRENT_VERSION), nLockTime(0), hash() {}
CTransaction::CTransaction(const CMutableTransaction &tx) : vin(tx.vin), vout(tx.vout), nVersion(tx.nVersion), nLockTime(tx.nLockTime), zapDomain(tx.zapDomain), hash(ComputeHash()) {}
CTransaction::CTransaction(CMutableTransaction &&tx) : vin(std::move(tx.vin)), vout(std::move(tx.vout)), nVersion(tx.nVersion), nLockTime(tx.nLockTime), zapDomain(std::move(tx.zapDomain)), hash(ComputeHash()) {}

CAmount CTransaction::GetValueOut() const
{
    CAmount nValueOut = 0;
    for (const auto& tx_out : vout) {
        nValueOut += tx_out.nValue;
        if (!MoneyRange(tx_out.nValue) || !MoneyRange(nValueOut))
            throw std::runtime_error(std::string(__func__) + ": value out of range");
    }
    return nValueOut;
}

unsigned int CTransaction::GetTotalSize() const
{
    return ::GetSerializeSize(*this, SER_NETWORK, PROTOCOL_VERSION);
}

std::string CTransaction::ToString() const
{
    std::string str;
    str += strprintf("CTransaction(hash=%s, ver=%d, vin.size=%u, vout.size=%u, nLockTime=%u)\n",
        GetHash().ToString().substr(0,10),
        nVersion,
        vin.size(),
        vout.size(),
        nLockTime);
    for (const auto& tx_in : vin)
        str += "    " + tx_in.ToString() + "\n";
    for (const auto& tx_in : vin)
        str += "    " + tx_in.scriptWitness.ToString() + "\n";
    for (const auto& tx_out : vout)
        str += "    " + tx_out.ToString() + "\n";
    return str;
}

// Maza: Hive: Check if this transaction is a Bee Creation Transaction, and if so return the total bee fee paid via beeFeePaid and honey scriptPubKey via scriptPubKeyHoney
bool CTransaction::IsBCT(const Consensus::Params& consensusParams, CScript scriptPubKeyBCF, CAmount* beeFeePaid, CScript* scriptPubKeyHoney) const {
    bool isBCT = CScript::IsBCTScript(vout[0].scriptPubKey, scriptPubKeyBCF, scriptPubKeyHoney);

    if (!isBCT)
        return false;

    // Grab fee
    if (beeFeePaid)
        *beeFeePaid = vout[0].nValue;

    return true;
}
