// Copyright (c) 2010 Satoshi Nakamoto
// Copyright (c) 2009-2017 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparamsbase.h>
#include <researchnetwork.h>

#include <tinyformat.h>
#include <util.h>

#include <assert.h>

const std::string CBaseChainParams::MAIN = "main";
const std::string CBaseChainParams::TESTNET = "test";
const std::string CBaseChainParams::REGTEST = "regtest";

const std::string CBaseChainParams::PQREGTEST = MAZA_RESEARCH_NETWORK;

void AppendParamsHelpMessages(std::string& strUsage, bool debugHelp)
{
    strUsage += HelpMessageGroup(_("Chain selection options:"));
    strUsage += HelpMessageOpt("-zapcpu", _("Use the private ML-DSA research chain (offline by default)."));
    strUsage += HelpMessageOpt("-pqtor", _("Enable Tor v3 peering on -zapcpu with a loopback P2P listener."));
    strUsage += HelpMessageOpt("-pqpeer=<onion>", _("Dial this v3 onion through local Tor; may be repeated."));
    strUsage += HelpMessageOpt("-pqsocksport=<port>", _("Local Tor SOCKS port on 127.0.0.1 (default 9050)."));

}

/**
 * Main network
 */
class CBaseMainParams : public CBaseChainParams
{
public:
    CBaseMainParams()
    {
        nRPCPort = 12832;
    }
};

/**
 * Testnet (v3)
 */
class CBaseTestNetParams : public CBaseChainParams
{
public:
    CBaseTestNetParams()
    {
        nRPCPort = 11832;
        strDataDir = "testnet3";
    }
};

/*
 * Regression test
 */
class CBaseRegTestParams : public CBaseChainParams
{
public:
    explicit CBaseRegTestParams(bool pq = false)
    {
        nRPCPort = pq ? 31443 : 19443;
        strDataDir = pq ? "zapcpu" : "regtest";
    }
};

static std::unique_ptr<CBaseChainParams> globalChainBaseParams;

const CBaseChainParams& BaseParams()
{
    assert(globalChainBaseParams);
    return *globalChainBaseParams;
}

std::unique_ptr<CBaseChainParams> CreateBaseChainParams(const std::string& chain)
{
    if (chain == CBaseChainParams::MAIN)
        return std::unique_ptr<CBaseChainParams>(new CBaseMainParams());
    else if (chain == CBaseChainParams::TESTNET)
        return std::unique_ptr<CBaseChainParams>(new CBaseTestNetParams());
    else if (chain == CBaseChainParams::PQREGTEST)
        return std::unique_ptr<CBaseChainParams>(new CBaseRegTestParams(true));
    else if (chain == CBaseChainParams::REGTEST)
        return std::unique_ptr<CBaseChainParams>(new CBaseRegTestParams());
    else
        throw std::runtime_error(strprintf("%s: Unknown chain %s.", __func__, chain));
}

void SelectBaseParams(const std::string& chain)
{
    if (chain != CBaseChainParams::PQREGTEST)
        throw std::runtime_error("Only the dedicated research network is supported");
    globalChainBaseParams = CreateBaseChainParams(chain);
}

std::string ChainNameFromCommandLine()
{
    if (!gArgs.GetBoolArg("-zapcpu", false) || gArgs.GetBoolArg("-testnet", false) ||
        gArgs.GetBoolArg("-mazapb", false) || gArgs.GetBoolArg("-mazaqr", false) ||
        gArgs.GetBoolArg("-regtest", false) || gArgs.GetBoolArg("-pqregtest", false) ||
        gArgs.GetBoolArg("-zaqcpu", false))
        throw std::runtime_error("This binary requires -zapcpu alone as its chain selector");
    return CBaseChainParams::PQREGTEST;
}
