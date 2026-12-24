# ZAP solo · Linux source preview

Run a local validator and choose whether to mine to your own **public** ZAP receiving address. No Pinball login, wallet file, payment, private key, root access or startup service is required. This uses the live ZAP network. The separate `-zapcpu` lab produces disposable coins.

**Before you start** · You need permission to use this computer for mining, storage for the full blockchain and index, a running Tor SOCKS listener on localhost and a live ZAP v3 onion peer supplied by a trusted node operator. There is no public seed in this preview. Without that peer, stop after the build. Never paste secrets or wallet files. Mining uses electricity, creates heat and might earn nothing.

## 1. Build once

Use a clean source folder under your own Linux account. Read the launcher and build script first. You will need Python 3.10+, Bash, GNU Autotools, a C++ compiler, rustc, pkg-config, Libtool, the OpenSSL and libevent headers and Boost development libraries. The Linux test used a two-job build with system packages. No dependency downloads or global installation run from these commands.

```sh
python3 -ISB test-solo.py
./zap install
```

## 2. Start the validator

Replace PEER.onion with a bare 56-character v3 name followed by .onion. Repeat --peer to use multiple independent sources. Use --socks-port for a port other than 9050.

```sh
./zap node --peer PEER.onion
```

Keep that terminal open. Local RPC uses 33443 with cookie authentication, and P2P binds to loopback on 33444. Keep both private. Use a separate machine if another node occupies those ports. Data stays in ~/.zap-solo. Initial sync includes the entire shared MAZA history and can take a long time.

## 3. Check before mining

From the same directory in a second terminal, substitute your own live pb address for YOUR_PB_ADDRESS.

```sh
./zap status
./zap check --to YOUR_PB_ADDRESS
```

Compare the tip with an independent source such as https://maza.cash/. A single peer can present a stale or divergent view. The launcher checks the chain ID, genesis, parent at 4,510,630, first child at 4,510,631, sync, recent peer activity and receiving script. Review [network identity](doc/zap-network.md).

## 4. Optional five-minute session

```sh
./zap mine --to YOUR_PB_ADDRESS --minutes 5
```

Only this command requests mining. It asks the node for one bounded batch at a time against a specific parent. Choose 1–60 minutes. Ctrl-C stops new work. An in-flight batch can finish. Stop the validator separately with Ctrl-C and let it shut down. Monitor your machine yourself. The 85°C cutoff only sees readable Linux thermal zones. A local block remains subject to reorganization and reward maturity.

The Linux build, native offline network and address checks and simulated work cases have been tested. Public peer bootstrap, full network sync, live work and rewards have not been tested with this launcher. See [the source revision](https://github.com/curiousbank/maza-rust-lab/tree/8aa9abcb0228edf1768c3e52e8484c11caba18b0) for the underlying draft node. No consensus changes are included.
