# Quantum Pinball · ZAP CPU network

ZAP is one of two independent educational ledgers in Maza Sovereign Integrations. The native coin pays the producer of an accepted block. Each chain validates its own work, keeps its own supply and uses its own address and signature domain. Neither test coin has a peg or redemption promise against MAZA.

## Run a local farm

Build the daemon using the [native build instructions](pqregtest.md). From the source checkout on Linux:

```sh
python3 contrib/pqregtest/cpu.py lab --daemon build-pq/src/mazad --nodes 3 --blocks 4
python3 contrib/pqregtest/farm.py --daemon build-pq/src/mazad --state "$HOME/.local/share/qp-lab/zapcpu"
```

Press **↑** or **+** to start another validator, **↓** or **−** to stop one and **q** to close the panel. The cap is eight local child processes. Each keeps its index in its own directory. The disposable lab mines to an unspendable fixture output. The persistent panel starts in validation mode. Add `--reward YOUR_TEST_ADDRESS` to enable one bounded CPU miner. The panel shows the primary and each local height. Independent local processes check the blocks; they share one computer, power supply and administrator.

## Join the shared chain and earn test rewards

Use a fresh private data directory and an existing Tor SOCKS5 client on loopback. This starts the primary in the foreground:

```sh
mkdir -m 700 -p "$HOME/.local/share/qp/zapcpu"
build-pq/src/mazad -zapcpu -datadir="$HOME/.local/share/qp/zapcpu" -pqtor -pqpeer=2l34fem5zvqqgmzxkjjsortxmvipnjj6mydml5ky3kaxdnmthdsm62id.onion -par=1
```

In a second terminal, inspect the connected peer and chain tip. Compare the genesis to the README and the current block hash to [maza.cash](https://maza.cash/). A primary with zero peers can produce a private fork; check connectivity before mining shared rewards. The documented onion is a bootstrap peer. Operators can configure other participating onion peers.

```sh
python3 contrib/pqregtest/cpu.py status --datadir "$HOME/.local/share/qp/zapcpu"
python3 contrib/pqregtest/farm.py --daemon build-pq/src/mazad --primary-datadir "$HOME/.local/share/qp/zapcpu" --state "$HOME/.local/share/qp-follow/zapcpu"
```

Create and back up a disposable receiving key with the [wallet guide](pqregtest.md). To work for your own address, substitute it below. By default each batch tries at most 64 nonces and sleeps two seconds before the next batch. The native daemon does the hashing. Use its CPU quota to bound total machine load. Multiple validators do not multiply the mining reward.

```sh
python3 contrib/pqregtest/cpu.py mine --datadir "$HOME/.local/share/qp/zapcpu" --reward YOUR_TEST_ADDRESS --batches 30
```

## Consensus and incentives

| Rule | CPU edition |
|---|---|
| Proof | MinotaurX on the canonical 80-byte header, including genesis |
| Block identifier | Double SHA-256; the MinotaurX work digest is checked separately |
| Target | 120 seconds on average; MAZA Dark Gravity Wave adjusts after its 24-block warmup |
| Subsidy, heights 1–99,999 | 5,000 coins |
| Height 100,000 | 1,000 coins; first halving at 1,050,000, then every 950,000 blocks |
| Tail | Minimum one coin per block |
| Fees and maturity | Producer collects eligible transaction fees in addition to subsidy. Coinbase matures after 100 blocks |
| Networking | Loopback cookie RPC 31443; opt-in Tor v3 P2P 31444 |

`getcpuinfo HEIGHT` returns the native block subsidy in payus (100,000,000 per coin). The fork follows MAZA's base proof-of-work issuance. Its zero-value genesis and CPU-only block rules exclude legacy Hive bonuses. The hosted SUN and ALICE miners require an explicit recoverable reward destination for each network. They skip mining until one is configured. Earlier shared blocks paid an unspendable fixture script. Other miners can select their own test address. Only work accepted on the most-work valid chain earns its coinbase. No reward is issued merely for claiming to run another process. MinotaurX is CPU-oriented; consensus cannot establish what hardware an operator used. A young network with few independent miners can be reorganized.

Existing ZAP/ZAQ experimental histories and MAZA mainnet use different genesis blocks. Start these CPU nodes with fresh data. Keep the former network data if historical access is needed.

## Verification

```sh
python3 contrib/pqregtest/test_cpu.py --daemon build-pq/src/mazad
python3 contrib/pqregtest/test_network.py --daemon build-pq/src/mazad --cli build-pq/src/maza-cli
```

The native tests cover issuance boundaries, proof vectors, harder targets, accumulated-work fork choice, chain separation, and restarting local validators. See [the research protocol](pqregtest.md) for signature and wallet tests.
