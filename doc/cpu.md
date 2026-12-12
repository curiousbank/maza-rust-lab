# Quantum Pinball · ZAP CPU network

These commands run **`-zapcpu`**, a private network with disposable coins and its own genesis. For the live shared-history fork, see the [ZAP network record](zap-network.md). ZAQ is archived.

## Run a local farm

Build the daemon using the [native build instructions](pqregtest.md). From the source checkout on Linux:

```sh
python3 contrib/pqregtest/cpu.py lab --daemon build-pq/src/mazad --nodes 3 --blocks 4
python3 contrib/pqregtest/farm.py --daemon build-pq/src/mazad --state "$HOME/.local/share/qp-lab/zapcpu"
```

Press **↑** or **+** to start another validator, **↓** or **−** to stop one and **q** to close the panel. The cap is eight local child processes. Each keeps its index in its own directory. The disposable lab mines to an unspendable fixture output. The persistent panel starts in validation mode. Add `--reward YOUR_TEST_ADDRESS` to enable one bounded CPU miner. The panel shows the primary and each local height. Independent local processes check the blocks; they share one computer, power supply and administrator.

<a id="join-the-shared-chain-and-earn-test-rewards"></a>

## Test with a second rig

The original public ZAP test chain ended at block 564. The [live explorer](https://maza.cash/#zap-blocks) follows the fork after MAZA256 block 4,510,630. For this exercise, compare your private tip only with your lab partner.

Use a fresh data directory and an existing Tor SOCKS5 client on loopback. Set `ZAP_TEST_PEER` to the [Tor v3 address your test partner shares with you](pqregtest.md#tor-v3-peering). This starts your node in the foreground:

```sh
mkdir -m 700 -p "$HOME/.local/share/qp/zapcpu"
build-pq/src/mazad -zapcpu -datadir="$HOME/.local/share/qp/zapcpu" -pqtor -pqpeer="${ZAP_TEST_PEER:?Set the test peer onion address}" -par=1
```

In a second terminal, check the connected peer and block height. Compare the genesis with the [README](../README.md#run-a-private-test) and the latest block hash with your test partner. Once both nodes see the same tip, start the farm panel.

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

`getcpuinfo HEIGHT` returns the native block subsidy in payus (100,000,000 per coin). The research chain follows MAZA's base proof-of-work issuance. Its zero-value genesis and CPU-only block rules exclude legacy Hive bonuses. Earlier shared blocks paid an unspendable fixture script. On a private test rig you can select your own test address. A producer earns a reward when its block is accepted on the valid chain with the most work. Running more processes on the same CPU does not by itself earn extra rewards. MinotaurX favors CPUs, although a block cannot identify the hardware that produced it. A young network with few independent miners can be reorganized.

Keep a separate data directory for each private node. The live ZAP fork shares MAZA256’s genesis, while this lab starts from its own.

## Verification

```sh
python3 contrib/pqregtest/test_cpu.py --daemon build-pq/src/mazad
python3 contrib/pqregtest/test_network.py --daemon build-pq/src/mazad --cli build-pq/src/maza-cli
```

The native tests cover issuance boundaries, proof vectors, harder targets, accumulated-work fork choice, chain separation, and restarting local validators. See [the research protocol](pqregtest.md) for signature and wallet tests.

The wallet and node support the [Pinball receiving address format](pb-address.md).
