# The ZAP fork and Pinball

**Quantum Pinball (ZAP)** shares MAZA256 history through [block 4,510,630](https://maza.cash/api/lookup/maza/4510630). At [4,510,631](https://maza.cash/api/blocks/zap/4510631) ZAP began mining its own blocks. Check the [network identifiers, observed build and block hashes](zap-network.md) before using the code in this guide. The private [CPU lab](cpu.md) starts from a separate genesis and contributes no balances to ZAP.

## Who controls the inherited coins?

An output unspent at the cutoff appears once on each ledger with the same amount, locking script, outpoint, creation height and maturity. For example, someone who controlled a spendable 12 MAZA output at the split started with 12 ZAP on the child chain. They can move ZAP, less its fee, without spending their MAZA. A spent output carried no balance into the fork.

The original spending conditions still apply to inherited outputs. A new [`pb…` address](pb-address.md) gives the holder a destination. Creating it does not move an inherited balance. Moving the coins to an ML-DSA output requires a confirmed ZAP spend. Relabeling a classical key cannot upgrade its signature algorithm.

Custodians must reconcile their records with the outputs they controlled at the split. A member's credit and its backing output count once. Any later deposit, payment or coinbase reward affects only the chain that recorded it. Never upload a wallet file, seed phrase or private key to look up a balance. You can check a block with public data alone.

## Following MAZA after the split

The explorer can display both networks. Consider a holder who starts with 10 MAZA and 10 ZAP, spends 10 ZAP at a shop and then sends the 10 MAZA to a friend. The shop keeps its ZAP. Copying the later MAZA payment into ZAP would either invalidate that receipt or issue another 10 ZAP.

The read-only parent tool can look up any active height from the local MAZA node. Its continuous mode follows a bounded batch of block links at a time, prints a disconnection when an observed block becomes orphaned, and resumes a supplied height and hash. A consumer can checkpoint the last processed pair and make repeats idempotent. After a disconnect, the new cursor is the previous hash at one height lower. The node needs to retain a supplied orphan's header to resume that cursor. The tool exposes three fixed public-data RPC reads over loopback. Run any permanent installation with a wallet-disabled MAZA node or a restricted read interface.

```sh
python3 contrib/pqregtest/parent_follow.py block 91800 --cli "$MAZA_CLI"
python3 contrib/pqregtest/parent_follow.py follow --cli "$MAZA_CLI"
python3 contrib/pqregtest/parent_follow.py follow --cli "$MAZA_CLI" --after "$HEIGHT" "$HASH" --once
python3 contrib/pqregtest/parent_follow.py audit "$PUBLIC_BLOCKS" "$HEIGHT" "$HASH"
```

The archive audit hashes each framed 80-byte header and walks the pinned tip's ancestry to the original genesis. At MAZA height **4,510,561**, this covered **4,510,562 headers**, including genesis. The pinned tip was `3d76e147481e5018b9116398cd799a555fcbebd1b247e46a69f9b18eaab866a4`. The history digest was `b752d12e7736e8cb841877923a0e7e872f7b83fb9e35b07b72822c1eb048eec7`, SHA-256 of the literal bytes `MAZA256/ancestors-v1`, a zero byte, then internal-order header IDs from tip to genesis. This checks header identity and links. Work, transaction scripts and the UTXO set require a full consensus replay. The stream reports the local node's active view, which can lag the network.

## Which chain did the sender authorize?

Every child transaction includes a 32-byte destination chain ID. The node checks this identifier, and the signing rules bind the spend to that network. Historical MAZA transactions retain their original bytes. The optional MAZA reference identifies an outpoint in a particular block. A reference alone cannot move MAZA, claim a second allocation or create a bridge.

The [Rust reference](../contrib/pqregtest/tx_domain.rs) and [test vector](../contrib/pqregtest/tx-domain-vector.json) illustrate framing with synthetic data. The test fixture derives its own ID. Live software uses the constant in [researchnetwork.h](../src/researchnetwork.h) and [protocol.py](../contrib/pqregtest/protocol.py). Hashes and transaction IDs in references use internal byte order. The output index is unsigned and little-endian.

| Field | Encoding |
| --- | --- |
| Live ZAP chain ID | `3219f15d1402299a6604242d8543ce057895440cf589c9af14ad83a8b95a3051` |
| Extension | Version byte 1, chain ID, then type byte 0 for an ordinary spend or 1 followed by MAZA block hash (32), transaction ID (32) and output index (4). The node rejects malformed extensions and checks the chain ID during mempool and block validation. |
| Transaction framing | Version `0x5a500002`, zero marker, flags (0x02 or 0x03 with witnesses), inputs, outputs, optional witnesses, extension, lock time. The extension remains in the transaction ID when witnesses are stripped. |
| Signing | SHA-256d over `QuantumPinball/ZAP/spend/v1` plus a zero byte, the canonical extension, then the 32-byte BIP143 spend digest. Signing commits to the spent output's amount for inherited ECDSA scripts and new ML-DSA scripts. |

The node checks the network in its mempool and during block validation, including reindexing. Coinbase transactions carry the network identifier too. Historical scripts keep their rules. A chain ID alone cannot restrict a signature-free inherited output to a particular owner.

```sh
mkdir -p build-parent
rustc --edition=2021 -D warnings contrib/pqregtest/tx_domain.rs -o build-parent/zap-tx-domain
python3 contrib/pqregtest/test_tx_domain.py --tool build-parent/zap-tx-domain --openssl "$OPENSSL_35"
```

Chain-specific signing has deployed precedents. Ethereum's EIP-155 commits the chain ID during signing. Bitcoin Cash required a fork-specific signing rule after its split. [EIP-155](https://eips.ethereum.org/EIPS/eip-155) · [Bitcoin Cash fork specification](https://bitcoin-cash-node.gitlab.io/bchn-sw/bitcoincash-upgrade-specifications/uahf-technical-spec/).

## Pinball application boundaries

The following checks belong to a wallet or service integrating the chain. Running a node alone does not enable a Pinball account or checkout.

| Action | What to verify |
| --- | --- |
| Receive | Display the coin and network. A live ML-DSA-65 output has two equivalent spellings, `pb…` and `zap1z…`. The lab uses `pbt…` and `zapcpu1z…`. |
| Pay | Verify the merchant, order, network, destination, amount, fee and expiry. Changing coins requires a new quote. Allow only one settlement per order. |
| Retry | Reconcile the original transaction before another attempt. Track confirmation and any reorganization on its own network. |
| Airdrops | [Thumper](https://313.cash/thumper/coop/zap) handles scheduling and funding. A paired draw has distinct MAZA256 and ZAP receipts. A successful draw on one chain cannot confirm the other. |
| Asset transfers | The [isolated example](pinball-assets.md) follows the output and checks the encrypted terms separately. Pinball interprets the asset. Consensus verifies the spend. |

## Mining rewards

ZAP continues MAZA's subsidy schedule at the absolute fork height. The first child subsidy was **62.5 ZAP**. Blocks target two minutes. The first 24 child blocks use a fixed MinotaurX target. Later retargets use the most recent 24 child blocks. Coinbase outputs mature after 100 blocks. Independent miners choose a reward destination. The Pinball faucet is an operator choice.

## A checkpoint others can reproduce

Native MAZA Core 0.16.4 and the ZAP parent-history fixture compare the height, tip hash, amount, unspent transaction count, output count and serialized UTXO digest. At the [91,800 checkpoint](../contrib/pqregtest/parent-91800.json) there are 294,679 unspent outputs. At the [100,100 checkpoint](../contrib/pqregtest/parent-100100.json), after the height-100,000 difficulty transition, there are **324,426 unspent outputs** from **221,021 transactions**. The fixture rejects the actual next MAZA block and checks that the six ledger fields stay unchanged. It also checks that a database containing an out-of-bounds header cannot reopen under the sealed rules.

Use the [native build prerequisites](pqregtest.md#build-and-run) plus the Boost unit test library. In a fresh checkout, create a tests-enabled build. Set `MAZA_BLOCKS` to an immutable copy of the public MAZA block directory and `ARCHIVE` to the absolute path of a new output file.

```sh
./autogen.sh
mkdir -p build-parent
(cd build-parent && ../configure --enable-zap-rust --disable-wallet --without-gui --disable-bench \
  --enable-tests --without-miniupnpc --without-zmq --disable-shared)
make -j2 -C build-parent/src test/test_maza
python3 contrib/pqregtest/parent_archive.py "$MAZA_BLOCKS" 100100 \
  0000000000001d1621c7d648171c644e9619d5a6ad9554b28faf3a6ef4041904 "$ARCHIVE"
ZAP_PARENT_ARCHIVE="$ARCHIVE" ZAP_PARENT_REFERENCE="$PWD/contrib/pqregtest/parent-100100.json" \
  build-parent/src/test/test_maza --run_test=parent_history_tests --report_level=short
```

The exporter selects the branch by header ancestry. The fixture verifies the archive bytes, imports the blocks through the native validator with assume-valid disabled, compares the resulting UTXO set, and requests level-4 verification over the chain. The node's cache budget limits how much history that last check can disconnect and reconnect. To derive independent reference values, import the same archive into a fresh, offline, wallet-disabled MAZA Core 0.16.4 data directory with `-assumevalid=0` and read `gettxoutsetinfo` after the exact tip is reached. [MAZA Core 0.16.4 source](https://github.com/MazaCoin/maza/tree/03e8f72746757b603d9855d3130cbffcd5100430).

Save the exact decimal returned by `gettxoutsetinfo` for `total_amount`. A JSON number copied verbatim or its original decimal string preserves all eight places. The comparison converts this network-wide total to integer payus. The per-transaction amount cap continues to apply to individual payments.

To verify the selected boundary, run `build-parent/src/test/test_maza --run_test=parent_fork_tests`. Its header case uses the real adjacent MAZA blocks 4,510,630 and 4,510,631. To run the full ledger comparison, supply both `ZAP_SELECTED_ARCHIVE` and `ZAP_SELECTED_REFERENCE` in the same format as the rehearsal. The full check requires a reference with the exact selected height and hash. Without those files the unit suite checks the headers only.

## Reproduce the fork in an offline data directory

The daemon and CLI select the shared-history chain with `-zap`. Its loopback RPC port is 33443 and its peer port is 33444. Peering requires explicit Tor configuration. Use a fresh directory and keep RPC private. The `-zapcpu` lab has a different genesis, wire prefix and ports.

Before comparing a full replay, use the [archive exporter](../contrib/pqregtest/parent_archive.py) on a copy of the MAZA block files. The [converter](../contrib/pqregtest/zap_bootstrap.py) checks the pinned SHA-256 of the input and each header link before writing the ZAP archive. Set `MAZA_ARCHIVE` and `ZAP_FRAMED_ARCHIVE` to two distinct, unused file paths. Set `ZAP_DATADIR` to a new directory path. The import can take several hours.

```sh
set -eu
python3 contrib/pqregtest/parent_archive.py "${MAZA_BLOCKS:?}" 4510630 \
  f046ea16ab61ba9df91393700b482d751de65121ea5909692b3241d4808512be "${MAZA_ARCHIVE:?}"
python3 contrib/pqregtest/zap_bootstrap.py zap "$MAZA_ARCHIVE" "${ZAP_FRAMED_ARCHIVE:?}"
mkdir -m 700 "${ZAP_DATADIR:?}"
mazad -zap -datadir="$ZAP_DATADIR" -server=0 -stopafterblockimport -loadblock="$ZAP_FRAMED_ARCHIVE"
```

This import stops at the shared block and does not start a miner. Compare the resulting UTXO data with a separately validated MAZA node at the exact cutoff. A block hash match alone cannot establish ledger equality. On a synced ZAP node, compare the first independent block's previous hash with the fixed cutoff hash.

The mining RPC can take an expected parent hash as its fourth argument for a single-block request. It may return an empty list when the parent changed or the nonce budget ran out. Read the tip again before requesting more work. If a response is lost, check the active chain and the local record before retrying.
