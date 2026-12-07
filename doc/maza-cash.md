# Quantum Pinball on Pinball

**Quantum Pinball (ZAP)** is the proposed MAZA256 shared-history fork for Pinball. **MAZA Cash** is the project at [maza.cash](https://maza.cash/). Wallets, prices and receipts use the singular ticker, as in `25 ZAP`. This design is for ZAP. The current CPU research network has a separate genesis and disposable coins.

## When a holder receives ZAP

The last shared MAZA256 block is **4,510,630**, hash `f046ea16ab61ba9df91393700b482d751de65121ea5909692b3241d4808512be`. The first proposed ZAP-only block is **4,510,631**. Selection fixes this boundary while the child network is being tested. A later MAZA tip cannot move it. If the selected block leaves the parent’s active chain before launch, stop qualification and review the fork point.

At launch, each unspent output at the cutoff opens the ZAP ledger once with the same value in payus, locking script, outpoint, height and coinbase maturity. Someone who controls an ordinary unspent 12 MAZA output at the split controls 12 MAZA on the parent and 12 ZAP on the child. A spent output carries no balance. From the next height onward, new mining rewards exist only on the chain that issued them. A new MAZA block gives nobody additional ZAP. The separate CPU research network at height 564 contributes no opening balances.

The person or custodian who controls the keys controls the inherited outputs. For pooled Pinball deposits, take a consistent off-chain ledger snapshot at the same cutoff. Reconcile member liabilities, pending withdrawals, change, reserves and unassigned funds against the inherited wallet outputs before crediting members once. A member balance and its backing output represent the same funds. External custodians determine how they support their users. Holders should never send a seed or private key to Pinball to claim an allocation.

For example, a holder with 12 unspent MAZA at the cutoff can eventually move their inherited 12 ZAP (less the ZAP network fee) to a fresh `zap1z…` receiving address. The original 12 MAZA stays on MAZA256. A ZAP payment can never credit a MAZA256 address on the parent ledger. Pinball's ZAP destination field must check the network and checksum before it signs. The shared-history signer and funded transfers are still under development.

## Following MAZA after the split

Pinball can display every new MAZA block beside ZAP. Keep the MAZA node as the authority for its active branch. If a block is replaced, withdraw the old observation and follow the replacement. Suppose a holder starts with 10 MAZA and 10 ZAP, sends their ZAP to a shop, then sends their MAZA to a friend. The shop keeps its ZAP and the friend receives MAZA. Automatically applying the second payment to the ZAP ledger would invalidate the shop's receipt or create another 10 ZAP.

The read-only parent tool can look up any active height from the local MAZA node. Its continuous mode follows a bounded batch of block links at a time, prints a disconnection when an observed block becomes orphaned, and resumes a supplied height and hash. A consumer can checkpoint the last processed pair and make repeats idempotent. After a disconnect, the new cursor is the previous hash at one height lower. The node needs to retain a supplied orphan's header to resume that cursor. The tool exposes three fixed public-data RPC reads over loopback. Run any permanent installation with a wallet-disabled MAZA node or a restricted read interface.

```sh
python3 contrib/pqregtest/parent_follow.py block 91800 --cli "$MAZA_CLI"
python3 contrib/pqregtest/parent_follow.py follow --cli "$MAZA_CLI"
python3 contrib/pqregtest/parent_follow.py follow --cli "$MAZA_CLI" --after "$HEIGHT" "$HASH" --once
python3 contrib/pqregtest/parent_follow.py audit "$PUBLIC_BLOCKS" "$HEIGHT" "$HASH"
```

The archive audit hashes each framed 80-byte header and walks the pinned tip's ancestry to the original genesis. At MAZA height **4,510,561**, this covered **4,510,562 headers**, including genesis. The pinned tip was `3d76e147481e5018b9116398cd799a555fcbebd1b247e46a69f9b18eaab866a4`. The history digest was `b752d12e7736e8cb841877923a0e7e872f7b83fb9e35b07b72822c1eb048eec7`, SHA-256 of the literal bytes `MAZA256/ancestors-v1`, a zero byte, then internal-order header IDs from tip to genesis. This checks header identity and links. Work, transaction scripts and the UTXO set require a full consensus replay. The stream reports the local node's active view, which can lag the network.

## Which chain did the sender authorize?

Every proposed post-split ZAP transaction carries a mandatory 32-byte **destination chain ID**. The wallet gets its expected ID from network parameters. It compares the selected payment network, address encoding and transaction domain before signing. A node checks the ID independently. The ID is fixed for the lifetime of that child and does not change as MAZA produces blocks. Historical MAZA transactions retain their original bytes.

An optional **MAZA reference** identifies a particular block, transaction ID and output index. The ZAP sender signs the destination, the spend and any MAZA reference together. An ordinary ZAP payment needs only the destination and spend. A reference can link a receipt or inscription to a MAZA event. Moving actual MAZA value would require a distinct, opt-in bridge protocol. A proposed deposit must lock MAZA under specified custody rules and bind the intended ZAP network and recipient. A credited representation would require proof of inclusion on the canonical parent, a confirmation and reorg policy, durable single use of each source outpoint, and defined withdrawal authority. Keep that backed asset and native ZAP separately accounted.

The Rust reference and [wire example](../contrib/pqregtest/tx-domain-vector.json) illustrate one encoding. The new height and output-index fields are unsigned 32-bit little-endian integers. Block hashes and transaction IDs in references use internal wire order. A SHA-256 digest is stored as its 32 output bytes.

| Field | Candidate encoding |
| --- | --- |
| Chain ID | SHA-256 over `QuantumPinball/ZAP/chain-id/v1` plus a zero byte, MAZA genesis (32 bytes), final common height (4), final common hash (32), and a network-specific salt (32). Each laboratory or public deployment must pin a distinct salt before signing. |
| Extension | Version byte 1, chain ID, then type byte 0 for an ordinary spend or 1 followed by MAZA block hash (32), transaction ID (32) and output index (4). A wrong ID, unknown version/type, truncated extension or trailing bytes fail parsing. |
| Transaction framing | Version `0x5a500002`, zero marker, flags (0x02 or 0x03 with witnesses), inputs, outputs, optional witnesses, extension, lock time. The extension remains in the transaction ID when witnesses are stripped. |
| Signing | SHA-256d over `QuantumPinball/ZAP/spend/v1` plus a zero byte, the canonical extension, then the 32-byte BIP143 spend digest. Signing commits to the spent output's amount for inherited ECDSA scripts and new ML-DSA scripts. |

The candidate checks the domain in the mempool, in blocks and when reconnecting blocks during a reindex. Coinbase transactions carry the same mandatory network identifier. Disposable keys cover all six standard ECDSA sighash modes and all three supported ML-DSA profiles. Historical scripts keep their rules at the fork. Any party satisfying a signature-free inherited script can construct a new child payment. A different chain ID cannot create an owner for such an output.

```sh
mkdir -p build-parent
rustc --edition=2021 -D warnings contrib/pqregtest/tx_domain.rs -o build-parent/zap-tx-domain
python3 contrib/pqregtest/test_tx_domain.py --tool build-parent/zap-tx-domain --openssl "$OPENSSL_35"
```

Chain-specific signing has deployed precedents. Ethereum's EIP-155 commits the chain ID during signing. Bitcoin Cash required a fork-specific signing rule after its split. [EIP-155](https://eips.ethereum.org/EIPS/eip-155) · [Bitcoin Cash fork specification](https://bitcoin-cash-node.gitlab.io/bchn-sw/bitcoincash-upgrade-specifications/uahf-technical-spec/).

## Wallet and POWOWPAY

| Member action | Proposed behavior |
| --- | --- |
| Open the ledger | Show separate MAZA and ZAP balances, including amounts pending confirmation. Every receipt names its coin and network. |
| Tap **Receive → ZAP → Create ZAP address** | The ZAP signer generates a fresh ML-DSA-65 receiving key. Show the network name, copyable address and matching QR. The proposed child prefix is `zap`, with a witness-v2 address starting `zap1z…`. Today's research prefix is `zapcpu`. Generate and verify the full checksum for each network. |
| Tap **Pay** | Show the coins that the merchant accepts. Each price is entered by the merchant or comes from an explicit quote. Selecting a different coin requests a new amount, fee estimate and payment intent. The app verifies destination network and asset before signing. |
| Scan or retry a payment | Bind the checkout to the merchant, order, asset, network, amount, destination and expiry. Only one tender may settle an order. If submission is uncertain, reconcile the original transaction before offering another payment method. |
| Receive an airdrop | List each coin, amount and confirmation state separately. A campaign could offer 1 MAZA and 25 ZAP if its two pools cover those amounts and their fees. Each award has its own coin-qualified transaction receipt. |

Pinball can reuse POWOWPAY's quote, checkout session, order fingerprint and payment lifecycle. Include the chosen asset and network in the quote, invoice and signer request. Reject stale approvals. Enforce one completed payment per order even across a change of tender or concurrent requests. Existing MAZA orders retain their recorded denomination.

For airdrops, keep a separate ZAP budget, signer and reconciliation path. Deduplicate awards by campaign, recipient and asset. Reserve mature funds and fees before broadcast, persist the transaction ID, and handle confirmations or a reorg on the sending network. A partial campaign can complete its remaining ZAP awards without paying its MAZA awards again. Use the same asset and network identifiers for tips, invoices, transfers and refunds.

## Other Pinball services

After the wallet and POWOWPAY qualify, a ZAP tip or cMAIL payment can reuse the same network-bound payment and receipt. Existing MAZA gifts, block deadlines and invoices retain their original asset. Inscriptions and Thing or Extra transfers can use ZAP as their settlement network. Bind every record to its network, asset identifier and controlling output, and resolve encrypted content through the intended Pinball reader. Recheck ownership after a reorg. The [research asset handoff](pinball-assets.md) provides a test case to port once the child spending rules are fixed.

## Issuance and the treasury

The candidate continues MAZA's subsidy schedule at the absolute fork height. The first child subsidy is **62.5 ZAP**. Blocks target two minutes. The first 24 child blocks use a fixed MinotaurX CPU target. After that, each retarget uses the most recent 24 child blocks. SUN and ALICE are designated to send **100% of their mining rewards to one ZAP faucet**. Independent miners choose their own recipient. Coinbase outputs mature after 100 blocks.

An inherited PLUTUS output keeps the original script and signing requirements. A verified ZAP reward destination can be encoded on the child for that script, or PLUTUS can use a fresh child ML-DSA-65 key after backup and restore qualification. Giving an old key a new printable address cannot upgrade its signature algorithm. Inheriting balances preserves historical secp256k1 exposure until holders move the ZAP outputs to new scripts.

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

## What has to pass before mining resumes

1. **Validate the full parent history.** Replay all subsequent script and mining upgrades through 4,510,630 independently on two machines. Match the full UTXO digest and corroborate the selected hash against an independent MAZA node.
2. **Verify the release binaries on both sides of the split.** The offline child rehearsal replays real MAZA history to a lower checkpoint, verifies the UTXOs, mines a disposable block, and checks the full reward script and amount. Repeat the first-child and peer checks at the pinned public boundary before enabling the funded miners. [Bitcoin Cash fork specification](https://bitcoin-cash-node.gitlab.io/bchn-sw/bitcoincash-upgrade-specifications/uahf-technical-spec/).
3. **Rehearse Pinball end to end.** From a disposable member account, create and restore a ZAP key, receive, pay a test invoice, exercise retries and cross-coin rejection, fund one test airdrop and verify each receipt after a simulated reorg. Reconcile both ledgers and the treasury before enabling funded mining.

The candidate daemon and CLI select the funded fork with `-zap` and a dedicated data directory. A fresh node imports the verified archive before it can create a child block. The selected child has its own four-byte wire prefix, a 32-byte chain identifier, local RPC port 33443 and P2P port 33444. Peer connections require explicit Tor configuration. The research selector `-zapcpu` keeps its own genesis and ports. A successful offline import does not start a miner. Pinball member balances, checkout and airdrops each need their own release evidence.

For a controlled first block, both validators must agree on the active parent hash. The mining RPC accepts that hash as its fourth argument. With an expected parent it accepts exactly one block per request. If another block arrives before the template is selected, the miner returns an empty list. An empty list can also mean the nonce budget was exhausted. Read the active tip again before requesting more work. After a transport interruption, reconcile the local work record and the two active chains first.

Check the first child on both peers using `getblock <hash> 2`. Its previous hash must be the agreed cutoff. At height 4,510,631 the full subsidy is **62.5 ZAP**. The operator's coinbase should pay that subsidy and the included transaction fees to the configured ZAP faucet. Each rig can be credited as a producer once its returned hash and payout appear on both active chains.

To prepare an offline node, convert the pinned MAZA archive and let the candidate validate the blocks in an empty directory. Allow several hours for a full replay. The converter checks every header link and the digest of the entire input before publishing the output. Use the native ledger comparison above to verify the opening balance independently.

```sh
python3 contrib/pqregtest/zap_bootstrap.py zap "$MAZA_ARCHIVE" "$ZAP_FRAMED_ARCHIVE"
mkdir -m 700 "$ZAP_DATADIR"
mazad -zap -datadir="$ZAP_DATADIR" -server=0 -stopafterblockimport -loadblock="$ZAP_FRAMED_ARCHIVE"
```
