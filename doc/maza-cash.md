# Quantum Pinball on Pinball

**Quantum Pinball (ZAP)** is the proposed MAZA256 shared-history fork for Pinball. **MAZA Cash** is the project at [maza.cash](https://maza.cash/). Wallets, prices and receipts use the singular ticker, as in `25 ZAP`. This design is for ZAP. The current CPU research network has a separate genesis and disposable coins.

## When a holder receives ZAP

Pick a final common MAZA256 height **and block hash**. Validate the original history through that block. Each unspent output at that point opens the ZAP ledger with the same value in payus, locking script, outpoint, height and coinbase maturity. For example, someone who controls an ordinary unspent 12 MAZA output at the split controls 12 MAZA on the parent and 12 ZAP on the child. A spent output carries no balance. Later deposits, transfers and confirmations are independent on each chain.

The person or custodian who controls the keys controls the inherited outputs. For pooled Pinball deposits, take a consistent off-chain ledger snapshot at the same cutoff. Reconcile member liabilities, pending withdrawals, change, reserves and unassigned funds against the inherited wallet outputs before crediting members once. A member balance and its backing output represent the same funds. External custodians determine how they support their users. Holders should never send a seed or private key to Pinball to claim an allocation.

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

Continue MAZA's subsidy schedule from the absolute fork height and retain its two-minute target. Define and test the child difficulty transition for a small CPU network. The two operator-run ZAP miners can direct **their own future rewards** to PLUTUS, subject to coinbase maturity. Independent miners can choose their own reward script. The faucet can distribute more ZAP per award by spending its funded ZAP allocation. The example award amounts imply no exchange rate.

An inherited PLUTUS output keeps the original script and signing requirements. A verified ZAP reward destination can be encoded on the child for that script, or PLUTUS can use a fresh child ML-DSA-65 key after backup and restore qualification. Giving an old key a new printable address cannot upgrade its signature algorithm. Inheriting balances preserves historical secp256k1 exposure until holders move the ZAP outputs to new scripts.

## A checkpoint others can reproduce

The rehearsal selects public MAZA256 blocks from genesis through **91,800**. Native MAZA Core 0.16.4 and the ZAP parent-history fixture compare the height, tip hash, amount, unspent transaction count, output count and serialized UTXO digest. At that height there are **294,679 unspent outputs** from **212,601 transactions**. The archive length, SHA-256 and reference UTXO digest are pinned in the [fixture](../contrib/pqregtest/parent-91800.json).

Use the [native build prerequisites](pqregtest.md#build-and-run) plus the Boost unit test library. In a fresh checkout, create a tests-enabled build. Set `MAZA_BLOCKS` to an immutable copy of the public MAZA block directory and `ARCHIVE` to the absolute path of a new output file.

```sh
./autogen.sh
mkdir build-parent
(cd build-parent && ../configure --enable-zap-rust --disable-wallet --without-gui --disable-bench \
  --enable-tests --without-miniupnpc --without-zmq --disable-shared)
make -j2 -C build-parent/src test/test_maza
python3 contrib/pqregtest/parent_archive.py "$MAZA_BLOCKS" 91800 \
  00000000000000f35417a67ff0bb5cec6a1c64d13bb1359ae4a03d2c9d44d900 "$ARCHIVE"
ZAP_PARENT_ARCHIVE="$ARCHIVE" ZAP_PARENT_REFERENCE="$PWD/contrib/pqregtest/parent-91800.json" \
  build-parent/src/test/test_maza --run_test=parent_history_tests --report_level=short
```

The exporter selects the branch by header ancestry. The fixture verifies the archive bytes, imports the blocks through the native validator with assume-valid disabled, compares the resulting UTXO set, and requests level-4 verification over the chain. The node's cache budget limits how much history that last check can disconnect and reconnect. To derive independent reference values, import the same archive into a fresh, offline, wallet-disabled MAZA Core 0.16.4 data directory with `-assumevalid=0` and read `gettxoutsetinfo` after the exact tip is reached. [MAZA Core 0.16.4 source](https://github.com/MazaCoin/maza/tree/03e8f72746757b603d9855d3130cbffcd5100430).

## What has to pass before mining resumes

1. **Validate the full parent history.** The early checkpoint precedes the height-100,000 difficulty change and subsequent script and mining upgrades. Replay those epochs and the proposed final cutoff independently on two machines. Match the full UTXO digest, independently published height and hash.
2. **Separate spends and blocks in both directions.** The fixture uses a disposable key to test an experimental signature domain for legacy and witness-v0 `SIGHASH_ALL` payments. Production needs consensus-level replay rules, including permitted signature modes, multisig, signature-free scripts, timelocks, unknown witness versions and coinbase transactions. Prove the first child block diverges permanently. Use a network identity that distinguishes the child even though genesis is shared. [Bitcoin Cash fork specification](https://bitcoin-cash-node.gitlab.io/bchn-sw/bitcoincash-upgrade-specifications/uahf-technical-spec/).
3. **Rehearse Pinball end to end.** From a disposable member account, create and restore a ZAP key, receive, pay a test invoice, exercise retries and cross-coin rejection, fund one test airdrop and verify each receipt after a simulated reorg. Reconcile both ledgers and the treasury before selecting the live split.

The fork height and signing-domain identifier are open design decisions. The production wallet, checkout switch and airdrop integration still require implementation. The shared-history selection in this branch is accessible only to the test fixture.
