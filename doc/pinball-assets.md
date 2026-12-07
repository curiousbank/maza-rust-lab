# Pinball Signals and asset handoffs on ZAP

ZAP can record the same 36-byte public commitment as a hybrid Pinball Signal. The experimental wallet can also check a transfer of one registered Thing or Extra between post-quantum ZAP addresses. The native ledger verifies the spend. Pinball supplies the meaning of the asset and the authorized recipient.

## Follow one payu into a quiver

In the ZAP quantity example **one unit in a named economy equals one payu**. A quiver is a member’s address for a parent THING economy. All that member’s EXTRAs under the THING share the quiver. To trace the units, start at the asset's registered transaction and output number. The address alone is ambiguous because it can receive several outputs. Payus have integer values and no individual serial numbers.

Pinball's original MAZA scale uses 100,000 anchor units per coin. A coin has 100,000,000 payus, so one whole legacy anchor maps to 1,000 ZAP units and 100,000 anchors map to 100,000,000 ZAP units. The conversion changes the denomination. It adds no coin value. A unique deed can still have exactly one owner even when an economy has many spendable units. Existing PB-18 assets have a separate 18-decimal application ledger. Preserve amounts below one payu for reconciliation rather than rounding them into chain units.

### Native units and the legacy rate

A newly minted ZAP economy can start directly in whole payus. A 1,000-payu lot can represent 1,000 independently transferable units when the issuer defines one unit as one payu. Pinball binds the funded output to the economy. Splitting it preserves the sum. A payu is the smallest on-chain ZAP amount. A transfer in these finer units takes place entirely on ZAP. It cannot spend or subdivide the original MAZA asset.

For a legacy PB-1 EXTRA, the historical purchase stored the number of THING anchor units per item. The original quiver amount is the item quantity × that rate ÷ 100,000 in MAZA. Its exact equivalent in one-payu units is quantity × that rate × 1,000. For example, two EXTRAs bought at three anchors each correspond to 6,000 payus. A second EXTRA bought at five anchors would send 5,000 payus per item to the same quiver. Match each recorded transaction to its output and trace it through subsequent spends before deciding how many units a member can remint. A shared address balance, current price or historical receipt alone cannot establish this.

The [one-payu receipt](https://maza.cash/examples/zap-handoff#one-payu) comes from a disposable ZAP node. The issuer designated output 0 of the allocation in block 102 as the 1,000-unit lot. Block 103 recorded the following spend.

| Location | Amount in payus | Meaning |
| --- | ---: | --- |
| Input 0 | 1,000 | The holder authorizes spending the original quiver output. |
| Input 1 | 50,000 | A separate fee payer signs with its own test key. |
| Output 0 | 1 | One unit goes to the recipient's quiver. |
| Output 1 | 999 | The other units return to the sender's quiver. |
| Output 2 | 0 | A signed PBS1 fingerprint links the separate encrypted note. |

The 50,000-payu difference is the fixture's miner fee. All 1,000 asset units reached a quiver. The two spendable outputs were checked at six confirmations. The fixture also opened the note with its disposable inbox key. A public reader can follow both outputs and verify the ciphertext fingerprint without that key. Copying the note or fingerprint conveys no units. The sender and fee payer produce the transaction. Miners select transactions for inclusion, build the block and can claim its fees. Other nodes validate the block and the spends.

Recompute the receipt from the [two public test blocks](../contrib/pqregtest/examples/one-payu.json).

```sh
python3 contrib/pqregtest/check_payu_split.py contrib/pqregtest/examples/one-payu.json
```

This is a quantity-transfer fixture on permissive research relay. The original PB-ASSET/1 wallet still requires at least 1,000 payus after fees for a unique Thing or Extra handoff. Ordinary dust and witness relay policies still matter. Broad relay support, authenticated issuance for each economy, classification of ordinary fee inputs, a fork-aware index, and a funded fee sponsor are prerequisites for public one-payu remints. The Qt wallet could show the same public inputs, recipient, change, fee payer and message fingerprint, with a separate action for authorized readers to open the note.

## What goes on the chain

Store the encrypted Signal envelope and its access policy in Pinball. Hash the **exact ciphertext bytes** with SHA-256. The public record contains ASCII `PBS1` followed by the 32 digest bytes, inside one zero-value `OP_RETURN` output. Re-encoding JSON, hashing a hex string or hashing the plaintext gives a different commitment. Anyone with the original ciphertext can verify the digest. Opening the message requires both the ciphertext and an authorized decryption key. Keep independently recoverable copies if future readers will need access.

An inscription is public and can outlive its sender. Leave names, private transaction terms, payment instructions and decryption keys out of the public record. The payment output, history and commitment remain visible.

## One unit of ownership

For the application, a registered asset or lot has one live outpoint, identified by its transaction ID and output index on ZAP. The initial registration must bind its immutable Thing or Extra ID, parent or lot if applicable, ZAP genesis, confirmed outpoint and post-quantum owner address. Pinball must authenticate issuance and verify that the receiving member controls their address. A copied commitment or a coin sent to an address cannot register another instance of an asset.

The first format spends that single outpoint, sends its remaining value after the explicit fee to the approved recipient in output 0 and places the approved commitment in output 1. The node validates the ML-DSA signature across both outputs. A reader starts from its independently registered outpoint and checks the signed transfer against the destination and encrypted terms it expected.

The asset represents one logical unit. ZAP has 100,000,000 spendable payus per coin. Pinball’s existing 100,000 MAZA anchor units per MAZA correspond to 1,000 payus per anchor. This experiment sets a minimum carrier value of 1,000 **ZAP** payus and leaves both denominations intact. The one-input wallet deducts its fee from the carrier, so fund it for the intended number of transfers. A future fee-input format would keep the carrier value constant. Fungible shares, splits, multi-asset swaps and settlement against production MAZA need their own rules.

ZAP’s permissive educational relay can mine a physical one-payu output. With standard-only relay enabled, the inherited classifier rejects the experimental witness-v2 output even above the dust threshold. The generic 330-payu dust calculation for the 32-byte witness program does not guarantee relay. A broader network would need a narrowly scoped policy for the recognized PQ profiles, fees and resource limits before relying on this transport.

## Try it with test coins

Use `spend --asset-handoff SHA256` for a registered carrier. The wallet requires a confirmed input and checks the recipient retains at least 1,000 payus after the fee before signing. Use `spend --pinball-signal SHA256` for an independent message. Its ordinary payment rules allow smaller outputs, so spending a registered carrier through that path can end the asset’s history. Running `spend` produces transaction hex. The existing explicit `--submit` option broadcasts to the selected educational node. Supply the previous output, fee and recipient as for an ordinary wallet spend. `wallet.py read` and the Rust `maza-record` reader both report the envelope digest.

The read-only `verify-handoff` command uses the active ZAP chain and checks both the previous carrier and the signed handoff. Its default depth is six confirmations. It returns the block, new outpoint and the tip observed before and after the reads. These RPC observations can race a reorganization. An ownership index must verify ancestry against its own committed block checkpoint and undo disconnected transfers. It can verify a historical hop after the recipient spends it. Revalidate the chain of hops after a reorganization before displaying current ownership.

```sh
python3 contrib/pqregtest/wallet.py verify-handoff --help
python3 contrib/pqregtest/test_pinball_signal.py --daemon build-pq/src/mazad --openssl /path/to/openssl-3.5
```

The fixture creates disposable keys, two independent asset registrations and two transfers of each. It checks confirmation depth, mismatched instructions and a reorganization, then tests standard-only relay. Pinball production uses MAZA for Signals today. A production bridge would also need authenticated issuance, address ownership, backups for the encrypted envelopes, and an idempotent ownership index with per-block rollback and recovery.

## Encrypted registration and transfer

The research wallet can put the encrypted instructions themselves on ZAP. A Thing is a single asset. An Extra has its own owner and names a parent Thing. Each gets a random UUIDv4 so public transactions need no Pinball account or database identifier.

The `PB-ASSET/1` instruction has two actions, `register` and `transfer`. Both specify the ZAP genesis hash, asset kind and ID, previous transaction ID and output index, recipient's ZAP address and last valid settlement height. An Extra also carries its parent's ID. The parser rejects duplicate and unknown fields. The only behavior an inscription can describe is one of these two operations.

1. The issuing app authenticates the people involved, verifies control of the intended addresses and records the terms it approved. It reserves a distinct confirmed issuance outpoint for each new asset in its own registry. A transfer starts at the asset's latest registered outpoint.
2. Run `wallet.py seal --asset-instruction --recipient-file inbox.pub --input instruction.json --output instruction.age`. The recipient is the public half of the Pinball research inbox. The command prints the inscription record ID. Publish the file with `spend --sealed instruction.age` using a separate postage output. The app grants the appropriate member read access to this confirmed record.
3. Hash the **bytes of instruction.age** with SHA-256. The current owner signs `spend --asset-handoff DIGEST` using the registered outpoint and the recipient from the approved instruction. The inscription must confirm by the settlement block, and settlement must confirm at or before the expiry height. Reading a message or finding a matching digest grants no spending authority.
4. The research inbox adapter checks the member's grant before decrypting. It compares the decrypted instruction with the application's independent approval, verifies the owner-signed spend and its ciphertext commitment, and checks the confirmation window. The default confirmation depth is six.

`read_asset_book` replays these verified events at one block hash. It checks the chain of previous owners, the parent Thing, each block's ancestry and confirmation depth at that hash, and each final carrier's confirmed unspent output. If the node cannot return the carrier, the reader reports `carrier_unverified` and leaves the owner empty. This can happen after a spend without a verified successor or during a reorganization. Repeating the same event changes nothing. A chain reorganization requires a fresh read and the receipts for the new branch.

The reference reader walks block headers back to the oldest supplied anchor and returns the result in memory. For a long-running Pinball integration, persist the asset index and per-block undo records, index verified headers locally and reconcile from the last common ancestor. Keep approvals, grant issuance and decryption identities under the app's control. Replacing or losing an inbox key affects future access to earlier ciphertext; keep protected recovery copies. Public observers can still see the carrier, transaction graph and timing.

The native fixture registers and transfers both a Thing and its Extra. It creates its own temporary wallets, inbox and chain. Supply the experimental ZAP binary, OpenSSL 3.5 or later with ML-DSA, and age 1.4 with its post-quantum identity generator.

```sh
python3 contrib/pqregtest/test_asset_instructions.py --daemon build-pq/src/mazad \
  --openssl /path/to/openssl-3.5 --age /path/to/age --age-keygen /path/to/age-keygen
```

## Inspect eight real blocks from a disposable node

[View the Thing and Extra in the ZAP explorer](https://maza.cash/examples/zap-handoff). In this run the Thing moved in block 108 and its Extra moved in block 112. Each settlement spends the registration's output. These are isolated test-chain heights, so the shared network has different hashes at the same heights.

[Download the raw blocks and header chain](https://maza.cash/examples/zap-handoff.json). Check the downloaded file locally with:

```sh
python3 contrib/pqregtest/check_asset_example.py zap-handoff.json
python3 contrib/pqregtest/check_asset_example.py --receipts zap-handoff.json
```

The checker recomputes the block and transaction IDs, transaction and witness Merkle commitments, header links, ciphertext digests, and previous carrier outpoints at the sample checkpoint. It does not validate proof of work or open the ciphertext. The native fixture above also checks signatures, decrypts approved terms, rebuilds ownership and exercises reorganization handling. To generate a fresh example with new keys and hashes, add `--export-example example.json` to the fixture invocation. Only public raw blocks and headers plus the four synthetic action labels are exported. A live Pinball registry and customer asset transfers are separate integration work.

## Security scope

ZAP’s native witness-v2 wallet profiles use ML-DSA-44, ML-DSA-65 or ML-DSA-87. Legacy output types remain available. Tor v3 authenticates its service identity using Ed25519. Rust handles the node entry point and CPU consensus rules while the MAZA-derived native code still handles storage, transport and script validation. These components have distinct security properties. [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) · [Tor v3 address specification](https://spec.torproject.org/rend-spec/encoding-onion-addresses.html)

## Replicate ciphertext by its signed digest

The existing handoff output contains a 32-byte SHA-256 digest of the encrypted instruction. Given the hex of that output’s script, the Rust reader can derive the raw IPFS content ID entirely offline:

```sh
maza-record cid "$PBS1_SCRIPT_HEX"
```

It encodes CIDv1 with the raw codec and SHA2-256 multihash. It accepts a canonical PBS1 script. The caller is responsible for verifying that the script belongs to the confirmed owner-signed handoff and that the fetched bytes match the digest before decrypting. Encoding a CID alone never authenticates a transaction, records a pin, or guarantees retrieval. Re-encrypting the same instruction produces different ciphertext and a different CID.

In the [public isolated example](https://maza.cash/examples/zap-handoff#extra-transfer), the Extra transfer’s ciphertext is 2,174 bytes. Its signed marker script is 38 bytes, including the 32-byte digest. Its raw CID is `bafkreidaitwk4ayhhosvlin7g5vnusxo3rqazdzzen5zrxn4vchsyzteji`. Across the four events, the ciphertext totaled 8,590 bytes. Two independent offline Kubo repositories produced the same CIDs as the Rust reader. Every envelope was recovered from the second store after removal from the first, and a one-byte change to any envelope failed the digest check.

The current PB-ASSET/1 reader requires a separately confirmed inscription transaction. An optional next version could put only the signed handoff and its existing commitment on chain, then retain the encrypted object on independently operated storage nodes. In this example it would omit four inscription transactions totaling 30,126 serialized bytes, including their signatures. The four ownership transfers and their signatures would still occupy block space. This estimate applies to these fixtures. Existing blocks retain their original size.

Storage nodes need only the ciphertext. Mining nodes need only a **public receiving address** to collect a block reward. The owner's private signing key belongs in a separate encrypted keystore with owner-controlled recovery. Neither role needs a copy of another operator's wallet database. A future off-chain reader should verify multiple replicas before accepting a handoff and explicitly report when an object is unavailable. A digest proves integrity when data is retrieved. Availability over time requires retention and retrieval checks.

[CID specification](https://specs.ipfs.tech/cid/) · [IPFS pinning and persistence](https://docs.ipfs.tech/concepts/persistence/)
