# Pinball Signals and asset handoffs on ZAP

ZAP can record the same 36-byte public commitment as a hybrid Pinball Signal. The experimental wallet can also check a transfer of one registered Thing or Extra between post-quantum ZAP addresses. The native ledger verifies the spend. Pinball supplies the meaning of the asset and the authorized recipient.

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

## Security scope

ZAP’s native witness-v2 wallet profiles use ML-DSA-44, ML-DSA-65 or ML-DSA-87. Legacy output types remain available. Tor v3 authenticates its service identity using Ed25519. Rust handles the node entry point and CPU consensus rules while the MAZA-derived native code still handles storage, transport and script validation. These components have distinct security properties. [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) · [Tor v3 address specification](https://spec.torproject.org/rend-spec/encoding-onion-addresses.html)
