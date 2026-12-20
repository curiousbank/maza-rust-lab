# Quantum Pinball · ZAP

<a href="https://maza.cash/"><img src="doc/images/quantum-pinball.webp" width="128" height="128" alt="Quantum Pinball"></a>

**[Explore ZAP](https://maza.cash/#zap-blocks)** · [Check the fork](doc/zap-network.md) · [Play Block Snake](https://maza.cash/#block-snake) · [MAZA256](https://mazacoin.org/) · [ZAQ archive](https://maza.cash/#zaq)

ZAP is a CPU-mined fork of MAZA256. Both chains share the same history through [block 4,510,630](https://maza.cash/api/lookup/maza/4510630). The first independent [ZAP block, 4,510,631](https://maza.cash/api/blocks/zap/4510631), points to that shared block. Each chain now records its own payments and mining rewards.

If you controlled an unspent output worth 12 MAZA at the split, you started with 12 ZAP on the fork. Spending those ZAP leaves your MAZA untouched. A new MAZA payment today adds nothing to the ZAP balance.

## Choose a network

| | Live ZAP | Private CPU lab |
| --- | --- | --- |
| Node selector | `-zap` in the [observed release source](https://github.com/curiousbank/maza-rust-lab/tree/99cb61e668716faa433374c2f3674ca10487459e) | `-zapcpu` |
| History | MAZA256 through the split, then ZAP blocks | Separate genesis and disposable coins |
| ML-DSA-65 address | `pb…` or `zap1z…` | `pbt…` or `zapcpu1z…` |
| Local RPC / Tor v3 peer port | 33443 / 33444 | 31443 / 31444 |

**Keys.** A [Pinball address](doc/pb-address.md) and its standard spelling identify the same output. New ML-DSA outputs use post-quantum signatures. Inherited outputs keep their original spending conditions, including classical keys. Signatures leave transaction data public. Never send someone a wallet backup or seed to check a balance.

On 20 December 2026, the SUN producer and local validator matched the recorded ZAP executable. [Verify the block hashes and build](doc/zap-network.md) or [watch ZAP airdrops](https://313.cash/thumper/coop/zap).

**Source for the running fork** · [`99cb61e668716faa433374c2f3674ca10487459e`](https://github.com/curiousbank/maza-rust-lab/tree/99cb61e668716faa433374c2f3674ca10487459e) ([PR #27](https://github.com/curiousbank/maza-rust-lab/pull/27)). The [network record](doc/zap-network.md) identifies the observed build and explains what you can check independently. Follow that commit for the deployed code. The default branch and the commands below are for development and isolated testing.

**Have a MAZA backup?** [Check inherited ZAP locally](doc/zap-check-maza.md). This experimental Linux tool reads public record names from a backup and checks the original outputs against your own indexed ZAP node. It cannot sign or send. Never upload your wallet.

## Research lab

The lab explores how a Pinball ticket or collectible can change hands. [Follow a test transfer](https://maza.cash/examples/zap-handoff#one-payu) or [read the asset protocol](doc/pinball-assets.md). These examples use a separate test ledger. [Join Pinball](https://313.cash/go) · [Request a remint](https://313.cash/wallet/zap/remints)

### Run a private test

Start with a fresh data directory, disposable coins and `-zapcpu`. Check the genesis hash before testing. It should be `0326cfc6e826b50a4d3012f8d98f5620da13c5badf00966154de43c2339796d8`. The [lab guide](doc/pqregtest.md#build-and-run) walks through building the node, creating a wallet and making a test payment. Keep lab data and keys separate from live funds.

- [Run local validators](doc/cpu.md#run-a-local-farm) or [connect test nodes over Tor v3](doc/pqregtest.md#tor-v3-peering).
- [Write an inscription](doc/pqregtest.md#messages-and-inscriptions) or [encrypt a message for a Pinball inbox](doc/pqregtest.md#pinball-inbox).
- [Check a signed transfer](doc/pinball-assets.md#encrypted-registration-and-transfer) of a Thing or Extra against its encrypted terms.

## Choose a signature profile

The wallet creates a new key and address for the chosen profile. The receiving address commits to the profile required to spend those coins. The key file has a separate passphrase.

| Wallet choice | NIST target category | Public key | Signature | Bytes carried per input¹ |
| --- | ---: | ---: | ---: | ---: |
| ML-DSA-44 · compact | 2 | 1,312 | 2,420 | 3,732 |
| **ML-DSA-65 · balanced (default)** | **3** | **1,952** | **3,309** | **5,261** |
| ML-DSA-87 · highest ML-DSA category | 5 | 2,592 | 4,627 | 7,219 |

¹ Raw witness key plus signature, before encoding overhead. A transaction with several inputs pays this cost for each. ML-DSA-87 costs about 37% more bytes per input than 65. These categories describe the signature algorithm. Transaction digests and key commitments use 256-bit hashes. Tor v3 has a separate Ed25519 service identity. [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) · [Encoding sizes in RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html#appendix-B)

## Where Rust fits

Rust handles the daemon entry point, CPU proof of work, difficulty, rewards, Merkle proofs and parts of transaction parsing and validation. The inherited MAZA Core code handles peer connections, database access, script execution and RPC. The Python terminal wallet signs through OpenSSL. See the [Rust node tests](doc/pqregtest.md#rust-node) and [offline record reader](doc/pqregtest.md#rust-record-reader).

## Project and license

This repository builds on [MAZA Core 0.16.4](https://github.com/MazaCoin/maza/tree/03e8f72746757b603d9855d3130cbffcd5100430), the [quantum reference](https://github.com/curiousbank/maza-post-quantum/releases/tag/quantum-0.16.4-lab.1) and the [Tor and records experiment](https://github.com/curiousbank/maza-post-quantum/releases/tag/pq-lab-v0.2.0). See the [MIT license](COPYING), [contribution guide](CONTRIBUTING.md) and [native test instructions](src/test/README.md).
