# Quantum Pinball · ZAP CPU network

**Explorer and archives** · [maza.cash](https://maza.cash/) · [ZAQ blocks](https://maza.cash/#zaq-blocks) · [ZAP blocks](https://maza.cash/#zap-blocks)

<a href="https://maza.cash/"><img src="doc/images/quantum-pinball.webp" width="128" height="128" alt="Quantum Pinball"></a>

This repository can run a private MAZA-derived research ledger using disposable test coins. The original hosted ZAP CPU network is archived at height 564. Start it with `-zapcpu` and a dedicated data directory. Its genesis is `0326cfc6e826b50a4d3012f8d98f5620da13c5badf00966154de43c2339796d8`. Wallet addresses begin with `zapcpu1`. The default loopback RPC port is 31443, and the optional Tor v3 P2P port is 31444. Supply has no peg or redemption against MAZA. Every block uses MinotaurX CPU proof of work. The target interval is two minutes.

## What we’re building on ZAP

Quantum Pinball is a MAZA-derived CPU chain for Pinball’s THING and EXTRA economies. A transaction carries the units to a holder’s **quiver**. Pinball identifies the asset from its issuance record and the specific transaction output. A separate encrypted inscription can carry terms that the designated Pinball inbox can read.

- **Minted on ZAP.** A new economy can choose one payu as its smallest ownership unit. One ZAP contains 100,000,000 payus. This gives a native asset 1,000 transfer steps in the space of one whole legacy PB-1 anchor. A unique THING or EXTRA can still change hands as a single item.
- **Reminted from MAZA.** A holder’s EXTRAs under the same THING share one quiver. Each purchase records the EXTRA’s rate in parent THING units. At three legacy anchors per EXTRA, two EXTRAs correspond to 0.00006 MAZA in the quiver, or 6,000 payus at the same scale. The MAZA asset keeps its original transfer rules. Sending one of those 6,000 units is possible only on the ZAP representation after issuance. A later catalog price does not change the receipt. Fractional PB-18 records retain their original precision for reconciliation.
- **Verified in the lab.** In [test block 103](https://maza.cash/examples/zap-handoff#one-payu), an owner sent one payu and got 999 back. A separate signer paid the miner. The [encrypted THING and EXTRA examples](https://maza.cash/examples/zap-handoff#thing-transfer) show whole-item ownership transfers.
- **Before public issuance.** The planned shared-history fork uses MAZA256 through block 4,510,630. Work remaining includes checking its unspent outputs, proving each member’s allocation once, and validating relay and fee sponsorship for one-payu transfers. Pinball plans to cover the miner fee so the member pays 0 ZAP for an eligible remint. That fee policy sets no market price for ZAP. Public ZAP-native issuance and spendable remints have not launched.

[Trace the inputs, quivers and encrypted message](doc/pinball-assets.md#follow-one-payu-into-a-quiver) · [Pinball ZAP wallet](https://313.cash/wallet/zap)

**Maza Sovereign Integrations** brings ZAP and ZAQ together under Quantum Pinball (QP). [Fork status and archived block readings](https://maza.cash/) · [Run a node, mine, or open the ↑/↓ farm panel](doc/cpu.md).

A public development fork. Its Git parent is the [offline MAZA Core 0.16.4 quantum reference](https://github.com/curiousbank/maza-post-quantum/releases/tag/quantum-0.16.4-lab.1). Use that repository for the smallest comparison with upstream. This fork carries forward the [reviewed Tor and records experiment](https://github.com/curiousbank/maza-post-quantum/releases/tag/pq-lab-v0.2.0) and runs the ZAP CPU network.

The terminal wallet creates receiving addresses, backs keys with encrypted PKCS#8 files, and signs payments. One payment can carry a public message, a file, or a message encrypted to a Pinball inbox. Each holds up to 4 KiB of original content. The transaction ID locates it after confirmation. Run a single node offline, or connect consenting testers through Tor v3 onion services. **Use disposable coins on the research chain.** Public MAZA still uses its existing consensus rules.

## Run a private test

Use `-zapcpu` and a fresh data directory for the isolated ledger. Two testers can start their own Tor v3 onion peers and exchange their public peer addresses. The retired public research peer is no longer a bootstrap for a funded fork. [Setup and wallet commands](doc/pqregtest.md).

## Choose a signature profile

Choose when creating a key. Its address commits to the required profile. Each new payment can go to an address at any of the three levels. Choosing a new level creates a new key and address. The passphrase encrypting the key file is a separate setting.

| Wallet choice | NIST target category | Public key | Signature | Bytes carried per input¹ |
| --- | ---: | ---: | ---: | ---: |
| ML-DSA-44 · compact | 2 | 1,312 | 2,420 | 3,732 |
| **ML-DSA-65 · balanced (default)** | **3** | **1,952** | **3,309** | **5,261** |
| ML-DSA-87 · highest ML-DSA category | 5 | 2,592 | 4,627 | 7,219 |

¹ Raw witness key plus signature, before encoding overhead. A transaction with several inputs pays this cost for each. ML-DSA-87 costs about 37% more bytes per input than 65. The category describes the signature primitive. Key commitments and transaction digests in this experiment are 256-bit hashes. Tor v3 uses a separate Ed25519 service identity. [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) · [Encoding sizes in RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html#appendix-B)

## Try it

[Build the node and run the wallet](doc/pqregtest.md#build-and-run) · [Send and read an inscription](doc/pqregtest.md#messages-and-inscriptions) · [Seal and look up an inbox message](doc/pqregtest.md#pinball-inbox) · [Connect two nodes over Tor](doc/pqregtest.md#tor-v3-peering) · [Pinball Signals and asset handoffs](doc/pinball-assets.md)

On the research chain, a Pinball app can register a Thing or an Extra and follow its ownership through signed transfers. It can decrypt the proposed terms using an authorized inbox and check them against the confirmed spend. [Try encrypted asset registration and transfer](doc/pinball-assets.md#encrypted-registration-and-transfer)

The default branch contains the active ZAP implementation. GitHub’s language chart measures source bytes across the repository, including the inherited native code.

The ZAP daemon starts in Rust. Rust validates CPU proof of work, calculates difficulty and block rewards, and builds the transaction and witness Merkle trees used to check blocks. Rust also reads transaction data from peers and disk, builds light-client transaction proofs, decodes Script instructions, checks signature and public-key encodings, assembles witness signature preimages, counts signature operations, checks transaction lock times, encodes and decodes wallet addresses, and encodes amounts and scripts for the UTXO database. MAZA Core still handles Tor peers, database access, script execution and the wallet and explorer RPCs. The existing hash and ML-DSA implementations supply the cryptographic primitives. The Python wallet signs through OpenSSL. An offline Rust reader decodes public inscription records and exports sealed envelopes. [Build and verify the Rust node](doc/pqregtest.md#rust-node) · [Run the record reader](doc/pqregtest.md#rust-record-reader) · [MAZA Core 0.16.4 baseline](https://github.com/MazaCoin/maza/tree/03e8f72746757b603d9855d3130cbffcd5100430)

## Upstream project notes

We are reorganizing this code so that it:
1) is directly forked from it's bitcoin source
2) produces proper gitian-builds
3) moves all significant deviations from bitcoin out of the main code so differences betwee MAZA and BTC are clear
4) provides a proper testnet environment


Maza Core integration/staging tree
=====================================

What is MAZA?
----------------------

MAZA Core is the full node software that makes up the backbone of the MAZA network.

License
-------

MAZA Core is released under the terms of the MIT license. See [COPYING](COPYING) for more
information or see https://opensource.org/licenses/MIT.

Development Process
-------------------

The `master` branch is regularly built and tested, but is not guaranteed to be
completely stable. [Tags](https://github.com/mazacoin/maza/tags) are created
regularly to indicate new official, stable release versions of MAZA Core.

The contribution workflow is described in [CONTRIBUTING.md](CONTRIBUTING.md).

The developer [mailing list](https://groups.google.com/forum/#!forum/maza-dev)
should be used to discuss complicated or controversial changes before working
on a patch set.

Developer IRC can be found on Freenode at #maza-dev.

Testing
-------

Testing and code review is the bottleneck for development; we get more pull
requests than we can review and test on short notice. Please be patient and help out by testing
other people's pull requests, and remember this is a security-critical project where any mistake might cost people
lots of money.

### Automated Testing

Developers are strongly encouraged to write [unit tests](src/test/README.md) for new code, and to
submit new unit tests for old code. Unit tests can be compiled and run
(assuming they weren't disabled in configure) with: `make check`. Further details on running
and extending unit tests can be found in [/src/test/README.md](/src/test/README.md).

There are also [regression and integration tests](/test), written
in Python, that are run automatically on the build server.
These tests can be run (if the [test dependencies](/test) are installed) with: `test/functional/test_runner.py`

The Travis CI system makes sure that every pull request is built for Windows, Linux, and OS X, and that unit/sanity tests are run automatically.

### Manual Quality Assurance (QA) Testing

Changes should be tested by somebody other than the developer who wrote the
code. This is especially important for large or high-risk changes. It is useful
to add a test plan to the pull request description if testing the changes is
not straightforward.

Translations
------------

Any translation corrections or expansions are welcomed as GitHub pull requests.
