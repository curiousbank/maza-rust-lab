# MAZA Rust and Tor development lab

**Live explorer** · [maza.cash](https://maza.cash/) · [ZAQ blocks](https://maza.cash/#zaq-blocks) · [ZAP blocks](https://maza.cash/#zap-blocks)

<a href="https://maza.cash/"><img src="doc/images/quantum-pinball.webp" width="128" height="128" alt="Quantum Pinball"></a>

A public development fork. Its Git parent is the [offline MAZA Core 0.16.4 quantum reference](https://github.com/curiousbank/maza-post-quantum/releases/tag/quantum-0.16.4-lab.1). Use that repository for the smallest comparison with upstream. This fork carries forward the [reviewed Tor and records experiment](https://github.com/curiousbank/maza-post-quantum/releases/tag/pq-lab-v0.2.0) and includes its offline Rust inscription reader.

## Running ZAP

The [ZAP CPU branch](https://github.com/curiousbank/maza-rust-lab/tree/experiment/zap-cpu) contains the implementation that runs the research network. Its [Rust source](https://github.com/curiousbank/maza-rust-lab/tree/experiment/zap-cpu/src/consensus) handles proof of work, difficulty, rewards, block and transaction Merkle proofs, Script decoding, transaction lock times, UTXO record encoding and wallet addresses. The node still uses MAZA Core C++ for Script execution, chain selection, database access, RPC and peer networking through Tor v3. [Build the node](https://github.com/curiousbank/maza-rust-lab/blob/experiment/zap-cpu/doc/pqregtest.md#rust-node) · [View ZAP blocks](https://maza.cash/#zap-blocks).

GitHub’s language chart counts the source on this default branch, which preserves the earlier Tor and records experiment.

The ZAP wallet can register a Pinball Thing or Extra on the research chain. A Pinball inbox can decrypt its proposed transfer, and the asset reader can verify the owner's signature and confirmed transaction history. [Try encrypted asset registration and transfer](https://github.com/curiousbank/maza-rust-lab/blob/experiment/zap-cpu/doc/pinball-assets.md#encrypted-registration-and-transfer).

The terminal wallet creates receiving addresses, backs keys with encrypted PKCS#8 files, and signs payments. One payment can carry a public message, a file, or a message encrypted to a Pinball inbox. Each holds up to 4 KiB of original content. The transaction ID locates it after confirmation. Run a single node offline, or connect consenting testers through Tor v3 onion services. **Use disposable coins on the research chain.** Public MAZA still uses its existing consensus rules.

## Choose a signature profile

Choose when creating a key. Its address commits to the required profile. Each new payment can go to an address at any of the three levels. Choosing a new level creates a new key and address. The passphrase encrypting the key file is a separate setting.

| Wallet choice | NIST target category | Public key | Signature | Bytes carried per input¹ |
| --- | ---: | ---: | ---: | ---: |
| ML-DSA-44 · compact | 2 | 1,312 | 2,420 | 3,732 |
| **ML-DSA-65 · balanced (default)** | **3** | **1,952** | **3,309** | **5,261** |
| ML-DSA-87 · highest ML-DSA category | 5 | 2,592 | 4,627 | 7,219 |

¹ Raw witness key plus signature, before encoding overhead. A transaction with several inputs pays this cost for each. ML-DSA-87 costs about 37% more bytes per input than 65. The category describes the signature primitive. Key commitments and transaction digests in this experiment are 256-bit hashes. Tor v3 uses a separate Ed25519 service identity. [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) · [Encoding sizes in RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html#appendix-B)

## Try it

[Build the node and run the wallet](doc/pqregtest.md#build-and-run) · [Send and read an inscription](doc/pqregtest.md#messages-and-inscriptions) · [Seal and look up an inbox message](doc/pqregtest.md#pinball-inbox) · [Connect two nodes over Tor](doc/pqregtest.md#tor-v3-peering)

The C++ node verifies with the vendored, portable mldsa-native library. The Python wallet signs through OpenSSL 3.5 or later. The Rust tool reads a public record or exports a sealed envelope from an output script entirely offline. On the reference code in this default branch the validator is C++. The live ZAP CPU branch uses the Rust daemon linked above. [Build and test the Rust reader](doc/pqregtest.md#rust-record-reader). The node remains derived from [MAZA Core 0.16.4](https://github.com/MazaCoin/maza/tree/03e8f72746757b603d9855d3130cbffcd5100430). [Protocol and Rust porting notes](doc/pqregtest.md#consensus-and-portability) · [Public test vectors](contrib/pqregtest/vectors.json)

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
