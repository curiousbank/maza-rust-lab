# Run a private ZAP test network

These steps use the isolated `-zapcpu` lab. For live ZAP, check the [fork boundary and observed build](zap-network.md). Keep data directories and signing keys separate.

Use a dedicated data directory. The native chain ID is `zapcpu` and the genesis hash is `0326cfc6e826b50a4d3012f8d98f5620da13c5badf00966154de43c2339796d8`. The default mode has no peers. Start the node with `-pqtor` to opt into Tor v3 peering. The examples use loopback cookie RPC and disposable test coins.

## Build and run

Build prerequisites include Rust 1.75 or later, a C/C++ compiler, autoconf, automake, libtool, pkg-config, libevent, OpenSSL development headers and the Boost system, filesystem, thread, chrono and program-options libraries. Use Python 3.9+ and OpenSSL 3.5+ with ML-DSA support for the terminal wallet. The inbox and complete integration test also need the official age and age-keygen executables (tested with [age 1.4.0](https://github.com/FiloSottile/age/releases/tag/v1.4.0)). Public inscription and payment commands work without age. For onion address verification the node needs an OpenSSL build providing SHA3-256. The node links the included [mldsa-native v2.1.0 verifier](https://github.com/pq-code-package/mldsa-native/tree/c9999d77599a9f0f0281ad745ad59a83f177b22c).

```sh
./autogen.sh
mkdir build-pq
(cd build-pq && ../configure --disable-wallet --without-gui --disable-bench --disable-tests --without-miniupnpc --without-zmq --disable-shared)
make -j2 -C build-pq/src mazad maza-cli
python3 contrib/pqregtest/demo.py --daemon build-pq/src/mazad
python3 contrib/pqregtest/test_network.py --daemon build-pq/src/mazad --cli build-pq/src/maza-cli
python3 contrib/pqregtest/test_wallet.py --daemon build-pq/src/mazad
```

The two tests create and clean up their own temporary data. Pass `--openssl /path/to/openssl` if you keep OpenSSL 3.5 alongside an older system version. The embedded upstream wallet stays disabled. The separate terminal wallet holds the signing keys.

### Create, receive and recover

Run from the repository root. Keep the value of `LAB` to reopen this lab later. Choose the **RPC port of your own daemon**. It must be exclusive to that node. The cookie authenticates requests to the loopback service at that port.

```sh
LAB=$(mktemp -d)
mkdir -m 700 "$LAB/node" "$LAB/keys"
build-pq/src/mazad -zapcpu -datadir="$LAB/node" -daemon -txindex=1
rpc() { build-pq/src/maza-cli -zapcpu -datadir="$LAB/node" -rpcwait "$@"; }
wallet() { python3 contrib/pqregtest/wallet.py "$@"; }
A=$(wallet new --key "$LAB/keys/a.pem" --level 65)
B=$(wallet new --key "$LAB/keys/b.pem" --level 87)
```

Run `wallet new --key my-key.pem` at a terminal to see the profile chooser. Type 44, 65 or 87, or press Enter for 65. Use a strong passphrase. Each key file is encrypted with PBES2, AES-256-CBC and PBKDF2-HMAC-SHA256 with 600,000 iterations. Back up the encrypted file and protect its passphrase separately. Restore a copy with mode 0600, run `wallet receive --key /path/to/restored.pem`, and compare the resulting address with the one originally recorded. One file recovers one key. Losing either the file or its passphrase can make its coins unspendable.

Mine a test balance and get a mature output’s transaction ID.

```sh
FIRST=$(rpc generatetoaddress 101 "$A" | python3 -c 'import json,sys; print(json.load(sys.stdin)[0])')
UTXO=$(rpc getblock "$FIRST" 2 | python3 -c 'import json,sys; print(json.load(sys.stdin)["tx"][0]["txid"])')
```

### Pay an exact amount

For a plain payment, choose a confirmed coin-only output and enter the amount in payus. One ZAP is 100,000,000 payus. This example prepares exactly one test ZAP for B and returns the remaining value to A after the explicit fee.

```sh
SIGNED=$(wallet spend --key "$LAB/keys/a.pem" --datadir "$LAB/node" \
  --txid "$UTXO" --vout 0 --to "$B" --amount-payus 100000000 --fee-payus 50000)
rpc decoderawtransaction "$SIGNED"
```

Output 0 is the payment. Output 1 is change to the source key when change is due. If the node's relay policy rejects a small output, choose a suitable input or amount. The wallet keeps the specified payment and fee exact. To submit the reviewed bytes on your private test chain, use `rpc sendrawtransaction "$SIGNED"`. The example below uses the same input, so choose a different one if you submit this payment.

### Messages and inscriptions

Without `--amount-payus`, `spend` sends the **whole selected output minus the explicit fee** to one destination. Messages, inscriptions and asset handoffs keep this behavior and their existing output positions. Omit `--submit` for signed hex you can inspect with `rpc decoderawtransaction`. Include it to submit to the verified local research chain. Public text and file bytes are visible to anyone with the transaction. Use the sealed inbox below for confidential text. Tor protects the transport under its own threat model.

```sh
TX=$(wallet spend --key "$LAB/keys/a.pem" --datadir "$LAB/node" \
  --txid "$UTXO" --vout 0 --to "$B" --fee-payus 50000 \
  --message 'First observation' --submit)
BLOCK=$(rpc generatetoaddress 1 "$A" | python3 -c 'import json,sys; print(json.load(sys.stdin)[0])')
wallet read --datadir "$LAB/node" --txid "$TX" --block "$BLOCK"
```

To inscribe actual bytes, spend the newly received output back to A. The wallet reads back the MIME label and hex bytes as data. It never opens an attachment or executes its contents.

```sh
printf 'sample 001\n' > "$LAB/sample.txt"
INSCRIPTION=$(wallet spend --key "$LAB/keys/b.pem" --datadir "$LAB/node" \
  --txid "$TX" --vout 0 --to "$A" --fee-payus 50000 \
  --inscribe "$LAB/sample.txt" --media-type text/plain --submit)
rpc generatetoaddress 1 "$A"
wallet read --datadir "$LAB/node" --txid "$INSCRIPTION"
```

`read` uses the transaction index or an explicit containing block hash. A payment can carry one record of up to 4,096 UTF-8 message bytes or 4,096 file bytes. Inspect the signed transaction size and choose a fee that covers relay for that size. The native public MAZA relay policy generally permits an 83-byte data-carrier script; the larger format relies on existing research-chain policy. No mainnet policy or consensus change accompanies it.

## Pinball inbox

The sender seals a message **before** signing the payment. Pinball gives senders an authenticated copy of its public recipient file. Only the trusted reading service needs the private inbox identity. A transaction ID locates the output. The record ID is SHA-256 of its entire output script and can be stored as an additional integrity check. Both identifiers are public.

For a disposable lab, create a recipient in the keys directory from the previous example. In a deployment the reading service would generate and retain this identity in its own restricted environment. Give the sender only the public file.

```sh
age-keygen -pq -o "$LAB/keys/inbox.agekey"
age-keygen -y "$LAB/keys/inbox.agekey" > "$LAB/inbox.pub"
printf '%s\n' 'Fixture message for the Pinball inbox' > "$LAB/private.txt"
RECORD=$(wallet seal --recipient-file "$LAB/inbox.pub" --input "$LAB/private.txt" --output "$LAB/note.age")
```

The previous inscription paid A at output zero. Sign the new transaction using that output. Omit `--submit` to review the signed transaction first. Reuse the prepared envelope when submitting. The example sends the remaining test value back to B.

```sh
SEALED_TX=$(wallet spend --key "$LAB/keys/a.pem" --datadir "$LAB/node" \
  --txid "$INSCRIPTION" --vout 0 --to "$B" --fee-payus 50000 --sealed "$LAB/note.age" --submit)
rpc generatetoaddress 1 "$A"
wallet read --datadir "$LAB/node" --txid "$SEALED_TX"
wallet open --datadir "$LAB/node" --txid "$SEALED_TX" --record-id "$RECORD" --identity "$LAB/keys/inbox.agekey"
rpc stop
```

The public reader reports the ciphertext length and record ID. The local `open` tool returns plaintext as JSON only after it has authenticated the envelope on a confirmed transaction. A node with `-txindex=1` can look up a message by transaction ID alone. On a node without the index, also pass `--block` with its containing block hash. The inbox refuses an unconfirmed or disconnected block at the time of lookup. Recheck confirmation depth before using a record for a business decision.

The research [application adapter](../contrib/pqregtest/pinball_inbox.py) demonstrates a database-backed read. Its SQLite example looks up a grant for the signed-in member, transaction ID and output number before touching RPC or opening a key. It verifies the stored record hash against the active chain. The database stores grants and references. The decryption identity belongs to the reading service. Keep its recoverable backup separate from the database. Revoking a grant stops future authorized reads; previously delivered plaintext can be copied.

For a Pinball deployment, supply the member ID from the authenticated session, issue grants only through trusted application code, and keep the operator CLI, RPC, key path and age executable out of public request parameters. Do not log decrypted messages. Incoming envelopes and their contents are untrusted data; receiving one authorizes no commands or payments. The live Pinball application has no integration in this release.

Pinball uses the native age post-quantum recipient, with hybrid ML-KEM-768 and X25519. The application delegates encryption and authentication to age. A chain-specific domain prefix inside the encrypted plaintext prevents opening unrelated age files as Pinball messages. Only one native recipient is accepted for opening. Pin the recipient through a trusted channel. Anyone knowing the public recipient can send to that inbox, and anyone holding the private identity can read copies addressed to it. The transaction still reveals the existence, size, timing and financial metadata of the record. Ciphertext can remain available indefinitely. Compromise of an old identity can expose historical messages even after rotation. [age post-quantum design](https://age-encryption.org/pq-warning)

### Record encoding

There is one zero-value OP_RETURN output with a single minimal data push. All sizes and bounds below are bytes.

| Payload | Encoding |
| --- | --- |
| Public text | `PBQ`, version byte, kind 1, nonblank UTF-8 |
| Public file | `PBQ`, version byte, kind 2, one-byte MIME length, lowercase ASCII MIME (up to 31), then raw bytes |
| Sealed inbox | `PBQ`, version 2, kind 3, then the unarmored native age envelope |

Public records that fit the original 80-byte payload use version 1 byte-for-byte. Larger public records and all sealed records use version 2. The application limits the complete payload to 8,192 bytes including encryption overhead; messages and files each have a 4,096-byte content limit. Use a one-byte direct push through 75, PUSHDATA1 through 255, and PUSHDATA2 with little-endian length above that. Small public records encoded as version 2, truncated data and nonminimal pushes are rejected by the readers. The ML-DSA transaction signature covers the exact record and payment. Peers can reproduce the transaction without learning sealed plaintext.

## Tor v3 peering

Use the offline default for solo work. For a shared lab, have the host configure its own Tor service with a dedicated private directory and these entries. Adapt the directory for the Tor service account.

```text
HiddenServiceDir /var/lib/tor/zapcpu-test/
HiddenServiceVersion 3
HiddenServicePort 31444 127.0.0.1:31444
```

Start the host research node with `-zapcpu -pqtor -datadir=/path/to/host-lab`. Share only the `hostname` from the onion service directory. On the second machine, set `ZAP_TEST_PEER` to the full hostname (56 characters followed by `.onion`), then start the same release.

```sh
build-pq/src/mazad -zapcpu -pqtor -datadir=/path/to/peer-lab \
  -pqsocksport=9050 -pqpeer="${ZAP_TEST_PEER:?Set the test peer onion address}"
build-pq/src/maza-cli -zapcpu -datadir=/path/to/peer-lab getpeerinfo
```

Each node uses its own data directory. The client requires a local Tor SOCKS5 listener. Repeat `-pqpeer` for each permitted **outgoing** peer. The node validates the v3 checksum and passes the onion name directly to SOCKS. DNS seeding, clearnet fallback, automatic onion creation and public socket binding are disabled. Local TCP clients can reach the loopback P2P port. Anyone who learns the onion name can approach the host unless it enables Tor v3 client authorization. An onion service should forward the **P2P** port only. Keep wallet RPC on its own loopback port (default 31443). Tor service identities use Ed25519. Tor conceals the network location under its threat model; signed transactions still expose addresses, amounts and record bytes. [Tor onion service setup](https://community.torproject.org/onion-services/setup/) · [v3 address encoding](https://spec.torproject.org/rend-spec/encoding-onion-addresses.html)

The two-node integration test accepts `--onion`, `--socks-port` and `--origin-p2p-port`. Point a disposable Tor v3 service for virtual port 31444 at that loopback origin port. The test creates both nodes, mines signed payments and reads the records back from the second node. The release was exercised against an isolated Tor network with its own authorities and relays.

## Rust node

ZAP builds require Rust. Run `maza-cli -zapcpu getcpuinfo` using your node’s data directory. The `cpu_rules_backend` field reports `rust`. The daemon keeps the `mazad` executable name for existing services. Cross-compilers must set `ZAP_RUST_TARGET` to the installed target triple matching the C/C++ toolchain.

Rust runs the daemon entry point, the MinotaurX hash graph, proof-of-work target checks, the 24-block Dark Gravity Wave retarget and the MAZA subsidy schedule. For each block, Rust builds the Merkle root from the transaction IDs, and the witness root when applicable. It also constructs inclusion branches and recovers a root from a leaf and its branch. The tree keeps one completed subtree per height. A native callback runs the existing double SHA-256 on each pair of internal-order digests.

Rust encodes and verifies the packed partial Merkle trees served by `gettxoutproof` and `verifytxoutproof`. It reads Script opcodes and pushed data, counts signature operations, recognizes witness programs and enforces absolute and relative transaction lock times. The native address APIs use Rust for Base58 and the Bech32 or Bech32m checksum selected by the witness version. The UTXO and undo serializers use Rust for compressed amounts and script payloads. Curve validation and key expansion still use the existing secp256k1 library.

The Rust transaction reader decodes legacy and witness formats on network, RPC and disk streams. The native adapter reads script bytes into the existing transaction objects. MAZA Core handles transaction serialization, block framing, execution of Script instructions, chain selection, database access, Tor transport and RPC. The command-line client and the daemon still require a C++ toolchain. An existing ZAP data directory retains its blocks and keys. Upgrade one peer at a time and verify both agree on a block before upgrading the other.

Run the arithmetic and disposable native node checks from the repository root.

```sh
python3 contrib/pqregtest/test_rust_rules.py
python3 contrib/pqregtest/test_rust_merkle.py
rustc --edition=2021 --test src/consensus/zap.rs -o build-pq/zap-rules-tests
build-pq/zap-rules-tests
python3 contrib/pqregtest/test_cpu.py --daemon build-pq/src/mazad
```

## Rust record reader

The dependency-free Rust executable reads a single output script copied from a decoded transaction. It prints a tab-separated record kind, the MIME type for a file, and the content bytes as lowercase hex. A Pinball Signal yields its 32-byte envelope digest. [Pinball asset handoffs](pinball-assets.md)

Sealed records yield ciphertext hex. A message stores UTF-8 bytes. Terminals never interpret record contents as control characters. The tool runs offline. It reads the supplied script argument and never opens an RPC connection or a signing key.

From the repository root, using Rust 1.75 or later, create a private build directory to hold the binary.

```sh
RUST_BUILD=$(mktemp -d)
rustc --edition=2021 -D warnings rust/src/main.rs -o "$RUST_BUILD/maza-record"
"$RUST_BUILD/maza-record" 6a0750425101016869
python3 -B rust/test_vectors.py "$RUST_BUILD/maza-record"
```

The example prints `message` and `6869` (the UTF-8 bytes for “hi”). Cargo users can also build via `cargo build --manifest-path rust/Cargo.toml`. The cross-language test compares the published wallet vectors, boundary-length payloads and invalid encodings against the Python implementation.

Every non-genesis coinbase must start with the minimally encoded block height followed by a push of the ASCII chain ID. Mining clients can copy the exact prefix from `getblocktemplate.researchcoinbaseprefix` before appending their extra nonce. This separates the origin of spendable outputs on these two test chains. The ML-DSA wallet also binds signatures to the chain genesis. Other chains do not automatically inherit either rule.

## Consensus and portability

All three profiles use a native witness version 2 output. ML-DSA-65 retains its original 32-byte program `SHA256(raw_public_key)`. The programs for 44 and 87 contain a **decimal** byte 44 or 87 followed by that 32-byte commitment. A tagged 65, every other tag or length, and P2SH-wrapped v2 spends fail validation. Receiving addresses use HRP `zapcpu`, witness version 2 and Bech32m. Witness v0 keeps Bech32. These address changes apply only to the research chain. [BIP 350](https://bips.dev/350/)

The witness contains exactly the raw FIPS 204 signature and raw public key, in that order. The signed message is the 32 raw bytes of the witness-v0/BIP143 signature digest with fixed `SIGHASH_ALL`, the native output script as scriptCode and the actual input amount. Profile 65 uses the chain-specific ASCII context `MAZA/zapcpu/v1/<genesis>`. For 44 and 87 the context is `MAZA/zapcpu/v2/<decimal-profile>/<genesis>`. No trailing NUL or sighash byte is included. The provisional validation charges are 64 sigop-cost units for 44 and 65 and 128 for 87. These budgets need independent measurement on representative hardware. [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) · [BIP 143](https://bips.dev/143/)

For an independent wallet implementation, reproduce every public fixture in [vectors.json](../contrib/pqregtest/vectors.json), verify the signatures with a maintained FIPS 204 library, and compare the resulting address, digest, txid, witness txid and decoded record with the reference node. The keys in the fixtures are public and the outpoints are synthetic. Signatures may differ on re-signing; verification of the supplied bytes should be deterministic. A port to another chain needs its own activation rules, address prefix, genesis-bound signature contexts, fee/resource limits and downgrade tests.

## Porting the lab to another network

Public MAZA still uses its existing signature rules. The experimental chain has easy mining and no economic security. A public deployment needs a coordinated consensus upgrade, independently reviewed signing and recovery software, measured validation budgets, wallet and exchange interoperability, and a migration plan for existing outputs. Installing this fork cannot protect an existing mainnet balance. The tested surface is the headless node and terminal wallet. The prototype has received source review and functional tests, not a comprehensive security audit.
