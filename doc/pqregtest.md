# Running the Pinball Protocols MAZA experiment

Use an isolated Linux account or machine for this prototype. The network is named `pqregtest`; its genesis is `6e5c0cd5e370314129f612184fb999b4a2a41e3e6f1c5e5aa3b9a404570cb099`. The examples below use a fresh directory, a loopback RPC cookie and disposable coins. All peers in a shared experiment should use the same research release. The earlier 65-only node rejects spends using the new tagged profiles.

## Build and run

Build prerequisites include a C/C++ compiler, autoconf, automake, libtool, pkg-config, libevent, OpenSSL development headers and the Boost system, filesystem, thread, chrono and program-options libraries. Use Python 3.9+ and OpenSSL 3.5+ with ML-DSA support for the terminal wallet. For onion address verification the node needs an OpenSSL build providing SHA3-256. The node links the included [mldsa-native v2.1.0 verifier](https://github.com/pq-code-package/mldsa-native/tree/c9999d77599a9f0f0281ad745ad59a83f177b22c).

```sh
./autogen.sh
mkdir build-pq
(cd build-pq && ../configure --disable-wallet --without-gui --disable-bench --disable-tests --without-miniupnpc --without-zmq --disable-shared)
make -j2 -C build-pq/src mazad maza-cli
python3 contrib/pqregtest/demo.py --daemon build-pq/src/mazad
python3 contrib/pqregtest/test_wallet.py --daemon build-pq/src/mazad
```

The two tests create and clean up their own temporary data. Pass `--openssl /path/to/openssl` if you keep OpenSSL 3.5 alongside an older system version. The embedded upstream wallet stays disabled. The separate terminal wallet holds the signing keys.

### Create, receive and recover

Run from the repository root. Keep the value of `LAB` to reopen this lab later. Choose the **RPC port of your own daemon**. It must be exclusive to that node. The cookie authenticates requests to the loopback service at that port.

```sh
LAB=$(mktemp -d)
mkdir -m 700 "$LAB/node" "$LAB/keys"
build-pq/src/mazad -pqregtest -datadir="$LAB/node" -daemon -txindex=1
rpc() { build-pq/src/maza-cli -pqregtest -datadir="$LAB/node" -rpcwait "$@"; }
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

### Messages and inscriptions

`spend` sends the **whole selected output minus the explicit fee** to one destination. There is no automatic coin selection or change. Omit `--submit` for signed hex you can inspect with `rpc decoderawtransaction`. Include it to submit to the verified local research chain. Every message and inscription is publicly readable by peers who obtain its transaction. Neither the wallet passphrase nor Tor makes on-chain content secret.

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
rpc stop
```

`read` uses the node’s transaction index or an explicit containing block hash. It returns the records in a specific transaction. This release has no private mailbox, inbox discovery or off-chain file host.

Each record gets one zero-value `OP_RETURN` output with a single minimal push containing at most 80 bytes. Its payload starts with ASCII `PBQ`, version byte `01`, then the kind. Kind `01` carries 1–75 bytes of nonblank UTF-8. Kind `02` carries a one-byte MIME length, the lowercase ASCII MIME type (up to 31 bytes), and the actual file bytes. The file limit is `74 minus MIME length` bytes; `text/plain` leaves 64. Oversize data is refused. No truncation or substitution of a hash occurs. The signature covers the payment, fee through the input/output amounts, and record. Each MAZA has 100,000,000 payus.

## Tor v3 peering

Use the offline default for solo work. For a shared lab, have the host configure its own Tor service with a dedicated private directory and these entries. Adapt the directory for the Tor service account.

```text
HiddenServiceDir /var/lib/tor/maza-pq-lab/
HiddenServiceVersion 3
HiddenServicePort 28444 127.0.0.1:28444
```

Start the host research node with `-pqregtest -pqtor -datadir=/path/to/host-lab`. Share only the `hostname` from the onion service directory. On a second machine, start the same release with the peer’s bare 56-character v3 name and suffix.

```sh
build-pq/src/mazad -pqregtest -pqtor -datadir=/path/to/peer-lab \
  -pqsocksport=9050 -pqpeer=REPLACE_WITH_HOST_V3_NAME.onion
build-pq/src/maza-cli -pqregtest -datadir=/path/to/peer-lab getpeerinfo
```

Each node uses its own data directory. The client requires a local Tor SOCKS5 listener. Repeat `-pqpeer` for each permitted **outgoing** peer. The node validates the v3 checksum and passes the onion name directly to SOCKS. DNS seeding, clearnet fallback, automatic onion creation and public socket binding are disabled. Local TCP clients can reach the loopback P2P port. Anyone who learns the onion name can approach the host unless it enables Tor v3 client authorization. An onion service should forward the **P2P** port only. Keep wallet RPC on its own loopback port (default 28443). Tor service identities use Ed25519. Tor conceals the network location under its threat model; signed transactions still expose addresses, amounts and record bytes. [Tor onion service setup](https://community.torproject.org/onion-services/setup/) · [v3 address encoding](https://spec.torproject.org/rend-spec/encoding-onion-addresses.html)

The two-node integration test accepts `--onion`, `--socks-port` and `--origin-p2p-port`. Point a disposable Tor v3 service for virtual port 28444 at that loopback origin port. The test creates both nodes, mines signed payments and reads the records back from the second node. The release was exercised against an isolated Tor network with its own authorities and relays.

## Rust record reader

The dependency-free Rust executable reads a single output script copied from a decoded transaction. It prints a tab-separated record kind, the MIME type for a file, and the content bytes as lowercase hex. A message stores UTF-8 bytes. Terminals never interpret record contents as control characters. The tool runs offline. It reads the supplied script argument and never opens an RPC connection or a signing key.

From the repository root, using Rust 1.75 or later, create a private build directory to hold the binary.

```sh
RUST_BUILD=$(mktemp -d)
rustc --edition=2021 -D warnings rust/src/main.rs -o "$RUST_BUILD/maza-record"
"$RUST_BUILD/maza-record" 6a0750425101016869
python3 -B rust/test_vectors.py "$RUST_BUILD/maza-record"
```

The example prints `message` and `6869` (the UTF-8 bytes for “hi”). Cargo users can also build via `cargo build --manifest-path rust/Cargo.toml`. The cross-language test compares the published wallet vectors, boundary-length payloads and invalid encodings against the Python implementation. The C++ daemon continues to implement consensus.

## Consensus and portability

All three profiles use a native witness version 2 output. ML-DSA-65 retains its original 32-byte program `SHA256(raw_public_key)`. The programs for 44 and 87 contain a **decimal** byte 44 or 87 followed by that 32-byte commitment. A tagged 65, every other tag or length, and P2SH-wrapped v2 spends fail validation. Receiving addresses use HRP `pqmaza`, witness version 2 and Bech32m. Witness v0 keeps Bech32. These address changes apply only to the research chain. [BIP 350](https://bips.dev/350/)

The witness contains exactly the raw FIPS 204 signature and raw public key, in that order. The signed message is the 32 raw bytes of the witness-v0/BIP143 signature digest with fixed `SIGHASH_ALL`, the native output script as scriptCode and the actual input amount. Profile 65 keeps its original ASCII context `MAZA/pqregtest/v1/<genesis>`. For 44 and 87 the context is `MAZA/pqregtest/v2/<decimal-profile>/<genesis>`. No trailing NUL or sighash byte is included. The provisional validation charges are 64 sigop-cost units for 44 and 65 and 128 for 87. These budgets need independent measurement on representative hardware. [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) · [BIP 143](https://bips.dev/143/)

**Rust work starts at the wire boundary.** For an independent implementation, reproduce every public fixture in [vectors.json](../contrib/pqregtest/vectors.json), verify the signatures with a maintained FIPS 204 library, and compare the resulting address, digest, txid, witness txid and decoded record with the reference node. The keys in the fixtures are public and the outpoints are synthetic. Signatures may differ on re-signing; verification of the supplied bytes should be deterministic. A Rust signer or reader can interoperate with the C++ validator before anyone considers replacing consensus code. A port to another chain needs its own activation rules, address prefix, genesis-bound signature contexts, fee/resource limits and downgrade tests.

## Before a public network could adopt this

Public MAZA still uses its existing signature rules. The experimental chain has easy mining and no economic security. A public deployment needs a coordinated consensus upgrade, independently reviewed signing and recovery software, measured validation budgets, wallet and exchange interoperability, and a migration plan for existing outputs. Installing this fork cannot protect an existing mainnet balance. The tested surface is the headless node and terminal wallet. The prototype has received source review and functional tests, not a comprehensive security audit.
