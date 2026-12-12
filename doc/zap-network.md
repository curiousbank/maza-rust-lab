# Verify the live ZAP fork

ZAP and MAZA256 share a ledger through height **4,510,630**. An unspent output at that height is part of both histories. After the split each chain accepts its own transactions. A ZAP spend leaves the MAZA256 output alone. A later MAZA256 payment does not create new ZAP. A balance at an inherited address and the same balance shown in a wallet are one holding on ZAP.

| Network | What to check |
| --- | --- |
| [ZAP](https://maza.cash/#zap-blocks) | CPU-mined child chain. The [first ZAP block](https://maza.cash/api/blocks/zap/4510631) points back to the final shared block. |
| [MAZA256](https://mazacoin.org/) | Parent chain. Check [height 4,510,630](https://maza.cash/api/lookup/maza/4510630) or ask an independent MAZA node. |
| [ZAQ](https://maza.cash/#zaq) | Read-only archive of a separate experiment. |
| [`-zapcpu`](cpu.md) | Isolated development chain with its own genesis and disposable coins. |

## Network identity

| Field | Expected value |
| --- | --- |
| ZAP network ID (`chainid`) | `3219f15d1402299a6604242d8543ce057895440cf589c9af14ad83a8b95a3051` |
| Shared genesis | `00000c7c73d8ce604178dae13f0fc6ec0be3275614366d44b1b4b5c6e238c60c` |
| Last shared hash at 4,510,630 | `f046ea16ab61ba9df91393700b482d751de65121ea5909692b3241d4808512be` |
| First child hash at 4,510,631 | `cacc9ef8aac033e321ec25df5137481b7dc6a2f4fcede10eb2caf913e9cdbbef` |

The [source fixes the cutoff](https://github.com/curiousbank/maza-rust-lab/blob/99cb61e668716faa433374c2f3674ca10487459e/src/chainparams.cpp#L472-L495) and the [network ID](https://github.com/curiousbank/maza-rust-lab/blob/99cb61e668716faa433374c2f3674ca10487459e/src/researchnetwork.h#L8). The first child hash records the block that was mined. The current tip changes, so it is excluded from the [machine-readable record](zap-network.json).

## Check the public records

Run these commands from the repository root with Bash, curl and jq. They read two public headers and check both hashes and the link between them. A network error leaves the check inconclusive.

```bash
set -euo pipefail
curl -q -fsS --max-time 20 https://maza.cash/api/lookup/maza/4510630 |
  jq -e --slurpfile ref doc/zap-network.json '
    $ref[0].parent as $p |
    .chain == $p.name and .kind == "block" and
    .block.height == $p.height and .block.hash == $p.hash'
curl -q -fsS --max-time 20 https://maza.cash/api/blocks/zap/4510631 |
  jq -e --slurpfile ref doc/zap-network.json '
    $ref[0] as $r |
    .chain == $r.name and .block.height == ($r.parent.height + 1) and
    .block.height == $r.first_child.height and .block.hash == $r.first_child.hash and
    .block.previous == $r.parent.hash'
```

Both results should be `true`. Both requests use one explorer. For independent verification compare `getblockhash 0` and `getblockhash 4510630` on separate MAZA256 and ZAP nodes. On the ZAP node, compare `getblockhash 4510631` and the [`getblockchaininfo` fields](https://github.com/curiousbank/maza-rust-lab/blob/99cb61e668716faa433374c2f3674ca10487459e/src/rpc/blockchain.cpp#L1284-L1291) `chain` (`zap`), `chainid`, `parentheight` and `parenthash` with the record. A header comparison alone cannot validate all intervening work or the UTXO set.

## Observed build on 12 December 2026

The operator’s deployment record identifies [commit `99cb61e668716faa433374c2f3674ca10487459e`](https://github.com/curiousbank/maza-rust-lab/tree/99cb61e668716faa433374c2f3674ca10487459e) from [PR #27](https://github.com/curiousbank/maza-rust-lab/pull/27). Older snapshots describe an earlier development stage. Use the pinned commit when reading the fork implementation.

| Artifact | Identifier |
| --- | --- |
| Git source tree | `989f83efa001e8d9e65a35b0a7ce6e781bb3d260` |
| Running `mazad` SHA-256, SUN producer and local validator | `ba95bdccad5203227baaad9cfb47053d3776a556c0d9952931c209a52d346d59` |

In a checkout containing the commit, run `git rev-parse 99cb61e668716faa433374c2f3674ca10487459e^{tree}` to compare the tree ID. Compare a copy of the executable with `sha256sum mazad` on Linux or `shasum -a 256 mazad` on macOS. The digest identifies those observed executable bytes. Reproducible compilation, independent binary attestation and the versions running on other peers remain unverified.

## Signature scope

For ML-DSA-65 a [compact Pinball address](pb-address.md) on the live fork starts with `pb`. Its standard `zap1z…` spelling encodes the same output. The `pbt` and `zapcpu1` prefixes belong to the isolated lab. Never share keys, seeds or wallet backups to check a balance.

ZAP supports [ML-DSA signature profiles](https://github.com/curiousbank/maza-rust-lab/blob/99cb61e668716faa433374c2f3674ca10487459e/src/crypto/pqregtest.c) for [participating witness outputs](https://github.com/curiousbank/maza-rust-lab/blob/99cb61e668716faa433374c2f3674ca10487459e/src/script/interpreter.cpp#L1230-L1247). [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) defines these digital signatures. They do not encrypt transaction contents. Inherited outputs retain their original spending conditions, including classical keys. This feature does not upgrade MAZA256, ZAQ, Tor identities or every key in a wallet.
