# Pinball receiving addresses

A funded Quantum Pinball address starts with `pb` and has 60 characters. Any decimal digit can come next. The private CPU research chain uses `pbt` and has 61 characters. The same ML-DSA-65 key always produces the same address.

The Pinball and standard spellings point to the same witness-v2 output. External wallets that expect Bech32m can use `zap1z…` on the funded chain or `zapcpu1z…` in the private lab. ML-DSA-44 and ML-DSA-87 profiles keep their tagged standard addresses.

## Encoding

1. Hash the 1,952 raw public key bytes with SHA-256. Divide the first digest byte by ten, retaining both the quotient and remainder.
2. Form the five-bit words `[2, remainder, quotient]`. Append the remaining 31 digest bytes converted to five-bit words in big-endian bit order, with two zero padding bits at the end.
3. Calculate the six Bech32m checksum words with HRP `pb-zap` for funded addresses or `pb-zapcpu` for private research.
4. Write the lowercase display prefix, the remainder as one ASCII decimal digit, then the quotient, converted payload and checksum using the Bech32 alphabet.

A decoder checks the exact length, lowercase spelling, checksum and padding, and rejects first-byte values above 255. It reconstructs the first byte as `10 × quotient + remainder`. The locking script is `OP_2 PUSH32 <original 32-byte digest>`. The encoding preserves all 256 digest bits. The final six characters detect transcription errors. [Bech32m checksum specification](https://bips.dev/350/)

## Example

The synthetic program below contains the sequential bytes from `00` through `1f` and has no associated spending key.

| Network | Pinball spelling |
| --- | --- |
| Funded | `pb0qqypqxpq9qcrsszg2pvxq6rs0zqg3yyc5z5tpwxqergd3c8g7ruvz9j2x` |
| Private CPU lab | `pbt0qqypqxpq9qcrsszg2pvxq6rs0zqg3yyc5z5tpwxqergd3c8g7rurmjvej` |

On a private CPU node, `validateaddress` returns both spellings and the locking script. The wallet displays the compact form in an interactive terminal for profile 65. Scripts keep the standard spelling by default. Select either explicitly with `wallet.py receive --format pb` or `--format standard` and the usual key options.
