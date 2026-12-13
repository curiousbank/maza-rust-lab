# Check inherited ZAP on your own computer

Experimental Linux tool for owners of **MAZA Core Berkeley DB backups**. Check the [network and cutoff](zap-network.md) first. The command needs a local, independently verified full ZAP node. You don't need a Pinball account. Keep the file, addresses, results and passwords on your own computer.

At the end of MAZA256 block **4,510,630**, each unspent output also existed on ZAP. There is no separate registration or new issuance. ZAP tracks each output by the original transaction ID and output number. Only a valid spend can consume an output. A public hash or a match in a backup cannot authorize a transfer.

For example, one transaction could have paid the same address twice, with 2 coins in output 0 and 5 coins in output 1. If a confirmed ZAP transaction spends output 1, the original 2 ZAP are still in output 0. The other 5 ZAP now follow the new transaction. Only the matching input is proven spent. The receipt says nothing about who received the new outputs. The MAZA256 accounting is independent after the fork.

## Before you start

- Use a private, trusted machine and a verified source checkout. Build the reader yourself. Don't use an executable someone sent you.
- Use a **separate, clean backup** created by your MAZA wallet's backup command. Keep the original safe. Never point this tool at a live database. The checker refuses the name `wallet.dat`. Never rename the original to get past this check.
- The backup is sensitive even if encrypted. The reader can access its file pages. It requests only record names with a [zero-length Berkeley DB data read](https://docs.oracle.com/cd/E17275_01/html/programmer_reference/am_misc_partial.html). The isolated reader sees the backup and its own executable. It has no network or node credentials. The parent receives public key hashes and transaction IDs through a pipe.
- Use a synchronized unpruned [ZAP fork node](zap-network.md) with a complete transaction index (`-txindex=1`), a recent tip, at least one peer and private cookie authentication. The lab's `-zapcpu` node will be refused. The checker uses the explicitly selected IPv4 loopback port. Only use your own node's trusted port. The local node can see requested transaction IDs.
- This build checks **legacy P2PKH outputs** that match key records and transaction IDs in the supplied history. Watch-only records, script hashes, other script types, missing keys and missing transactions are outside its coverage. An old backup can miss later receipts. A zero match cannot rule out other holdings. Public records can be forged. This tool never checks private keys or establishes signing authority.

## Build and exercise the reader

Use Linux with an ordinary unprivileged account, Python 3.10+, bubblewrap with `--ro-bind-fd` and `--disable-userns`, a compiler, the static OpenSSL crypto library and Berkeley DB 4.8 built as position-independent code. Use the same trusted Berkeley DB installation as your legacy node. Set `BDB_PREFIX` to its prefix. From this repository's root, run the following in a fresh checkout.

```bash
cd contrib/pqregtest
umask 077
export BDB_PREFIX=/usr/local
cc -O2 -Wall -Wextra -Werror -D_FORTIFY_SOURCE=2 -fstack-protector-strong \
  -static-pie -I"$BDB_PREFIX/include" maza_records.c "$BDB_PREFIX/lib/libdb-4.8.a" \
  -lcrypto -lpthread -ldl -o maza-records
FORK_CHECK_NATIVE=1 python3 -EBS -m unittest test_rpc test_fork_check
```

The tests use synthetic backup records and a disposable loopback RPC server. If the sandbox is unavailable or tests fail, stop. Avoid weakening OS restrictions. The reader does not fall back to an unrestricted process.

## Check a private copy

Replace the example data directory and port with your own. The directory contains `zap/.cookie`. Use an owner-only, regular, single-link backup with permissions 0600 or 0400. The reader accepts up to 512 MiB and 100,000 relevant records.

```bash
python3 -EBS wallet.py check-maza \
  --wallet-copy "$HOME/offline/maza-copy.dat" \
  --datadir "$HOME/local-zap" --rpcport 33446
```

Optional ID arguments can appear in shell history and process listings. Use them only on a trusted single-user machine. The default check prints aggregate results without transaction IDs.

- Add `--funding-tx TXID` to check **only** that original MAZA funding transaction, even when its record is missing from the backup. Repeat for more transactions. Use smaller batches if the tip advances during a long scan.
- Add `--receipt TXID` with a confirmed ZAP spend to check its input references against the matching original outputs. A count of zero means this receipt does not prove a spend of a matched output.
- Add `--details` only in a private terminal to show the individual transaction IDs, output numbers, statuses and values in payus. There are 100,000,000 payus per ZAP.

| Field | What you can conclude |
| --- | --- |
| `checked_height`, `tip` | The local node had the same tip at the beginning and end. Compare with an independent source. |
| `matched_unspent_zap` | Matched original outputs still in the UTXO set, excluding pending spends seen by this node. This is a partial view. Change and other later ZAP outputs are outside this total. |
| `pending_spend` | Still on-chain but a pending transaction on this node references it. The mempool can change during the scan. |
| `absent_at_tip` | The original output is absent. It may already have been spent **before** the fork. A missing output alone cannot prove a ZAP payment. |
| `spent_by_receipt` | The confirmed post-fork transaction provided explicitly consumes this exact original output. |
| `lookup` | A partial result means some transaction IDs could not be resolved. Later MAZA transactions can also be absent on ZAP. A successful historical lookup does not certify the index is complete. |
| `later_transactions` | Transactions on ZAP after the cutoff, excluded from the original-output check. |

The check neither signs nor submits transactions. It cannot recover a lost key. Never send a wallet file, hash list, passphrase or private key to a website, support contact or chatbot. A separate reviewed signer would need to verify the ZAP network, inputs, destination, change, fee and replay protection before a human approves a spend.
