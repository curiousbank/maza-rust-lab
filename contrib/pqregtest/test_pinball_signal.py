#!/usr/bin/env python3
"""Exercise PBS1 handoffs and dust policy with disposable ZAP coins, keys and blocks."""
import argparse
import hashlib
import json
import os
import secrets
import subprocess
import sys
import tempfile
from pathlib import Path

from demo import PrivateNode, check
from protocol import COIN, SingleInputSpend, destination, h, sized, u64
from rpc import RpcError
from segwit_addr import encode


def exercise(binary, openssl, lab):
    key_password = secrets.token_hex(24).encode() + b"\n"
    executable = [sys.executable, "-B", str(Path(__file__).with_name("wallet.py")),
                  "--openssl", openssl, "--passphrase-stdin"]

    def wallet(*args, refusal=None):
        result = subprocess.run(executable + list(map(str, args)), input=key_password,
                                capture_output=True, timeout=30)
        if refusal:
            check(result.returncode != 0 and not result.stdout and refusal in result.stderr.decode(), refusal)
        else:
            check(result.returncode == 0, result.stderr.decode())
            return result.stdout.decode().strip()

    keys = [lab / name for name in ("issuer.pem", "buyer.pem", "recipient.pem")]
    owners = [wallet("new", "--key", key) for key in keys]
    node = PrivateNode(str(binary), lab)
    node.start()
    try:
        check(node.rpc("getcpuinfo")["cpu_rules_backend"] == "rust", "expected ZAP Rust")
        simple = b"\x51"
        mining_script = b"\0\x20" + h(simple)
        miner = encode("zapcpu", 0, h(simple))
        blocks = node.mine_fixture(105, miner)

        def funding_raw(block, amount, pay_script):
            cb = node.rpc("getblock", block, 2)["tx"][0]
            value = int(cb["vout"][0]["value"] * COIN)
            funding = SingleInputSpend(cb["txid"], amount, pay_script)
            # Return the remainder of the synthetic miner's output with a normal fee.
            funding.outputs += u64(value - amount - 50_000) + sized(mining_script)
            funding.output_count += 1
            return funding.encode([simple]).hex()

        tiny = node.rpc("sendrawtransaction", funding_raw(blocks[0], 1, destination(owners[0])))
        funds = [node.rpc("sendrawtransaction", funding_raw(block, 250_000, destination(owners[0])))
                 for block in blocks[1:3]]
        rpc_args = ["--datadir", node.data, "--rpcport", node.port]
        boundary = ["spend", *rpc_args, "--txid", funds[0], "--vout", 0, "--to", owners[1],
                    "--key", keys[0], "--asset-handoff", "00"*32, "--fee-payus"]
        wallet(*boundary, 249_000, refusal="confirmed carrier")
        funding_block = node.mine_fixture(1, miner)[0]
        check(node.rpc("gettxout", tiny, 0)["value"] * COIN == 1, "one-payu research funding")
        wallet(*boundary, 249_001, "--submit", refusal="1,000 payus after the fee")
        check(node.rpc("gettxout", funds[0], 0) is not None, "refused handoff consumed its carrier")
        signed = wallet(*boundary, 249_000)
        check(node.rpc("decoderawtransaction", signed)["vout"][0]["value"] * COIN == 1_000, "minimum carrier")
        generic = ["--pinball-signal" if arg == "--asset-handoff" else arg for arg in boundary]
        signed = wallet(*generic, 249_001)
        check(node.rpc("decoderawtransaction", signed)["vout"][0]["value"] * COIN == 999, "standalone signal")
        confirmed_hops = []
        for asset, initial in zip(("thing-demo", "extra-demo"), funds):
            carrier, confirmed = initial, funding_block
            for ix in range(2):
                # The exact envelope bytes are opaque to the ledger. These stand in for application ciphertext.
                envelope = f"opaque fixture {asset} transfer {ix}".encode()
                digest = hashlib.sha256(envelope).hexdigest()
                pay = ["spend", *rpc_args, "--txid", carrier, "--vout", 0, "--fee-payus", 50_000,
                       "--key", keys[ix], "--to", owners[ix+1], "--asset-handoff", digest]
                txid = wallet(*pay, "--submit")
                block = node.mine_fixture(1, miner)[0]
                expected = {"kind":"pinball-signal", "vout":1, "envelope_sha256":digest}
                row = json.loads(wallet("read", *rpc_args, "--txid", txid, "--block", block))
                check(row == [expected], "commitment did not round-trip")
                decoded = node.rpc("getrawtransaction", txid, True, block)
                check(decoded["vout"][1]["scriptPubKey"]["hex"] == "6a2450425331" + digest, "Pinball wire bytes")
                args = ["verify-handoff", *rpc_args, "--txid", txid, "--block", block, "--previous-txid", carrier,
                        "--previous-block", confirmed, "--previous-vout", 0, "--previous-owner", owners[ix],
                        "--to", owners[ix+1], "--envelope-sha256", digest]
                wallet(*args, refusal="confirmed on the active")
                shallow = [*args, "--confirmations", 1]
                if ix == 0:
                    registered = shallow.copy()
                    registered[registered.index("--previous-txid")+1] = next(tx for tx in funds if tx != initial)
                    wallet(*registered, refusal="exactly the registered outpoint")
                    registered[registered.index("--previous-txid")+1] = tiny
                    wallet(*registered, refusal="registered PQ carrier")
                doc = json.loads(wallet(*shallow))
                check(doc["txid"] == txid and doc["vout"] == 0 and doc["observed_tip"] == block, "confirmed outpoint")
                for field, value, reason in (("--previous-owner", owners[ix+1], "registered PQ carrier"),
                                             ("--to", owners[ix], "recipient PQ carrier"),
                                             ("--envelope-sha256", "00"*32, "approved Pinball Signal")):
                    other = shallow.copy()
                    other[other.index(field)+1] = value
                    wallet(*other, refusal=reason)
                check(node.rpc("gettxout", carrier, 0) is None, "old carrier still unspent")
                confirmed_hops.append(args)
                carrier, confirmed = txid, block

        node.mine_fixture(5, miner)
        for args in confirmed_hops:
            wallet(*args)
        node.rpc("invalidateblock", confirmed)
        wallet(*confirmed_hops[-1], "--confirmations", 1, refusal="confirmed on the active")
        node.rpc("reconsiderblock", confirmed)
        for args in confirmed_hops:
            wallet(*args)

        # Switch the disposable node to standard-only relay. Test independent mature inputs.
        node.stop()
        node.args.append("-acceptnonstdtxn=0")
        node.start()
        for block, amount, script, reason in ((blocks[3], 1, mining_script, "dust"),
                                               (blocks[4], 1, destination(owners[0]), "scriptpubkey"),
                                               (blocks[4], 250_000, destination(owners[0]), "scriptpubkey")):
            try:
                node.rpc("sendrawtransaction", funding_raw(block, amount, script))
            except RpcError as error:
                check(reason in error.args[1], "unexpected strict relay policy response: " + str(error))
            else:
                raise RuntimeError("strict relay accepted " + reason)
    finally:
        node.stop()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--daemon", required=True, type=Path)
    parser.add_argument("--openssl", default="openssl")
    cli = parser.parse_args()
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="zap-signal-fixture-") as tmp:
        exercise(cli.daemon.resolve(strict=True), cli.openssl, Path(tmp))
    print("PASS: four signed PBS1 handoffs across two independently registered fixture assets, confirmation depth, mismatched instructions, orphan and recovery, one-payu funding and strict relay policy")
