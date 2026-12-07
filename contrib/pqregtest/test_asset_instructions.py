#!/usr/bin/env python3
"""Tokenize a synthetic Thing and Extra and transfer them on an isolated native ZAP node."""
import argparse
import hashlib
import json
import os
import secrets
import sqlite3
import subprocess
import sys
import tempfile
from contextlib import closing
from pathlib import Path
from uuid import uuid4

from asset_book import read_asset_book
from asset_instruction import parse_instruction
from check_asset_example import inspect_example
from demo import PrivateNode, check
from handoff import ConfirmedBlocks
from pinball_inbox import GRANT_TABLE, verify_asset_operation_for_member
from protocol import COIN, GENESIS


def refused(fn, exc, message):
    try:
        fn()
    except exc as err:
        check(message in str(err), "unexpected refusal: " + str(err))
    else:
        raise RuntimeError("expected refusal: " + message)


def exercise(node, lab, db, args):
    password = secrets.token_hex(24).encode() + b"\n"
    cli = [sys.executable, "-B", str(Path(__file__).with_name("wallet.py")), "--passphrase-stdin",
           "--openssl", args.openssl, "--age", args.age]

    def wallet(*argv):
        p = subprocess.run(cli + list(map(str, argv)), input=password, capture_output=True, timeout=40)
        check(p.returncode == 0, p.stderr.decode())
        return p.stdout.decode().strip()

    keys = [lab / f"wallet-{i}" for i in range(3)]
    owners = [wallet("new", "--key", key) for key in keys]
    short = [wallet("receive", "--key", key, "--format", "pb") for key in keys]
    inbox = lab / "inbox"
    subprocess.run([args.age_keygen, "-o", inbox], check=True, capture_output=True)
    public = lab / "recipient"
    public.write_bytes(subprocess.check_output([args.age_keygen, "-y", inbox]))
    anchors = node.mine_fixture(104, owners[0])

    def coinbase(block):
        return node.rpc("getblock", block, 2)["tx"][0]["txid"]

    rpc_args = ["--datadir", node.data, "--rpcport", node.port, "--vout", 0, "--fee-payus", 50_000]
    postage = coinbase(anchors[0])
    operations, issues = [], {}
    ids = [str(uuid4()), str(uuid4())]

    def inscribe(terms, postage, filename):
        instruction = lab / "instruction.json"
        instruction.write_text(json.dumps(terms))
        envelope = lab / filename
        record = wallet("seal", "--asset-instruction", "--recipient-file", public, "--input", instruction, "--output", envelope)
        cipher = envelope.read_bytes()
        check(terms["asset_id"].encode() not in cipher and terms["recipient"].encode() not in cipher, "plaintext exposed")
        publication = wallet("spend", *rpc_args, "--key", keys[0], "--txid", postage, "--to", owners[0],
                             "--sealed", envelope, "--submit")
        node.mine_fixture(1, owners[0])
        db.execute("INSERT INTO inbox_grants VALUES (?,?,?,?)", (1, publication, 1, record))
        return publication, hashlib.sha256(cipher).hexdigest()

    for seq, (kind, asset_id) in enumerate(zip(("thing", "extra"), ids)):
        previous_block = anchors[seq + 1]
        previous = coinbase(previous_block)
        issues[asset_id] = (previous, 0)
        for turn, action in enumerate(("register", "transfer")):
            terms = {
                "protocol": "PB-ASSET/1", "genesis": GENESIS, "kind": kind, "action": action, "asset_id": asset_id,
                "previous_txid": previous, "previous_vout": 0, "recipient": owners[turn + 1],
                "expires_height": node.rpc("getblockcount") + 10,
            }
            if kind == "extra":
                terms["parent_id"] = ids[0]
            text = json.dumps(terms)
            if not operations:
                invalid_fields = [
                    ("command", "run", "fields"), ("genesis", "00" * 32, "genesis"),
                    ("previous_vout", True, "index"), ("recipient", "https://example.org", "address"),
                    ("action", "withdraw", "action"), ("asset_id", "123", "UUID"),
                ]
                for field, value, reason in invalid_fields:
                    refused(lambda: parse_instruction(json.dumps({**terms, field: value})), ValueError, reason)
                duplicated = '{"action":"register",' + text[1:]
                refused(lambda: parse_instruction(duplicated), ValueError, "Duplicate")
            postage, commitment = inscribe(terms, postage, f"{kind}-{action}.age")
            txid = wallet("spend", *rpc_args, "--key", keys[turn], "--txid", previous, "--to", short[turn + 1],
                          "--asset-handoff", commitment, "--submit")
            block = node.mine_fixture(1, owners[0])[0]
            op = dict(inscription_txid=postage, approved_json=text, previous_block=previous_block,
                      previous_owner=short[turn], txid=txid, block=block)

            def verify(member=1, **changes):
                return verify_asset_operation_for_member(db, member, node=node, identity=inbox, confirmations=1,
                                                         age=args.age, **dict(op, **changes))

            event = verify()
            check(event["instruction"] == terms and event["receipt"]["envelope_sha256"] == commitment, "incorrect event")
            refused(lambda: verify(2), PermissionError, "No grant")
            other_terms = json.dumps(dict(terms, recipient=owners[turn]))
            refused(lambda: verify(approved_json=other_terms), PermissionError, "approval")
            operations.append(op)
            previous, previous_block = txid, block

    def book(ops, grants=issues):
        return read_asset_book(db, 1, node, inbox, ops, grants, confirmations=1, age=args.age)["assets"]

    assets = book(operations)
    check(all(assets[x]["owner"] == owners[2] and assets[x]["state"] == "registered" for x in ids), "current owners")
    check(assets[ids[1]]["parent_id"] == ids[0], "Extra's parent")
    check(book([*operations, operations[-1]]) == assets, "replaying a duplicate changed ownership")
    refused(lambda: book(operations, {}), PermissionError, "issuer outpoint")
    refused(lambda: book(operations[2:]), ValueError, "parent Thing")
    unresolved = book(operations[:1])[ids[0]]
    check(unresolved["state"] == "carrier_unverified" and unresolved["owner"] is None,
          "unindexed spend claimed as current")
    reversed_block = operations[1]["block"]
    node.rpc("invalidateblock", reversed_block)
    refused(lambda: book(operations), ValueError, "active")
    node.rpc("reconsiderblock", reversed_block)
    check(book(operations) == assets, "reorganization recovery")
    previous_block = anchors[3]
    previous = coinbase(previous_block)
    terms = dict(protocol="PB-ASSET/1", genesis=GENESIS, kind="thing", action="register", asset_id=str(uuid4()),
                 previous_txid=previous, previous_vout=0, recipient=owners[1], expires_height=node.rpc("getblockcount") + 1)
    publication, commitment = inscribe(terms, postage, "expired.age")
    check(node.rpc("getblockcount") == terms["expires_height"], "fixture must publish at the deadline")
    txid = wallet("spend", *rpc_args, "--key", keys[0], "--txid", previous, "--to", owners[1],
                  "--asset-handoff", commitment, "--submit")
    late_block = node.mine_fixture(1, owners[0])[0]
    refused(lambda: verify_asset_operation_for_member(
        db, 1, publication, node, inbox, approved_json=json.dumps(terms), previous_block=previous_block,
        previous_owner=owners[0], txid=txid, block=late_block, confirmations=1, age=args.age
    ), ValueError, "outside the confirmed instruction window")

    node.rpc("invalidateblock", late_block)
    alternate = node.mine_fixture(1, owners[2])[0]
    checkpoint = ConfirmedBlocks(node, alternate, 1)
    checkpoint.require(alternate)
    checkpoint.require(previous_block)
    refused(lambda: checkpoint.require(late_block), ValueError, "ancestry")
    node.mine_fixture(2, owners[2])
    check(node.rpc("getblockheader", alternate)["confirmations"] == 3, "expected the current chain to be taller")
    shallow_checkpoint = ConfirmedBlocks(node, alternate, 2)
    refused(lambda: shallow_checkpoint.require(alternate), ValueError, "depth at the observed tip")

    if args.export_example:
        node.mine_fixture(6, owners[2])
        verified = read_asset_book(db, 1, node, inbox, operations, issues, age=args.age)
        check(all(verified["assets"][uid]["owner"] == owners[2] for uid in ids), "final confirmed owners")
        blocks, events = {}, []
        for op in operations:
            event = verify_asset_operation_for_member(db, 1, node=node, identity=inbox, age=args.age, **op)
            published, settled = event["inscription_block"], op["block"]
            for block_hash in (published, settled):
                if block_hash not in blocks:
                    header = node.rpc("getblockheader", block_hash)
                    blocks[block_hash] = {"height": header["height"], "raw_hex": node.rpc("getblock", block_hash, 0)}
            # Only the two synthetic labels come from the approved private terms.
            # Everything else below is public transaction or block data.
            events.append({
                "kind": event["instruction"]["kind"], "action": event["instruction"]["action"],
                "inscription_txid": op["inscription_txid"], "inscription_block": published,
                "handoff_txid": op["txid"], "handoff_block": settled,
                "envelope_sha256": event["receipt"]["envelope_sha256"],
            })
        tip = verified["observed_tip"]
        tip_height = node.rpc("getblockheader", tip)["height"]
        first_height = min(block["height"] for block in blocks.values())
        headers = [node.rpc("getblockheader", node.rpc("getblockhash", height), False)
                   for height in range(first_height, tip_height + 1)]
        example = {"schema": "zap-asset-example/1", "network": "isolated-zapcpu", "genesis": GENESIS,
                   "checkpoint": {"hash": tip, "height": tip_height}, "headers": headers,
                   "minimum_confirmations": 6, "events": events, "blocks": blocks}
        receipts = inspect_example(example)
        for row, op in zip(receipts["events"], operations):
            tx = node.rpc("getrawtransaction", op["txid"], True, op["block"])
            received = row["receiving_output"]
            check(received["payus"] == tx["vout"][0]["value"] * COIN, "decoded receiving value")
            check(received["address"] == json.loads(op["approved_json"])["recipient"], "decoded recipient")
            check(row["commitment_output"]["payus"] == 0 and row["inscription"]["ciphertext_bytes"] > 0,
                  "separate commitment and encrypted instruction")
            previous = row["previous_output"]
            check(previous["txid"] == tx["vin"][0]["txid"] and previous["vout"] == tx["vin"][0]["vout"],
                  "decoded previous output")
            if row["action"] == "register":
                check(previous["payus"] is None and previous["address"] is None and row["fee_payus"] is None,
                      "funding output is outside the export")
            else:
                check(previous["address"] == op["previous_owner"] and row["fee_payus"] == 50_000 and
                      previous["payus"] == received["payus"] + row["fee_payus"], "owner and exact fee accounting")
        with args.export_example.open("x", encoding="utf-8") as out:
            json.dump(example, out, indent=2)
            out.write("\n")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--daemon", required=True, type=Path)
    p.add_argument("--openssl", default="openssl")
    p.add_argument("--age", default="age")
    p.add_argument("--age-keygen", default="age-keygen")
    p.add_argument("--export-example", type=Path, help="Save the verified synthetic events and their public raw blocks to a new JSON file")
    args = p.parse_args()
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="zap-asset-instructions-") as tmp, closing(sqlite3.connect(":memory:")) as db:
        db.execute(GRANT_TABLE)
        lab = Path(tmp)
        node = PrivateNode(str(args.daemon.resolve(strict=True)), lab)
        node.args.append("-txindex=1")
        node.start()
        try:
            exercise(node, lab, db, args)
        finally:
            node.stop()
    print("PASS: encrypted Thing and Extra registration and transfer, grants, approvals, expiry, replay, spentness and fork ancestry")
