#!/usr/bin/env python3
"""Mine and check one sponsored, one-payu transfer with separate test quivers on a disposable ZAP node."""
import argparse
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile

from check_payu_split import EXAMPLE_FEE_PAYUS, inspect_split
from demo import PrivateNode, check
from protocol import COIN, GENESIS, destination, h, record_script, signature_context
from sealed import open_message, seal, single_recipient
from wallet import new_key, openssl, public_identity
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut
from test_framework.script import SIGHASH_ALL, SegwitVersion1SignatureHash


class FixtureKey:
    def __init__(self, executable, path):
        self.executable = executable
        self.password = secrets.token_hex(24).encode()
        new_key(executable, path, 65, self.password)
        self.encrypted = path.read_bytes()
        _, self.public, self.address = public_identity(executable, self.encrypted, self.password)
        self.script = destination(self.address)

    def witness(self, tx, index, payus):
        digest = SegwitVersion1SignatureHash(self.script, tx, index, SIGHASH_ALL, payus)
        with tempfile.NamedTemporaryFile() as msg:
            msg.write(digest)
            msg.flush()
            signature = openssl(self.executable, ["pkeyutl", "-sign", "-rawin", "-in", msg.name,
                                "-inkey", "/dev/stdin", "-passin", "{passfd}", "-pkeyopt",
                                "context-string:" + signature_context(65)], self.password, self.encrypted)
        witness = CTxInWitness()
        witness.scriptWitness.stack = [signature, self.public]
        return witness


def mine_transaction(node, inputs, outputs, miner):
    tx = CTransaction()
    tx.nVersion = 2
    tx.vin = [CTxIn(COutPoint(int(txid, 16), vout), nSequence=0xffffffff)
              for txid, vout, _, _ in inputs]
    tx.vout = [CTxOut(payus, script) for payus, script in outputs]
    tx.wit.vtxinwit = [key.witness(tx, i, value) for i, (_, _, key, value) in enumerate(inputs)]
    txid = node.rpc("sendrawtransaction", tx.serialize_with_witness().hex())
    block = node.mine_fixture(1, miner)[0]
    check(node.rpc("getblock", block)["tx"][1:] == [txid], "signed spend missing from block")
    return txid, block


def exercise(node, lab, args):
    owner, buyer, sponsor = [FixtureKey(args.openssl, lab / label) for label in ("owner", "buyer", "sponsor")]
    identity, recipient = lab / "inbox", lab / "inbox.pub"
    subprocess.run([args.age_keygen, "-o", identity], check=True, capture_output=True)
    recipient.write_bytes(subprocess.check_output([args.age_keygen, "-y", identity]))
    plain, envelope = lab / "note", lab / "note.age"
    plain.write_text("Synthetic delivery note for this test quiver.")
    seal(args.age, recipient, plain, envelope)
    cipher = envelope.read_bytes()
    blocks = node.mine_fixture(101, owner.address)
    coinbase = node.rpc("getblock", blocks[0], 2)["tx"][0]
    funds = int(coinbase["vout"][0]["value"] * COIN)
    lot, registration = mine_transaction(node, [(coinbase["txid"], 0, owner, funds)], [
        (1_000, owner.script), (EXAMPLE_FEE_PAYUS, sponsor.script), (funds - 1_000 - 2 * EXAMPLE_FEE_PAYUS, owner.script),
        (0, single_recipient(cipher))], owner.address)
    split, settlement = mine_transaction(node, [(lot, 0, owner, 1_000), (lot, 1, sponsor, EXAMPLE_FEE_PAYUS)], [
        (1, buyer.script), (999, owner.script), (0, record_script("pinball-signal", h(cipher)))], owner.address)
    tip = node.mine_fixture(5, owner.address)[-1]
    for index, (units, key) in enumerate(((1, buyer), (999, owner))):
        utxo = node.rpc("gettxout", split, index)
        check(utxo["value"] * COIN == units and utxo["scriptPubKey"]["hex"] == key.script.hex()
              and utxo["confirmations"] == 6, "wrong confirmed quiver allocation")
    check(all(node.rpc("gettxout", lot, index) is None for index in (0, 1)), "both inputs must be spent")
    check(open_message(args.age, identity, cipher) == plain.read_text(), "test inbox failed to open note")
    captured = {bh: {"height": node.rpc("getblockheader", bh)["height"], "raw_hex": node.rpc("getblock", bh, 0)}
                for bh in (registration, settlement)}
    height = node.rpc("getblockcount")
    headers = [node.rpc("getblockheader", node.rpc("getblockhash", n), False)
               for n in range(captured[registration]["height"], height + 1)]
    data = {"schema": "zap-payu-split-example/1", "network": "isolated-zapcpu", "genesis": GENESIS,
            "lot": {"txid": lot, "vout": 0}, "allocation_block": registration, "transfer_block": settlement,
            "minimum_confirmations": 6, "checkpoint": {"height": height, "hash": tip},
            "headers": headers, "blocks": captured}
    receipt = inspect_split(data)
    check(receipt["sender"] == owner.address and receipt["recipient"] == buyer.address
          and receipt["fee_payer"] == sponsor.address and receipt["fee_payus"] == EXAMPLE_FEE_PAYUS, "receipt identity")
    if args.export:
        with args.export.open("x") as stream:
            json.dump(data, stream, indent=2)
            stream.write("\n")
    print(json.dumps(receipt, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--daemon", type=Path, required=True)
    parser.add_argument("--openssl", default="openssl")
    parser.add_argument("--age", default="age")
    parser.add_argument("--age-keygen", default="age-keygen")
    parser.add_argument("--export", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="zap-one-payu-") as tmp:
        lab = Path(tmp)
        node = PrivateNode(str(args.daemon.resolve(strict=True)), lab)
        node.start()
        try:
            exercise(node, lab, args)
        finally:
            node.stop()
