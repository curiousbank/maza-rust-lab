"""Exercise the funded wallet offline and emit public spend vectors for the native verifier."""
import argparse
from decimal import Decimal
import json
from pathlib import Path
import secrets
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call

from protocol import (GENESIS, ZAP_CHAIN_ID, ZAP_PARENT_GENESIS, ZAP_PARENT_HASH, ZAP_PARENT_HEIGHT,
                      SingleInputSpend, address, destination, h2, pb_address)
from rpc import LocalRPC
from wallet import new_key, public_identity, spend_output
from handoff import verify_handoff
from segwit_addr import encode


class FundedWalletTests(unittest.TestCase):
    def test_witness_v0_for_funded_payments_only(self):
        for length in (20, 32):
            program = bytes(range(length))
            addr = encode("zap", 0, program)
            self.assertEqual(destination(addr, funded=True, allow_witness_v0=True), bytes([0, length]) + program)
            for invalid in (addr, encode("maza", 0, program)):
                with self.assertRaises(ValueError):
                    destination(invalid, funded=True)
            with self.assertRaises(ValueError):
                destination(encode("maza", 0, program), funded=True, allow_witness_v0=True)

    def test_inherited_witness_program_cannot_prove_ownership(self):
        sender = address(bytes(32), funded=True)
        tip = "88" * 32
        for depth in (0, 2):
            output = {"scriptPubKey": {"hex": destination(sender, funded=True).hex()}, "bestblock": tip,
                      "confirmations": depth}
            node = SimpleNamespace(funded=True, rpc=Mock(side_effect=[output, {"hash": tip, "height": ZAP_PARENT_HEIGHT+1}]))
            with self.assertRaisesRegex(ValueError, "after the split"):
                spend_output(SimpleNamespace(txid="11"*32, vout=0, fee_payus=1), node, None, None, 65, None, sender)
        previous = {"txid": "11"*32, "blockhash": tip, "in_active_chain": True, "confirmations": 10}
        node = SimpleNamespace(rpc=Mock(side_effect=[tip, {"hash": tip, "height": ZAP_PARENT_HEIGHT}, previous]))
        with self.assertRaisesRegex(ValueError, "after the ZAP split"):
            verify_handoff(node, txid="22"*32, block="33"*32, previous_txid=previous["txid"], previous_block=tip,
                           previous_owner=sender, previous_vout=0, to=sender, envelope_sha256="44"*32, funded=True)

    def test_handoff_requires_membership_on_reported_tip(self):
        tip, parent, other, txid = (c * 64 for c in "1234")
        tip_header = {"hash": tip, "height": ZAP_PARENT_HEIGHT+2, "previousblockhash": parent}
        observed = {"txid": txid, "blockhash": other, "in_active_chain": True, "confirmations": 2}
        node = SimpleNamespace(rpc=Mock(side_effect=[tip, tip_header, observed,
            {"hash": other, "height": ZAP_PARENT_HEIGHT+1}, {"hash": parent, "height": ZAP_PARENT_HEIGHT+1}]))
        with self.assertRaisesRegex(ValueError, "outside the observed"):
            verify_handoff(node, txid="55"*32, block=tip, previous_txid=txid, previous_block=other,
                           previous_owner="", previous_vout=0, to="", envelope_sha256="44"*32, confirmations=1, funded=True)

    def test_network_specific_destination_and_change(self):
        for program in (bytes(range(32)), bytes([44]) + bytes(32), bytes([87]) + bytes(32)):
            child = address(program, funded=True)
            parent = address(program)
            self.assertEqual(destination(child, funded=True), destination(parent))
            with self.assertRaises(ValueError):
                destination(parent, funded=True)
            with self.assertRaises(ValueError):
                destination(child)
            if len(program) == 32:
                self.assertEqual(destination(pb_address(program, test=False), funded=True), destination(child, funded=True))
                with self.assertRaises(ValueError):
                    destination(pb_address(program), funded=True)

    def test_rpc_requires_identity_and_active_cutoff(self):
        node = LocalRPC(None, 0, funded=True)
        info = dict(chain="zap", chainid=ZAP_CHAIN_ID.hex(), parentheight=ZAP_PARENT_HEIGHT,
                    parenthash=ZAP_PARENT_HASH, blocks=ZAP_PARENT_HEIGHT)
        node.rpc = Mock(side_effect=[info, ZAP_PARENT_GENESIS, ZAP_PARENT_HASH])
        self.assertEqual(node.verify_chain(), info)
        for change in [dict(chain="main"), dict(chainid="00"*32), dict(blocks=ZAP_PARENT_HEIGHT-1),
                       dict(parenthash="00"*32), dict(parentheight=ZAP_PARENT_HEIGHT+1)]:
            node.rpc = Mock(side_effect=[dict(info, **change)])
            with self.assertRaises(ValueError):
                node.verify_chain()
        for genesis, tip in [(GENESIS, ZAP_PARENT_HASH), (ZAP_PARENT_GENESIS, "00"*32)]:
            node.rpc = Mock(side_effect=[info, genesis, tip])
            with self.assertRaises(ValueError):
                node.verify_chain()


def write_vector(executable, target):
    vectors = []
    source = "11" * 32
    receiver = pb_address(bytes([0x41])*32, test=False)
    for level in (44, 65, 87):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "fixture.pem"
            password = secrets.token_hex(32).encode()
            new_key(executable, path, level, password)
            encrypted = path.read_bytes()
            _, pub, sender = public_identity(executable, encrypted, password, funded=True)
            script = destination(sender, funded=True)
            tip = "88" * 32
            node = SimpleNamespace(funded=True, rpc=Mock(side_effect=[
                {"scriptPubKey": {"hex": script.hex()}, "value": Decimal("0.002"), "confirmations": 6, "bestblock": tip},
                {"hash": tip, "height": ZAP_PARENT_HEIGHT+6}]))
            args = SimpleNamespace(vout=1, fee_payus=1000, txid=source, pinball_signal=None,
                                   asset_handoff=None, message=None, inscribe=None, sealed=None,
                                   amount_payus=55000, to=receiver, openssl=executable, submit=False)
            raw = spend_output(args, node, encrypted, password, level, pub, sender)
            assert node.rpc.call_args_list == [call("gettxout", source, 1), call("getblockheader", tip)]
            expected = SingleInputSpend(source, 55000, destination(receiver, funded=True), vout=1,
                                        change=(144000, script), chain_id=ZAP_CHAIN_ID)
            vectors.append(dict(level=level, raw=raw, script=script.hex(), payus=200000,
                                txid=h2(expected.encode())[::-1].hex(), digest=expected.digest(script, 200000).hex()))
    with target.open("x") as output:
        json.dump(vectors, output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--openssl", default="openssl")
    parser.add_argument("--vectors", type=Path)
    args = parser.parse_args()
    if not unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(FundedWalletTests)).wasSuccessful():
        raise SystemExit(1)
    if args.vectors:
        write_vector(args.openssl, args.vectors)
