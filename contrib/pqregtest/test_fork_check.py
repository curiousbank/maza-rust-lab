"""No real wallets, keys, external requests or transaction submissions."""
import hashlib
import http.server
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from decimal import Decimal
from unittest.mock import patch

import fork_check as fc
from rpc import LocalRPC, RpcError


HERE = Path(__file__).resolve().parent
FUNDING = bytes(range(32))[::-1].hex()
PARENT_TX = "2" * 64
SPEND = "3" * 64
TIP = "4" * 64
H = fc.CUTOFF + 2
COOKIE = b"__cookie__:" + b"b" * 64


def hash160(public):
    return hashlib.new("ripemd160", hashlib.sha256(public).digest()).hexdigest()


KEY = hash160(b"\x02" + bytes(32))
SCRIPT = "76a914" + KEY + "88ac"


class Node(fc.ForkRPC):
    def __init__(self):
        self.hashes = {0: fc.GENESIS, fc.CUTOFF: fc.PARENT, fc.CUTOFF + 1: fc.CHILD, H: TIP}
        self.info = dict(chain="zap", chainid=fc.CHAIN_ID, parentheight=fc.CUTOFF, parenthash=fc.PARENT,
                         blocks=H, headers=H, initialblockdownload=False, bestblockhash=TIP, pruned=False)
        self.peers = 2
        self.clock = int(time.time())
        self.pending = set()
        self.used = set()
        self.calls = []
        self.coin = {}
        self.txs = {}
        for txid in (FUNDING, PARENT_TX):
            self.txs[txid] = dict(txid=txid, blockhash=fc.PARENT, confirmations=3, vout=[
                dict(n=0, value=2, scriptPubKey=dict(hex=SCRIPT)),
                dict(n=1, value=5, scriptPubKey=dict(hex=SCRIPT)),
                dict(n=2, value=100, scriptPubKey=dict(hex="76a914" + "a" * 40 + "88ac")),
                dict(n=3, value=50, scriptPubKey=dict(hex="6a00"))])
        self.txs[SPEND] = dict(txid=SPEND, blockhash=fc.CHILD, confirmations=2,
                               vin=[dict(txid=FUNDING, vout=1)])

    def rpc(self, method, *args):
        self.calls.append(method)
        if method == "getblockchaininfo":
            return self.info
        if method == "getconnectioncount":
            return self.peers
        if method == "getblockhash":
            return self.hashes[args[0]]
        if method == "getblockheader":
            h = next(k for k, v in self.hashes.items() if args[0] == v)
            return dict(height=h, hash=args[0], confirmations=H - h + 1, time=self.clock)
        if method == "getblock" and args == (fc.PARENT, 1):
            return dict(tx=[PARENT_TX])
        if method == "getrawtransaction" and args[1] is True:
            if args[0] not in self.txs:
                raise RpcError(-5, "unavailable")
            return self.txs[args[0]]
        if method == "gettxout":
            tx, index, mempool = args
            if index in self.used or (mempool and index in self.pending):
                return None
            out = self.txs[tx]["vout"][index]
            return dict(dict(value=out["value"], scriptPubKey=out["scriptPubKey"],
                             bestblock=TIP, confirmations=3), **self.coin)
        raise AssertionError("Unexpected method")


class CheckTests(unittest.TestCase):
    def setUp(self):
        self.node = Node()

    def scan(self, **kw):
        return fc.scan(self.node, {KEY}, {FUNDING}, **kw)

    def test_two_outputs_same_key_have_separate_identities(self):
        view = self.scan(details=True)
        self.assertEqual(view["matched_unspent_zap"], "7.00000000")
        self.assertEqual(view["counts"], {"unspent": 2})
        self.assertEqual([(r["txid"], r["vout"]) for r in view["outputs"]], [(FUNDING, 0), (FUNDING, 1)])
        self.assertNotIn("outputs", self.scan())
        self.assertNotIn(FUNDING, json.dumps(self.scan()))

    def test_precision(self):
        self.node.txs[FUNDING]["vout"][0]["value"] = Decimal("0.00000001")
        self.assertEqual(self.scan()["matched_unspent_zap"], "5.00000001")
        for bad in [True, -1, 0.1, Decimal("1e-9"), Decimal("0e-10000000"), 1 << 62]:
            with self.subTest(bad=bad), self.assertRaises(fc.CheckError):
                fc.payus(bad)

    def test_receipt_proves_only_one_spent_outpoint(self):
        self.node.used.add(1)
        self.assertEqual(self.scan()["counts"], {"unspent": 1, "absent_at_tip": 1})
        result = self.scan(receipt=SPEND)
        self.assertEqual(result["receipt_matched_inputs"], 1)
        self.assertEqual(result["counts"], {"unspent": 1, "spent_by_receipt": 1})
        self.assertEqual(result["matched_unspent_zap"], "2.00000000")

    def test_unrelated_receipt_is_not_proof(self):
        self.node.used.add(1)
        self.node.txs[SPEND]["vin"][0]["txid"] = "5" * 64
        self.assertEqual(self.scan(receipt=SPEND)["receipt_matched_inputs"], 0)

    def test_contradiction_or_pre_fork_receipt_rejected(self):
        for block, conf in [(fc.CHILD, 2), (fc.PARENT, 3), (fc.CHILD, 0)]:
            self.node.txs[SPEND].update(blockhash=block, confirmations=conf)
            with self.subTest(conf=conf), self.assertRaises(fc.CheckError):
                self.scan(receipt=SPEND)

    def test_pending_spend_separated(self):
        self.node.pending.add(0)
        result = self.scan()
        self.assertEqual(result["pending_spend_payus"], 2 * fc.COIN)
        self.assertEqual(result["matched_unspent_zap"], "5.00000000")
        self.assertEqual(result["counts"]["pending_spend"], 1)

    def test_unresolved_and_later_history(self):
        result = fc.scan(self.node, {KEY}, {FUNDING, SPEND, "8"*64})
        self.assertEqual(result["lookup"], "partial")
        self.assertEqual(result["counts"], dict(unresolved_transactions=1, later_transactions=1, unspent=2))
        with self.assertRaises(fc.CheckError):
            fc.scan(self.node, {KEY}, set())
        del self.node.txs[PARENT_TX]
        with self.assertRaises(RpcError):
            self.scan()

    def test_wrong_fork_and_incomplete_node_refused(self):
        for k, v in [("chain", "zapcpu"), ("chain", "main"), ("parentheight", H), ("chainid", "f"*64),
                     ("parenthash", TIP), ("headers", H+1), ("initialblockdownload", True), ("pruned", True)]:
            with self.subTest(k=k), patch.dict(self.node.info, {k: v}), self.assertRaises(fc.CheckError):
                self.scan()
        for h in (0, fc.CUTOFF, fc.CUTOFF+1):
            with patch.dict(self.node.hashes, {h: TIP}), self.assertRaises(fc.CheckError):
                self.scan()
        for attr, v in [("peers", 0), ("clock", 0), ("clock", int(time.time()) + 10000)]:
            with patch.object(self.node, attr, v), self.assertRaises(fc.CheckError):
                self.scan()

    def test_stale_or_mismatched_chain_reads(self):
        for k, value in [("value", 7), ("scriptPubKey", {"hex": "51"}), ("confirmations", 0), ("bestblock", fc.PARENT)]:
            with patch.dict(self.node.coin, {k: value}), self.assertRaises(fc.CheckError):
                self.scan()
        with patch.object(self.node, "verify_chain", side_effect=[(H, TIP), (H + 1, "a"*64)]), \
                self.assertRaises(fc.CheckError):
            self.scan()

    def test_deny_writes_before_credentials(self):
        with patch.object(LocalRPC, "rpc") as call:
            for method in ("sendrawtransaction", "importwallet", "dumpprivkey", "stop", "walletpassphrase"):
                with self.assertRaises(fc.CheckError):
                    fc.ForkRPC(None, 1).rpc(method)
            call.assert_not_called()

    def test_exact_anchors_match_repository(self):
        ref = json.loads((HERE.parents[1]/"doc/zap-network.json").read_text())
        self.assertEqual([fc.CHAIN_ID, fc.GENESIS, fc.CUTOFF, fc.PARENT, fc.CHILD],
                         [ref["chainid"], ref["genesis"], ref["parent"]["height"], ref["parent"]["hash"],
                          ref["first_child"]["hash"]])

    def test_reader_validation(self):
        for bad in (b"", b"X" + bytes(20), b"K123", b"T"+bytes(32), b"K"+bytes(20)+b"T"):
            with self.assertRaises(fc.CheckError):
                fc.records(bad)
        self.assertEqual(fc.records((b"K"+bytes(20))*2)[0], {"0"*40})

    def test_private_files_only(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)/"copy"
            p.write_bytes(b"fixture")
            p.chmod(0o644)
            with self.assertRaises(fc.CheckError):
                fc.read_backup(p)
            p.chmod(0o600)
            link = p.with_name("symlink")
            link.symlink_to(p)
            with self.assertRaises(OSError):
                fc.read_backup(link)
            os.link(p, p.with_name("db"))
            with self.assertRaises(fc.CheckError):
                fc.read_backup(p)
            with self.assertRaises(fc.CheckError):
                fc.read_backup(p.with_name("wallet.dat"))

    def test_never_falls_back_to_private_reads(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            d = root/"zapcpu"
            d.mkdir()
            (d/".cookie").write_bytes(COOKIE)
            with self.assertRaises(OSError):
                fc.ForkRPC(root, 1)._cookie()
            d.rename(root/"zap")
            f = root/"zap"/".cookie"
            f.chmod(0o644)
            with self.assertRaises(ValueError):
                fc.ForkRPC(root, 1)._cookie()

    def test_no_passphrase_or_submit(self):
        for flag in ("--submit", "--passphrase-stdin"):
            cmd = [sys.executable, "-BS", HERE/"wallet.py", "check-maza",
                   "--wallet-copy", "copy", "--rpcport", "1234", "--datadir", "."]
            cmd.insert(3 if flag == "--passphrase-stdin" else len(cmd), flag)
            run = subprocess.run(cmd, capture_output=True, stdin=subprocess.DEVNULL, timeout=6)
            self.assertEqual(run.returncode, 2)


@unittest.skipUnless(os.getenv("FORK_CHECK_NATIVE") == "1", "build reader first, then set FORK_CHECK_NATIVE=1")
class NativeTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.path = self.root/"backup.dat"
        self.generator = self.root/"fixture"
        prefix = Path(os.environ.get("BDB_PREFIX", "/usr/local")).resolve(strict=True)
        subprocess.run(["cc", "-I" + str(prefix/"include"), HERE/"test_maza_records.c",
                        prefix/"lib/libdb-4.8.a", "-lpthread", "-o", self.generator], check=True)

    def create(self, kind):
        subprocess.run([self.generator, self.path, kind], check=True)

    def test_public_metadata_only(self):
        self.create("valid")
        before = self.path.read_bytes()
        self.assertIn(b"PRIVATE VALUE", before)
        self.assertEqual(fc.read_backup(self.path), (
            {hash160(bytes([2]) + bytes(32)), hash160(bytes([3]) + bytes(32)), hash160(bytes([4]) + bytes(64))},
            {FUNDING}))
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(sorted(p.name for p in self.root.iterdir()), ["backup.dat", "fixture"])

    def test_watches_and_truncated_keys_refused(self):
        for kind in ("watch", "invalid"):
            self.path = self.root / (kind + ".dat")
            self.create(kind)
            with self.assertRaises(fc.CheckError):
                fc.read_backup(self.path)

    def test_cli_through_private_copy_and_local_rpc(self):
        self.create("valid")
        node = Node()
        node.used.add(1)
        (self.root/"zap").mkdir(mode=0o700)
        cookie = self.root/"zap"/".cookie"
        cookie.write_bytes(COOKIE)
        cookie.chmod(0o600)

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                import base64
                assert self.headers["Authorization"] == "Basic " + base64.b64encode(COOKIE).decode()
                body = self.rfile.read(int(self.headers["Content-Length"]))
                assert KEY.encode() not in body and b"PRIVATE VALUE" not in body
                query = json.loads(body)
                value = node.rpc(query["method"], *query["params"])
                out = json.dumps(dict(result=value, id=1, error=None)).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

            def log_message(self, *_):
                pass

        with http.server.HTTPServer(("127.0.0.1", 0), Handler) as server:
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            try:
                cmd = [sys.executable, "-EBS", HERE/"wallet.py", "check-maza", "--wallet-copy", self.path,
                       "--datadir", self.root, "--rpcport", str(server.server_port), "--receipt", SPEND]
                run = subprocess.run(cmd, capture_output=True, stdin=subprocess.DEVNULL, timeout=15)
            finally:
                server.shutdown()
                thread.join()
        self.assertEqual(run.returncode, 0, run.stderr)
        result = json.loads(run.stdout)
        self.assertEqual(result["receipt_matched_inputs"], 1)
        self.assertEqual(result["matched_unspent_zap"], "2.00000000")
        for token in (COOKIE, KEY.encode(), FUNDING.encode(), b"PRIVATE VALUE"):
            self.assertNotIn(token, run.stdout + run.stderr)


if __name__ == "__main__":
    unittest.main()
