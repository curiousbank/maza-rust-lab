import contextlib
import hashlib
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from parent_archive import GENESIS, header_id
from parent_follow import Core, NodeUnavailable, Point, audit, changes, follow
from test_parent_archive import GENESIS_HEADER, frame


class Node:
    def __init__(self):
        self.genesis = Point(0, GENESIS[::-1].hex())
        self.links = {self.genesis: None}
        self.left = self.branch("left", 4)
        self.right = self.branch("right", 4)
        self.active = self.left

    def branch(self, label, size):
        path = [self.genesis]
        for height in range(1, size + 1):
            point = Point(height, hashlib.sha256(f"{label}{height}".encode()).hexdigest())
            self.links[point] = path[-1]
            path.append(point)
        return path

    def tip(self):
        return self.active[-1]

    def at(self, height):
        return self.active[height]

    def link(self, point):
        return self.links[point], point in self.active


class ParentTests(unittest.TestCase):
    def test_rpc_reads_are_limited_and_bound_to_parent(self):
        node = Core(Path("/local/maza-cli"))
        with patch("parent_follow.subprocess.run") as run:
            with self.assertRaises(ValueError):
                node.read("sendrawtransaction")
            run.assert_not_called()
        info = '{"chain":"main","initialblockdownload":false,"blocks":0,"bestblockhash":"' + GENESIS[::-1].hex() + '"}'
        with patch.object(node, "read", side_effect=[info, "ab" * 32]):
            with self.assertRaises(ValueError):
                node.tip()
        with patch.object(node, "read", side_effect=[info.replace("false", "true"), GENESIS[::-1].hex()]):
            with self.assertRaises(NodeUnavailable):
                node.tip()

    def test_anchored_hash_walk_in_storage_order(self):
        child = bytes(4) + GENESIS + bytes(44)
        sibling = child[:-1] + b"\x01"
        block = header_id(child)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "blk00000.dat"
            path.write_bytes(frame(sibling) + frame(child) + bytes(8) + frame(GENESIS_HEADER))
            result = audit([path], Point(1, block[::-1].hex()))
            self.assertEqual(result["linked_headers"], 2)
            self.assertEqual(result["ancestry_sha256"], hashlib.sha256(b"MAZA256/ancestors-v1\0" + block + GENESIS).hexdigest())
            for wrong in [Point(2, block[::-1].hex()), Point(0, "1" * 64)]:
                with self.assertRaises(ValueError):
                    audit([path], wrong)

    def test_normal_catchup_and_duplicate_poll(self):
        n = Node()
        batch = changes(n, n.genesis, limit=2)
        self.assertEqual(batch, [("connect", n.left[1], n.genesis), ("connect", n.left[2], n.left[1])])
        self.assertEqual(changes(n, n.tip()), [])

    def test_branch_replacement_over_multiple_batches(self):
        n = Node()
        cursor = n.left[3]
        n.active = n.right
        result = []
        while cursor != n.tip():
            batch = changes(n, cursor, limit=2)
            self.assertTrue(batch)
            result.extend((kind, block) for kind, block, prev in batch)
            kind, block, prev = batch[-1]
            cursor = block if kind == "connect" else prev
        self.assertEqual(result, [("disconnect", p) for p in reversed(n.left[1:4])] +
                         [("connect", p) for p in n.right[1:]])

    def test_transient_branch_cannot_emit_wrong_connect_or_disconnect(self):
        n = Node()
        original = n.at
        with patch.object(n, "at", side_effect=[n.right[1], n.left[1]]):
            with self.assertRaises(NodeUnavailable):
                changes(n, n.genesis, limit=1)
        self.assertEqual(original(1), n.left[1])
        with patch.object(n, "link", side_effect=[(n.genesis, False), (n.genesis, True)]):
            with self.assertRaises(NodeUnavailable):
                changes(n, n.left[1], limit=1)

    def test_retries_startup_without_advancing(self):
        n = Node()
        last = n.tip()
        with patch.object(n, "tip", side_effect=[NodeUnavailable("syncing"), last, last]), \
             patch("parent_follow.time.sleep", side_effect=[None, KeyboardInterrupt]), \
             contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(KeyboardInterrupt):
                follow(n, None, False)
        self.assertEqual(out.getvalue().count("checkpoint"), 1)


if __name__ == "__main__":
    unittest.main()
