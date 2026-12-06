"""Compatibility checks for the single-request Core JSON-RPC client."""
import fcntl
import json
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import cpu
import farm
from rpc import LocalRPC, RESEARCH_CHAIN, RpcError, chain_directory


class ChainDirectoryTest(unittest.TestCase):
    def test_independent_clients_contend_for_the_same_network_lock(self):
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root) / RESEARCH_CHAIN
            directory.mkdir(mode=0o700)
            with chain_directory(root) as first, chain_directory(root) as second:
                self.assertTrue(os.path.samestat(os.fstat(first), directory.stat()))
                fcntl.flock(first, fcntl.LOCK_EX | fcntl.LOCK_NB)
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(second, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with chain_directory(root) as reopened:
                fcntl.flock(reopened, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def test_farm_and_cli_coordinate_only_while_mining(self):
        with tempfile.TemporaryDirectory() as root:
            managed, external = (Path(root) / name for name in ("managed", "external"))
            for directory in (managed, external):
                directory.mkdir(mode=0o700)
                (directory / RESEARCH_CHAIN).mkdir(mode=0o700)
            for use_external in (False, True):
                primary = LocalRPC(external, 1) if use_external else None
                panel_farm = farm.Farm(Path(sys.executable), Path(root), primary)
                panel_farm.nodes = [LocalRPC(managed, 1)]
                selected = panel_farm.primary.data
                argv = ["cpu.py", "mine", "--datadir", str(selected), "--reward", "fixture"]
                for reward in (None, "fixture"):
                    with self.subTest(external=use_external, reward=reward), \
                         patch.object(sys, "argv", argv), patch.object(LocalRPC, "verify_chain"), \
                         patch.object(cpu, "mine", return_value={}) as mine, patch("builtins.print"), \
                         patch.object(farm.curses, "curs_set"), patch.object(farm, "show_nodes", side_effect=lambda *_: cpu.main()):
                        args = SimpleNamespace(nodes=1, reward=reward)
                        if reward:
                            with self.assertRaises(BlockingIOError):
                                farm.panel(Mock(), panel_farm, args)
                            mine.assert_not_called()
                        else:
                            farm.panel(Mock(), panel_farm, args)
                            mine.assert_called_once()
                        with cpu.mining_lock(selected):
                            pass


class LocalReplyTest(unittest.TestCase):
    def call(self, status, reply):
        with patch("rpc.research_cookie", return_value=b"fixture"), patch("rpc.http.client.HTTPConnection") as http:
            response = http.return_value.getresponse.return_value
            response.status = status
            response.read.return_value = reply if isinstance(reply, bytes) else json.dumps(reply).encode()
            try:
                return LocalRPC(None, 1).rpc("getblockcount")
            finally:
                http.return_value.close.assert_called_once()

    def test_zero_and_null_results(self):
        for result in (0, None):
            with self.subTest(result=result):
                self.assertEqual(self.call(200, {"id": 1, "result": result, "error": None}), result)

    def test_ambiguous_fields_and_nonfinite_numbers(self):
        for reply in (b'{"id":2,"id":1,"result":0,"error":null}',
                      b'{"id":1,"result":{"n":1,"n":2},"error":null}',
                      b'{"id":1,"result":1,"result":2,"error":null}'):
            with self.subTest(reply=reply), self.assertRaises(ValueError):
                self.call(200, reply)
        for token in (b"NaN", b"Infinity", b"-Infinity"):
            with self.subTest(token=token), self.assertRaises(ValueError):
                self.call(200, b'{"id":1,"result":' + token + b',"error":null}')

    def test_core_error_codes_reach_the_caller(self):
        for status, code in ((400, -32600), (404, -32601), (500, -28), (500, -5)):
            with self.subTest(status=status, code=code), self.assertRaises(RpcError) as error:
                self.call(status, {"id": 1, "result": None, "error": {"code": code, "message": "fixture"}})
            self.assertEqual(error.exception.args, (code, "fixture"))

    def test_unmatched_response_id(self):
        for request_id in (2, True, None):
            with self.subTest(request_id=request_id), self.assertRaises(ValueError):
                self.call(200, {"id": request_id, "result": 7, "error": None})

    def test_non_success_status_cannot_return_a_result(self):
        for status in (302, 401, 404, 500):
            with self.subTest(status=status), self.assertRaises(ValueError):
                self.call(status, {"id": 1, "result": 7, "error": None})

    def test_incomplete_or_contradictory_reply(self):
        for reply in ([], {"id": 1, "result": 0}, {"id": 1, "error": None},
                      {"id": 1, "result": 7, "error": {}},
                      {"id": 1, "result": None, "error": {"code": True, "message": "fixture"}},
                      {"id": 1, "result": 7, "error": {"code": -5, "message": "fixture"}}):
            with self.subTest(reply=reply), self.assertRaises(ValueError):
                self.call(200, reply)


if __name__ == "__main__":
    unittest.main()
