"""Compatibility checks for the single-request Core JSON-RPC client."""
import fcntl
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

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


class LocalReplyTest(unittest.TestCase):
    def call(self, status, reply):
        with patch("rpc.research_cookie", return_value=b"fixture"), patch("rpc.http.client.HTTPConnection") as http:
            response = http.return_value.getresponse.return_value
            response.status = status
            response.read.return_value = json.dumps(reply).encode()
            try:
                return LocalRPC(None, 1).rpc("getblockcount")
            finally:
                http.return_value.close.assert_called_once()

    def test_zero_and_null_results(self):
        for result in (0, None):
            with self.subTest(result=result):
                self.assertEqual(self.call(200, {"id": 1, "result": result, "error": None}), result)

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
