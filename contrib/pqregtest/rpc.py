"""Cookie-authenticated RPC to an explicitly selected node on IPv4 loopback."""
import base64
from contextlib import contextmanager
from decimal import Decimal
import http.client
import json
import os
import re
import stat

from protocol import GENESIS, ZAP_CHAIN_ID, ZAP_PARENT_GENESIS, ZAP_PARENT_HEIGHT, ZAP_PARENT_HASH


RESEARCH_CHAIN = "zapcpu"


class RpcError(Exception):
    pass


def unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("Duplicate field in local RPC response")
    return fields


def reject_nonfinite(_value):
    raise ValueError("Non-finite number in local RPC response")


def private_bytes(path, limit, *, dir_fd=None):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags, dir_fd=dir_fd), "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError("Expected an owner-only regular file")
        data = stream.read(limit + 1)
        if len(data) > limit:
            raise ValueError("Private file exceeds its size limit")
        return data


def open_directory(path, *, dir_fd=None):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dir_fd)
    info = os.fstat(fd)
    if info.st_uid != os.getuid() or info.st_mode & 0o022:
        os.close(fd)
        raise ValueError("Expected an owned directory without group or other write access")
    return fd


@contextmanager
def chain_directory(datadir, *, funded=False):
    """Open this network's fixed directory relative to the validated data directory."""
    base = open_directory(datadir)
    try:
        chain = open_directory("zap" if funded else RESEARCH_CHAIN, dir_fd=base)
        try:
            yield chain
        finally:
            os.close(chain)
    finally:
        os.close(base)


def research_cookie(datadir, *, funded=False):
    with chain_directory(datadir, funded=funded) as directory:
        cookie = private_bytes(".cookie", 75, dir_fd=directory)
    if not re.fullmatch(rb"__cookie__:[0-9a-f]{64}", cookie):
        raise ValueError("Invalid research RPC cookie")
    return cookie


class LocalRPC:
    def __init__(self, data, port, *, funded=False):
        self.data = data
        self.port = port
        self.funded = funded

    def verify_chain(self):
        info = self.rpc("getblockchaininfo")
        if self.funded:
            if (info.get("chain") != "zap" or info.get("chainid") != ZAP_CHAIN_ID.hex()
                    or info.get("parentheight") != ZAP_PARENT_HEIGHT or info.get("parenthash") != ZAP_PARENT_HASH
                    or type(info.get("blocks")) is not int or info["blocks"] < ZAP_PARENT_HEIGHT
                    or self.rpc("getblockhash", 0) != ZAP_PARENT_GENESIS
                    or self.rpc("getblockhash", ZAP_PARENT_HEIGHT) != ZAP_PARENT_HASH):
                raise ValueError("Expected the funded ZAP chain with the verified MAZA opening checkpoint")
            return info
        if info["chain"] != RESEARCH_CHAIN or self.rpc("getblockhash", 0) != GENESIS:
            raise ValueError("Expected the MAZA PQ research chain")
        return info

    def rpc(self, method, *params):
        auth = "Basic " + base64.b64encode(research_cookie(self.data, funded=self.funded)).decode("ascii")
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=60)
        try:
            conn.request("POST", "/", json.dumps(dict(method=method, params=params, id=1)),
                         {"Authorization": auth, "Content-Type": "application/json"})
            response = conn.getresponse()
            if response.status not in (200, 400, 404, 500):
                raise ValueError(f"Unexpected local RPC HTTP status {response.status}")
            raw = response.read(16_000_001)
            if len(raw) > 16_000_000:
                raise ValueError("RPC response exceeded size limit")
            data = json.loads(raw, parse_float=Decimal, parse_constant=reject_nonfinite, object_pairs_hook=unique_fields)
        finally:
            conn.close()
        if (not isinstance(data, dict) or type(data.get("id")) is not int or data["id"] != 1
                or "result" not in data or "error" not in data):
            raise ValueError("Unexpected local RPC response")
        error = data["error"]
        if error is not None:
            if (not isinstance(error, dict) or type(error.get("code")) is not int
                    or not isinstance(error.get("message"), str) or data["result"] is not None):
                raise ValueError("Malformed local RPC error")
            raise RpcError(error["code"], error["message"])
        if response.status != 200:
            raise ValueError(f"Local RPC returned a result with HTTP status {response.status}")
        return data["result"]
