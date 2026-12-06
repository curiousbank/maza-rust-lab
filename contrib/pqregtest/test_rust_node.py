#!/usr/bin/env python3
"""Interoperate two disposable nodes built with Rust and the legacy C++ rules."""
import argparse
from contextlib import ExitStack
import json
from pathlib import Path
from random import Random
from tempfile import TemporaryDirectory

from demo import PrivateNode
from protocol import h
from segwit_addr import encode


def require(ok, message):
    if not ok:
        raise ValueError(message)


def tip(node):
    result = node.rpc("gettxoutsetinfo")
    header = node.rpc("getblockheader", result["bestblock"])
    return result["height"], result["bestblock"], header["chainwork"], result["hash_serialized_2"]


def submit(source, target, block, side_branch=False):
    raw = source.rpc("getblock", block, 0)
    result = target.rpc("submitblock", raw)
    if side_branch and result == "inconclusive":
        # Equal-work branches are stored before their scripts are connected.
        require(target.rpc("getblock", block, 0) == raw, "side branch was not stored")
    else:
        require(result is None, f"peer rejected block: {result}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", type=Path, required=True)
    parser.add_argument("--candidate", type=Path, required=True)
    args = parser.parse_args()
    with TemporaryDirectory() as tmp, ExitStack() as cleanup:
        nodes = []
        for i, exe in enumerate((args.reference, args.candidate)):
            directory = Path(tmp)/str(i)
            directory.mkdir(mode=0o700)
            node = PrivateNode(str(exe.resolve(strict=True)), directory)
            node.start()
            cleanup.callback(node.stop)
            nodes.append(node)
        cpp, rust = nodes
        require(cpp.rpc("getcpuinfo").get("cpu_rules_backend", "cpp") == "cpp", "wrong reference daemon")
        require(rust.rpc("getcpuinfo")["cpu_rules_backend"] == "rust", "Rust rules inactive")
        require(tip(cpp) == tip(rust), "genesis differs")
        rng = Random(0x5A4150)
        for _ in range(256):
            header = rng.randbytes(80).hex()
            require(cpp.rpc("getcpuheaderhash", header) == rust.rpc("getcpuheaderhash", header), "work digest differs")
        rewards = [encode("zapcpu", 0, h(name)) for name in (b"cpp fixture", b"rust fixture")]
        start = cpp.rpc("getblockheader", cpp.rpc("getbestblockhash"))["time"]

        def mine(node, height, destination):
            for peer in nodes:
                peer.rpc("setmocktime", start + height * 120)
            blocks = node.rpc("generatetoaddress", 1, destination, 65536)
            require(len(blocks) == 1, "work budget exhausted")
            return blocks[0]

        for height in range(1, 29):
            i = height % 2
            block = mine(nodes[i], height, rewards[i])
            submit(nodes[i], nodes[1-i], block)
            require(tip(cpp) == tip(rust), "chain state differs")
        losing = mine(cpp, 29, rewards[0])
        fork = [mine(rust, height, rewards[1]) for height in (29, 30)]
        submit(rust, cpp, fork[0], side_branch=True)
        submit(rust, cpp, fork[1])
        require(cpp.rpc("getblockhash", 29) == fork[0], "first fork block was not activated")
        require(tip(cpp) == tip(rust) and tip(rust)[0] == 30, "reorg differs")
        require(cpp.rpc("getblockheader", losing)["confirmations"] == -1, "old branch still active")
        print(json.dumps({"hash_vectors": 256, "alternating_blocks": 28, "reorg_height": 30,
                          "chainwork_and_utxos_match": True}))


if __name__ == "__main__":
    main()
