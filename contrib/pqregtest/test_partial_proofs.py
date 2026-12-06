#!/usr/bin/env python3
"""Compare the production transaction-proof RPCs of two disposable ZAP nodes."""
import argparse
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory

from demo import PrivateNode
from protocol import h
from segwit_addr import encode


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", required=True, type=Path)
    parser.add_argument("--candidate", required=True, type=Path)
    args = parser.parse_args()
    with TemporaryDirectory() as tmp, ExitStack() as cleanup:
        nodes = []
        for index, binary in enumerate((args.reference, args.candidate)):
            directory = Path(tmp) / str(index)
            directory.mkdir(mode=0o700)
            node = PrivateNode(str(binary.resolve(strict=True)), directory)
            node.start()
            cleanup.callback(node.stop)
            nodes.append(node)
        recipient = encode("zapcpu", 0, h(b"proof fixture"))
        for index in range(4):
            miner, peer = nodes[index % 2], nodes[(index + 1) % 2]
            [block] = miner.rpc("generatetoaddress", 1, recipient, 65536)
            assert peer.rpc("submitblock", miner.rpc("getblock", block, 0)) is None
            txids = miner.rpc("getblock", block)["tx"]
            first, second = [node.rpc("gettxoutproof", txids, block) for node in nodes]
            assert first == second
            for node in nodes:
                assert node.rpc("verifytxoutproof", first) == txids
        print("Identical transaction proofs verified by both binaries on four alternating blocks.")


if __name__ == "__main__":
    main()
