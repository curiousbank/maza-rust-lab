"""Check both PB address domains and the ZAP node's public address API."""
import argparse
import json
import tempfile
from pathlib import Path

from demo import PrivateNode, check
from protocol import (BECH32M, CHARSET, COIN, address, bech32_hrp_expand, bech32_polymod,
                      destination, h, pb_address, pb_program)


def checked_body(domain, prefix, words):
    checksum = bech32_polymod(bech32_hrp_expand(domain) + words + [0] * 6) ^ BECH32M
    check_words = [(checksum >> shift) & 31 for shift in range(25, -1, -5)]
    return prefix + str(words[1]) + "".join(CHARSET[i] for i in words[2:] + check_words)


def check_vectors(node):
    digits = set()
    tail = bytes(range(1, 32))
    for first in range(256):
        program = bytes([first]) + tail
        for test in (False, True):
            encoded = pb_address(program, test=test)
            check(pb_program(encoded, test=test) == program, "program round trip")
            check(len(encoded) == (61 if test else 60), "display length")
        short = pb_address(program)
        native = node.rpc("validateaddress", short)
        check(native["isvalid"] and native["address"] == address(program), "canonical address")
        check(native["pb_address"] == short and native["scriptPubKey"] == destination(short).hex(),
              "native/Python script equivalence")
        digits.add(short[3])
    check(digits == set("0123456789"), "all ten decimal digits")
    program = h(b"PB address damage test")
    short = pb_address(program)
    words = [2, int(short[3]), *(CHARSET.index(c) for c in short[4:-6])]
    padding = words.copy()
    padding[-1] |= 1
    overflow = words.copy()
    overflow[2] = 31
    damaged = [short.upper(), short[:-1], short + "q", short[:4] + short[4].upper() + short[5:],
               short[:-1] + ("q" if short[-1] != "q" else "p"), pb_address(program, test=False),
               checked_body("pb-zapcpu", "pbt", padding), checked_body("pb-zapcpu", "pbt", overflow)]
    for bad in damaged:
        check(not node.rpc("validateaddress", bad)["isvalid"], "native accepted damaged or foreign address")
        try:
            pb_program(bad)
        except ValueError:
            continue
        raise AssertionError("Python accepted damaged or foreign address")
    for level in (44, 87):
        native = node.rpc("validateaddress", address(bytes([level]) + program))
        check(native["isvalid"] and "pb_address" not in native, "tagged profile")
    block = node.mine_fixture(1, short)[0]
    outputs = node.rpc("getblock", block, 2)["tx"][0]["vout"]
    paid = [output for output in outputs if output["value"] > 0]
    check(len(paid) == 1 and paid[0]["scriptPubKey"]["hex"] == destination(short).hex(),
          "mining pays only the requested address")
    check(int(paid[0]["value"] * COIN) == node.rpc("getcpuinfo", 1)["subsidy_payus"],
          "the single receiving address gets the full subsidy")
    print(json.dumps(dict(full_reward_to_one_address=True, first_bytes=256, networks=2, digits=sorted(digits), rejected=len(damaged),
                          script_equivalence=True, tagged_profiles_preserved=True)))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--daemon", required=True, type=Path)
    args = cli.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        node = PrivateNode(str(args.daemon.resolve(strict=True)), Path(tmp))
        node.start()
        try:
            check_vectors(node)
        finally:
            node.stop()
