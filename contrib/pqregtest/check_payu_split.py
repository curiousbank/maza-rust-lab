#!/usr/bin/env python3
"""Decode the two-block, fee-sponsored one-payu example offline."""
import argparse
from hashlib import sha256
import json
from pathlib import Path

from check_asset_example import checked_blocks, require
from protocol import address, read_record


EXAMPLE_FEE_PAYUS = 50_000


def owner(output):
    script = output.scriptPubKey
    require(len(script) == 34 and script[:2] == b"\x52\x20", "expected an ML-DSA-65 receiving output")
    return address(script[2:])


def inspect_split(example):
    require(example["schema"] == "zap-payu-split-example/1", "expected the one-payu example")
    transactions, heights = checked_blocks(example, 2)
    start, end = example["allocation_block"], example["transfer_block"]
    require(heights[start] < heights[end], "allocation must precede the split")
    allocation, spend = transactions[start], transactions[end]
    require(example["lot"] == {"txid": allocation.hash, "vout": 0}, "wrong registered demo lot")
    require(len(allocation.vout) == 4 and len(spend.vin) == 2 and len(spend.vout) == 3,
            "unexpected example transaction layout")
    lot, postage, _, note = allocation.vout
    buyer, retained, marker = spend.vout
    require([(v.prevout.hash, v.prevout.n) for v in spend.vin] ==
            [(int(allocation.hash, 16), 0), (int(allocation.hash, 16), 1)],
            "expected the registered lot and its separate fee input")
    sender, receiver, sponsor = owner(lot), owner(buyer), owner(postage)
    require(len({sender, receiver, sponsor}) == 3 and owner(retained) == sender, "wrong example destinations")
    require(lot.nValue == 1_000 and buyer.nValue == 1 and retained.nValue == lot.nValue - buyer.nValue,
            "asset units must be conserved")
    require(note.nValue == 0 and marker.nValue == 0, "metadata must carry zero payus")
    require(postage.nValue == EXAMPLE_FEE_PAYUS, "expected the 50,000-payu example fee")
    record = read_record(note.scriptPubKey)
    require(record is not None and record[0] == "sealed", "missing separate encrypted note")
    digest = sha256(record[2]).digest()
    require(read_record(marker.scriptPubKey) == ("pinball-signal", b"", digest), "note digest differs")
    return {
        "network": example["network"], "checkpoint": example["checkpoint"],
        "allocation_height": heights[start], "allocation_txid": allocation.hash,
        "transfer_height": heights[end], "transfer_txid": spend.hash, "transfer_block": end,
        "input_units": lot.nValue, "recipient_units": buyer.nValue, "sender_change_units": retained.nValue,
        "fee_payus": postage.nValue, "sender": sender, "recipient": receiver, "fee_payer": sponsor,
        "note_bytes": len(record[2]), "note_sha256": digest.hex(),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", type=Path)
    args = parser.parse_args()
    with args.file.open("rb") as stream:
        raw = stream.read(524_289)
    require(len(raw) <= 524_288, "example exceeds 512 KiB")
    print(json.dumps(inspect_split(json.loads(raw)), indent=2))
