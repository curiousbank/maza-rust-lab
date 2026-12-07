#!/usr/bin/env python3
"""Check the public evidence exported by test_asset_instructions.py on an offline computer."""
import argparse
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import sys

from handoff import ASSET_CARRIER_MIN
from protocol import GENESIS, address, h2, read_record

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "test/functional"))
from test_framework.messages import CBlock, ser_uint256


def require(value, message):
    if not value:
        raise ValueError(message)


def checked_blocks(example, expected_count):
    """Read the example's one-user-transaction blocks at the exported checkpoint."""
    require(example["network"] == "isolated-zapcpu" and example["genesis"] == GENESIS,
            "expected the isolated ZAP example")
    blocks = example["blocks"]
    headers = example["headers"]
    checkpoint = example["checkpoint"]
    require(len(blocks) == expected_count and expected_count <= len(headers) <= 100, "unexpected example size")
    height = min(row["height"] for row in blocks.values())
    previous = None
    heights = {}
    for encoded in headers:
        header = bytes.fromhex(encoded)
        require(len(header) == 80 and (previous is None or header[4:36] == previous), "broken header chain")
        previous = h2(header)
        heights[previous[::-1].hex()] = height
        height += 1
    require(checkpoint == {"hash": previous[::-1].hex(), "height": height - 1}, "wrong checkpoint")
    require(example["minimum_confirmations"] == 6, "wrong confirmation target")

    transactions = {}
    for block_hash, row in blocks.items():
        raw = bytes.fromhex(row["raw_hex"])
        require(80 < len(raw) <= 32_768 and h2(raw[:80])[::-1].hex() == block_hash, "wrong block hash")
        require(heights.get(block_hash) == row["height"] and height - row["height"] >= 6, "block outside checkpoint")
        block = CBlock()
        stream = BytesIO(raw)
        block.deserialize(stream)
        require(not stream.read(1) and len(block.vtx) == 2 and block.calc_merkle_root() == block.hashMerkleRoot,
                "invalid transaction Merkle root or block length")
        coinbase, transaction = block.vtx
        nonce = coinbase.wit.vtxinwit[0].scriptWitness.stack
        require(len(nonce) == 1 and len(nonce[0]) == 32, "invalid coinbase witness nonce")
        commitment = b"\x6a\x24\xaa\x21\xa9\xed" + h2(ser_uint256(block.calc_witness_merkle_root()) + nonce[0])
        require(coinbase.vout[-1].scriptPubKey == commitment, "invalid witness commitment")
        transactions[block_hash] = transaction
    return transactions, heights


def inspect_example(example):
    require(example["schema"] == "zap-asset-example/1", "expected an asset example")
    transactions, heights = checked_blocks(example, 8)
    events = example["events"]
    require([(e["kind"], e["action"]) for e in events] ==
            [(kind, action) for kind in ("thing", "extra") for action in ("register", "transfer")], "wrong event order")
    carriers = {}
    receipts = []
    used = set()
    for e in events:
        published, settled = e["inscription_block"], e["handoff_block"]
        inscription, handoff = transactions[published], transactions[settled]
        require(heights[published] < heights[settled] and inscription.hash == e["inscription_txid"]
                and handoff.hash == e["handoff_txid"], "wrong transaction or block order")
        used.update((published, settled))
        require(len(inscription.vout) == 2 and inscription.vout[1].nValue == 0, "invalid inscription outputs")
        kind, _, ciphertext = read_record(inscription.vout[1].scriptPubKey)
        require(kind == "sealed" and sha256(ciphertext).hexdigest() == e["envelope_sha256"], "ciphertext digest differs")
        require(len(handoff.vout) == 2 and len(handoff.vin) == 1, "invalid handoff shape")
        carrier, marker = handoff.vout
        require(carrier.nValue >= ASSET_CARRIER_MIN and len(carrier.scriptPubKey) == 34 and
                carrier.scriptPubKey.startswith(b"\x52\x20"), "invalid example carrier")
        require(marker.nValue == 0 and read_record(marker.scriptPubKey) ==
                ("pinball-signal", b"", sha256(ciphertext).digest()), "wrong settlement commitment")
        parent = handoff.vin[0].prevout
        parent_id = format(parent.hash, "064x")
        previous = {"txid": parent_id, "vout": parent.n, "payus": None, "address": None}
        fee = None  # Registration funding predates the eight exported blocks.
        if e["action"] == "transfer":
            prior = carriers[e["kind"]]
            require(parent.n == 0 and parent_id == prior["txid"], "wrong previous carrier")
            previous = prior.copy()
            fee = previous["payus"] - carrier.nValue - marker.nValue
            require(fee > 0, "expected a positive settlement fee")
        received = {"txid": handoff.hash, "vout": 0, "payus": carrier.nValue,
                    "address": address(carrier.scriptPubKey[2:])}
        carriers[e["kind"]] = received
        receipts.append({
            "kind": e["kind"], "action": e["action"], "settlement_height": heights[settled],
            "settlement_block": settled, "previous_output": previous, "receiving_output": received,
            "fee_payus": fee,
            "commitment_output": {"vout": 1, "payus": marker.nValue, "format": "PBS1",
                                  "sha256": sha256(ciphertext).hexdigest()},
            "inscription": {"txid": inscription.hash, "height": heights[published], "vout": 1,
                            "ciphertext_bytes": len(ciphertext)},
        })
    require(used == set(transactions), "unreferenced example block")
    return {"network": example["network"], "checkpoint": example["checkpoint"], "events": receipts}


def verify(example):
    return inspect_example(example)["checkpoint"]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", type=Path)
    parser.add_argument("--receipts", action="store_true",
                        help="show decoded outputs, amounts in payus, settlement fees and encrypted-message links as JSON")
    args = parser.parse_args()
    with args.file.open("rb") as stream:
        data = stream.read(524_289)
    require(len(data) <= 524_288, "example exceeds 512 KiB")
    result = inspect_example(json.loads(data))
    if args.receipts:
        print(json.dumps(result, indent=2))
    else:
        print(f"Verified 8 public block commitments and 4 encrypted asset events at isolated checkpoint {result['checkpoint']['height']}.")
