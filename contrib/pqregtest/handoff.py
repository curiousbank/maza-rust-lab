"""Read-only verification of a registered ZAP carrier handoff."""
from protocol import COIN, ZAP_PARENT_HEIGHT, destination, record_script


# The first Pinball asset experiment uses one logical unit with enough coin in
# its carrier to clear the nominal witness dust calculation for all profiles.
ASSET_CARRIER_MIN = 1_000


class ConfirmedBlocks:
    """Verify depth and ancestry at one explicit tip, reusing the header walk for an entire read."""

    def __init__(self, node, tip, confirmations):
        if type(confirmations) is not int or confirmations < 1:
            raise ValueError("Expected a positive confirmation depth")
        self.node = node
        self.tip = tip
        self.confirmations = confirmations
        self.oldest = node.rpc("getblockheader", tip)
        if self.oldest["hash"] != tip:
            raise ValueError("Unexpected checkpoint header")
        self.height = self.oldest["height"]
        self.heights = {tip: self.height}

    def require(self, block, *, funded=False):
        height = self.heights.get(block)
        if height is None:
            header = self.node.rpc("getblockheader", block)
            if header["hash"] != block:
                raise ValueError("Unexpected header for the requested block")
            height = header["height"]
        if funded and height <= ZAP_PARENT_HEIGHT:
            raise ValueError("A funded ML-DSA carrier must originate after the ZAP split")
        if self.height - height + 1 < self.confirmations:
            raise ValueError("Insufficient confirmation depth at the observed tip")
        while self.oldest["height"] > height:
            parent = self.oldest["previousblockhash"]
            header = self.node.rpc("getblockheader", parent)
            if header["hash"] != parent or header["height"] != self.oldest["height"] - 1:
                raise ValueError("Invalid parent in checkpoint ancestry")
            self.heights[parent] = header["height"]
            self.oldest = header
        if block not in self.heights:
            raise ValueError("Asset history is outside the observed tip's ancestry")


def verify_handoff(node, *, txid, block, previous_txid, previous_block, previous_owner,
                   previous_vout, to, envelope_sha256, confirmations=6, funded=False):
    """Check one historical transition from a Pinball-registered outpoint."""
    if previous_vout < 0 or confirmations < 1:
        raise ValueError("Choose a nonnegative output index and at least one confirmation")

    def confirmed(txid, block):
        tx = node.rpc("getrawtransaction", txid, True, block)
        if (tx["txid"] != txid or tx.get("blockhash") != block or tx.get("in_active_chain") is not True
                or tx.get("confirmations", 0) < confirmations):
            raise ValueError("Both transactions must be confirmed on the active ZAP chain")
        if funded:
            checkpoint.require(block, funded=True)
        return tx

    def matches_carrier(out, owner):
        return (out["scriptPubKey"]["hex"] == destination(owner, funded=funded).hex()
                and out["value"] * COIN >= ASSET_CARRIER_MIN)

    tip = node.rpc("getbestblockhash")
    checkpoint = ConfirmedBlocks(node, tip, confirmations) if funded else None
    previous = confirmed(previous_txid, previous_block)
    if (previous_vout >= len(previous["vout"])
            or not matches_carrier(previous["vout"][previous_vout], previous_owner)):
        raise ValueError("Previous output differs from the registered PQ carrier")

    tx = confirmed(txid, block)
    if len(tx["vin"]) != 1 or (tx["vin"][0].get("txid"), tx["vin"][0].get("vout")) != (previous_txid, previous_vout):
        raise ValueError("The handoff must spend exactly the registered outpoint")
    outputs = tx["vout"]
    if len(outputs) != 2 or not matches_carrier(outputs[0], to):
        raise ValueError("Expected one recipient PQ carrier followed by one commitment")
    commitment = record_script("pinball-signal", bytes.fromhex(envelope_sha256))
    if outputs[1]["value"] != 0 or outputs[1]["scriptPubKey"]["hex"] != commitment.hex():
        raise ValueError("Expected the approved Pinball Signal commitment")

    if node.rpc("getbestblockhash") != tip:
        raise ValueError("Chain tip changed during verification; retry the read")
    return {"txid": txid, "vout": 0, "block": block, "observed_tip": tip,
            "envelope_sha256": envelope_sha256}
