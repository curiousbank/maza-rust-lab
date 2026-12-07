"""Replay application-approved Pinball asset events using a local research node."""
from handoff import ConfirmedBlocks
from pinball_inbox import verify_asset_operation_for_member
from protocol import destination


def read_asset_book(db, member, node, identity, operations, issue_anchors, *, confirmations=6, age="age"):
    """The app supplies ordered approvals and one independent issuance outpoint per asset UUID."""
    if type(member) is not int or member < 1:
        raise PermissionError("Expected an authenticated member")
    if type(confirmations) is not int or confirmations < 1:
        raise ValueError("Expected a positive confirmation depth")
    node.verify_chain()
    tip = node.rpc("getbestblockhash")
    checkpoint = ConfirmedBlocks(node, tip, confirmations)
    assets = {}
    seen = {}
    spent = set()
    for op in operations:
        event = verify_asset_operation_for_member(
            db, member, op["inscription_txid"], node, identity, approved_json=op["approved_json"],
            previous_block=op["previous_block"], previous_owner=op["previous_owner"],
            txid=op["txid"], block=op["block"], confirmations=confirmations, age=age, _checkpoint=checkpoint,
        )
        terms = event["instruction"]
        registered = assets.get(terms["asset_id"])
        previous = (terms["previous_txid"], terms["previous_vout"])
        receipt = event["receipt"]
        if receipt["observed_tip"] != tip:
            raise ValueError("Chain tip changed during replay")
        outpoint = (receipt["txid"], receipt["vout"])
        if outpoint in seen:
            if seen[outpoint] != event:
                raise ValueError("Two events claim the same carrier")
            continue
        if previous in spent:
            raise ValueError("A registered carrier can be consumed only once")
        if terms["action"] == "register":
            if registered or previous in seen or issue_anchors.get(terms["asset_id"]) != previous:
                raise PermissionError("Registration requires a unique approved issuer outpoint")
            if terms["kind"] == "extra" and assets.get(terms["parent_id"], {}).get("kind") != "thing":
                raise ValueError("Register the parent Thing before its Extra")
        elif (not registered or registered["outpoint"] != previous
              or destination(registered["owner"]) != destination(op["previous_owner"])
              or registered["kind"] != terms["kind"] or registered["parent_id"] != terms.get("parent_id")):
            raise ValueError("Transfer does not follow the registered owner and asset")
        assets[terms["asset_id"]] = {
            "kind": terms["kind"], "parent_id": terms.get("parent_id"),
            "outpoint": outpoint, "owner": terms["recipient"],
        }
        seen[outpoint] = event
        spent.add(previous)

    for asset in assets.values():
        output = node.rpc("gettxout", *asset["outpoint"], False)
        if output is None:
            asset.update(owner=None, state="carrier_unverified")
        elif output["bestblock"] != tip or output["scriptPubKey"]["hex"] != destination(asset["owner"]).hex():
            raise ValueError("Current carrier does not match the observed chain")
        else:
            asset["state"] = "registered"
    if node.rpc("getbestblockhash") != tip:
        raise ValueError("Chain tip changed during replay")
    return {"observed_tip": tip, "assets": assets}
