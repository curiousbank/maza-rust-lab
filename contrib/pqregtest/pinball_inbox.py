"""Offline application adapter. The calling app authenticates the member and owns grants."""
import re

from asset_instruction import parse_instruction
from handoff import ConfirmedBlocks, verify_handoff
from sealed import confirmed_message

# Compatible with SQLite and PostgreSQL. The example reader uses Python DB-API SQLite parameters.
GRANT_TABLE = """
CREATE TABLE inbox_grants (
    member_id BIGINT NOT NULL CHECK (member_id > 0),
    txid VARCHAR(64) NOT NULL CHECK (length(txid) = 64),
    vout INTEGER NOT NULL CHECK (vout >= 0),
    record_id VARCHAR(64) NOT NULL CHECK (length(record_id) = 64),
    PRIMARY KEY (member_id, txid, vout)
)
"""


def read_for_member(db, authenticated_member_id, txid, node, identity, *, vout=1, age="age", with_commitment=False):
    """Call inside a trusted service. Only the app can issue grants or select the inbox identity."""
    if type(authenticated_member_id) is not int or authenticated_member_id < 1:
        raise PermissionError("No grant for this record")
    if not re.fullmatch(r"[0-9a-f]{64}", txid) or type(vout) is not int or not 0 <= vout <= 0xffffffff:
        raise ValueError("Invalid transaction outpoint")
    grant = db.execute(
        "SELECT record_id FROM inbox_grants WHERE member_id = ? AND txid = ? AND vout = ?",
        (authenticated_member_id, txid, vout),
    ).fetchone()
    if grant is None:
        raise PermissionError("No grant for this record")
    node.verify_chain()
    tx = node.rpc("getrawtransaction", txid, True)
    return confirmed_message(tx, txid, vout, grant[0], identity, age, with_commitment=with_commitment)


def verify_asset_operation_for_member(db, authenticated_member_id, inscription_txid, node, identity, *,
                                      approved_json, previous_block, previous_owner, txid, block, confirmations=6,
                                      vout=1, age="age", _checkpoint=None):
    """Return a historical registry event. The trusted caller supplies its independently approved terms and anchor."""
    opened = read_for_member(db, authenticated_member_id, inscription_txid, node, identity, vout=vout,
                             age=age, with_commitment=True)
    instruction = parse_instruction(opened["text"])
    if instruction != parse_instruction(approved_json):
        raise PermissionError("The sealed terms differ from the application approval")
    receipt = verify_handoff(node, txid=txid, block=block, previous_txid=instruction["previous_txid"],
                             previous_block=previous_block, previous_owner=previous_owner,
                             previous_vout=instruction["previous_vout"], to=instruction["recipient"],
                             envelope_sha256=opened["envelope_sha256"], confirmations=confirmations)
    checkpoint = _checkpoint or ConfirmedBlocks(node, receipt["observed_tip"], confirmations)
    if checkpoint.node is not node or checkpoint.tip != receipt["observed_tip"] or checkpoint.confirmations != confirmations:
        raise ValueError("Chain checkpoint changed during verification")
    for required in (previous_block, opened["block"], block):
        checkpoint.require(required)
    publication = node.rpc("getblockheader", opened["block"])
    settlement = node.rpc("getblockheader", block)
    if (publication["confirmations"] < confirmations or settlement["confirmations"] < confirmations
            or not publication["height"] <= settlement["height"] <= instruction["expires_height"]):
        raise ValueError("Asset settlement falls outside the confirmed instruction window")
    if node.rpc("getbestblockhash") != receipt["observed_tip"]:
        raise ValueError("Chain tip changed during verification; retry the read")
    return {"instruction": instruction, "receipt": receipt, "inscription_txid": inscription_txid,
            "inscription_vout": vout, "inscription_block": opened["block"]}
