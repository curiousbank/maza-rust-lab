"""Offline application adapter. The calling app authenticates the member and owns grants."""
import re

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


def read_for_member(db, authenticated_member_id, txid, node, identity, *, vout=1, age="age"):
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
    return confirmed_message(tx, txid, vout, grant[0], identity, age)
