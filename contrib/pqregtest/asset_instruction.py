"""A closed, data-only language for proposing Pinball token operations on ZAP."""
import json
import re
from uuid import UUID

from protocol import GENESIS, MAX_CONTENT, destination


def parse_instruction(text):
    if not isinstance(text, str) or len(text) > MAX_CONTENT or len(text.encode("utf-8")) > MAX_CONTENT:
        raise ValueError("Expected a bounded UTF-8 asset instruction")

    def unique_fields(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("Duplicate instruction field")
            result[key] = value
        return result

    try:
        row = json.loads(text, object_pairs_hook=unique_fields)
    except (json.JSONDecodeError, RecursionError):
        raise ValueError("Invalid asset instruction JSON") from None
    fields = {"protocol", "genesis", "action", "kind", "asset_id", "previous_txid", "previous_vout",
              "recipient", "expires_height"}
    if not isinstance(row, dict):
        raise ValueError("Expected an asset instruction object")
    if row.get("kind") == "extra":
        fields.add("parent_id")
    if row.keys() != fields:
        raise ValueError("Unknown or missing asset instruction fields")
    if row["protocol"] != "PB-ASSET/1" or row["genesis"] != GENESIS:
        raise ValueError("Wrong asset protocol or genesis")
    if row["action"] not in ("register", "transfer") or row["kind"] not in ("thing", "extra"):
        raise ValueError("Unknown asset action or kind")
    for key in fields & {"asset_id", "parent_id"}:
        value = row[key]
        if not isinstance(value, str) or not re.fullmatch("[0-9a-f-]{36}", value):
            raise ValueError("Use canonical UUIDv4 asset identifiers")
        uid = UUID(value)
        if uid.version != 4 or str(uid) != value:
            raise ValueError("Use canonical UUIDv4 asset identifiers")
    if row.get("parent_id") == row["asset_id"]:
        raise ValueError("An Extra must name a distinct parent Thing")
    if not isinstance(row["previous_txid"], str) or not re.fullmatch("[0-9a-f]{64}", row["previous_txid"]):
        raise ValueError("Expected a lowercase transaction ID")
    if type(row["previous_vout"]) is not int or not 0 <= row["previous_vout"] <= 0xffffffff:
        raise ValueError("Invalid previous output index")
    if type(row["expires_height"]) is not int or not 1 <= row["expires_height"] <= 0x7fffffff:
        raise ValueError("Invalid expiry height")
    addr = row["recipient"]
    if not isinstance(addr, str) or addr != addr.lower():
        raise ValueError("Expected a canonical ZAP recipient")
    destination(addr)
    return row
