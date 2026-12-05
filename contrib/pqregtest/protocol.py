"""Wire format for the private MAZA payment and record experiment."""
import hashlib
import re
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "test/functional/test_framework"))
from segwit_addr import CHARSET, bech32_polymod, bech32_hrp_expand, convertbits

GENESIS = "6e5c0cd5e370314129f612184fb999b4a2a41e3e6f1c5e5aa3b9a404570cb099"
CONTEXT = "MAZA/pqregtest/v1/" + GENESIS
COIN = 100_000_000
u32 = struct.Struct("<I").pack
u64 = struct.Struct("<Q").pack


def h(data):
    return hashlib.sha256(data).digest()


def h2(data):
    return h(h(data))


def sized(data):
    size = len(data)
    prefix = bytes([size]) if size < 253 else b"\xfd" + struct.pack("<H", size)
    return prefix + data


class SingleInputSpend:
    """One input, one output, fixed SIGHASH_ALL. Amounts are integer payus."""
    def __init__(self, previous_id, amount, destination, script_sig=b"", vout=0, record=None):
        self.outpoint = bytes.fromhex(previous_id)[::-1] + u32(vout)
        self.input = self.outpoint + sized(script_sig) + u32(0xffffffff)
        self.outputs = u64(amount) + sized(destination)
        self.output_count = 1
        if record is not None:
            self.outputs += u64(0) + sized(record)
            self.output_count += 1

    def encode(self, witness=None):
        body = b"\1" + self.input + bytes([self.output_count]) + self.outputs
        if witness is None:
            return u32(2) + body + u32(0)
        return (u32(2) + b"\0\1" + body + bytes([len(witness)]) +
                b"".join(sized(x) for x in witness) + u32(0))

    def digest(self, prev_script, prev_amount):
        return h2(u32(2) + h2(self.outpoint) + h2(u32(0xffffffff)) + self.outpoint +
                  sized(prev_script) + u64(prev_amount) + u32(0xffffffff) +
                  h2(self.outputs) + u32(0) + u32(1))


# Profile 65 preserves the first fork's 32-byte v2 witness program and context.
# The other two programs have one leading byte (decimal 44 or 87).
KEY_BYTES = {44: 1312, 65: 1952, 87: 2592}
SIGNATURE_BYTES = {44: 2420, 65: 3309, 87: 4627}
BECH32M = 0x2bc830a3
RECORD_MAGIC = b"PBQ\x01"
MIME = re.compile(rb"[a-z0-9][a-z0-9.+-]*/[a-z0-9][a-z0-9.+-]*")


def spki_prefix(level):
    """RFC 9881 AlgorithmIdentifier (parameters absent) and BIT STRING header."""
    size = KEY_BYTES[level]
    oid = {44: 17, 65: 18, 87: 19}[level]
    return (b"\x30\x82" + (size+18).to_bytes(2, "big") + bytes.fromhex("300b06096086480165030403")
            + bytes([oid]) + b"\x03\x82" + (size+1).to_bytes(2, "big") + b"\x00")


def signature_context(level):
    return CONTEXT if level == 65 else f"MAZA/pqregtest/v2/{level}/{GENESIS}"


def receiving_program(level, public_key):
    if level not in KEY_BYTES or len(public_key) != KEY_BYTES[level]:
        raise ValueError("Invalid ML-DSA public key length")
    return (b"" if level == 65 else bytes([level])) + h(public_key)


def address(program):
    data = [2] + convertbits(program, 8, 5)
    checksum = bech32_polymod(bech32_hrp_expand("pqmaza") + data + [0]*6) ^ BECH32M
    return "pqmaza1" + "".join(CHARSET[x] for x in data + [(checksum >> shift) & 31 for shift in range(25, -1, -5)])


def destination(addr):
    if len(addr) > 90 or (addr != addr.lower() and addr != addr.upper()):
        raise ValueError("Invalid research address")
    prefix, sep, data = addr.lower().rpartition("1")
    if not sep or prefix != "pqmaza" or len(data) < 7 or any(c not in CHARSET for c in data):
        raise ValueError("Expected a pqmaza research address")
    words = [CHARSET.index(c) for c in data]
    if words[0] != 2 or bech32_polymod(bech32_hrp_expand(prefix) + words) != BECH32M:
        raise ValueError("Invalid research address checksum or witness version")
    program = bytes(convertbits(words[1:-6], 5, 8, False) or [])
    if not (len(program) == 32 or (len(program) == 33 and program[0] in (44, 87))):
        raise ValueError("Unknown address profile")
    return b"\x52" + sized(program)


def record_script(kind, content, media=b""):
    if kind == "message":
        if not content or not content.decode("utf-8").strip():
            raise ValueError("Enter a nonempty UTF-8 message")
        payload = RECORD_MAGIC + b"\x01" + content
    elif kind == "file":
        if len(media) > 31 or not MIME.fullmatch(media):
            raise ValueError("Use a lowercase MIME type of at most 31 ASCII bytes")
        payload = RECORD_MAGIC + b"\x02" + bytes([len(media)]) + media + content
    else:
        raise ValueError("Unknown record kind")
    if len(payload) > 80:
        raise ValueError(f"Record exceeds the 80-byte envelope by {len(payload)-80} bytes")
    push = (b"" if len(payload) <= 75 else b"\x4c") + bytes([len(payload)])
    return b"\x6a" + push + payload


def read_record(script):
    """Decode canonical version-one records. Returned bytes are inert data."""
    if not script.startswith(b"\x6a") or len(script) < 2:
        return None
    offset = 3 if script[1] == 76 else 2
    payload = script[offset:]
    if not payload.startswith(RECORD_MAGIC):
        return None
    if payload[4:5] == b"\x01":
        kind, media, content = "message", b"", payload[5:]
    elif payload[4:5] == b"\x02" and len(payload) >= 6:
        kind, media, content = "file", payload[6:6+payload[5]], payload[6+payload[5]:]
    else:
        raise ValueError("Unknown or truncated record")
    if record_script(kind, content, media) != script:
        raise ValueError("Noncanonical record")
    return kind, media, content
