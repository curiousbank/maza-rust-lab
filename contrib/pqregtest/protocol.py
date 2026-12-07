"""Wire format for the private MAZA payment and record experiment."""
import hashlib
import re
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "test/functional/test_framework"))
from segwit_addr import CHARSET, bech32_polymod, bech32_hrp_expand, convertbits

GENESIS = "0326cfc6e826b50a4d3012f8d98f5620da13c5badf00966154de43c2339796d8"
CONTEXT = "MAZA/zapcpu/v1/" + GENESIS
ZAP_PARENT_GENESIS = "00000c7c73d8ce604178dae13f0fc6ec0be3275614366d44b1b4b5c6e238c60c"
ZAP_PARENT_HEIGHT = 4_510_630
ZAP_PARENT_HASH = "f046ea16ab61ba9df91393700b482d751de65121ea5909692b3241d4808512be"
ZAP_CHAIN_ID = bytes.fromhex("3219f15d1402299a6604242d8543ce057895440cf589c9af14ad83a8b95a3051")
ZAP_TX_VERSION = 0x5a500002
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
    """One input and one payment, optionally with a record or change. Amounts are payus."""
    def __init__(self, previous_id, amount, destination, script_sig=b"", vout=0, record=None, change=None, *, chain_id=None):
        if chain_id is not None and (len(chain_id) != 32 or not any(chain_id)):
            raise ValueError("A ZAP chain ID must be 32 bytes and cannot be all zero")
        self.domain = b"" if chain_id is None else b"\x01" + chain_id + b"\x00"
        self.version = ZAP_TX_VERSION if self.domain else 2
        self.outpoint = bytes.fromhex(previous_id)[::-1] + u32(vout)
        self.input = self.outpoint + sized(script_sig) + u32(0xffffffff)
        self.outputs = u64(amount) + sized(destination)
        self.output_count = 1
        if record is not None:
            self.outputs += u64(0) + sized(record)
            self.output_count += 1
        if change is not None:
            value, script = change
            if record is not None or value <= 0:
                raise ValueError("Change must be positive and belongs to a plain payment")
            self.outputs += u64(value) + sized(script)
            self.output_count += 1

    def encode(self, witness=None):
        body = b"\1" + self.input + bytes([self.output_count]) + self.outputs
        flags = (2 if self.domain else 0) | int(bool(witness))
        marker = bytes([0, flags]) if flags else b""
        stack = bytes([len(witness)]) + b"".join(sized(x) for x in witness) if witness else b""
        return u32(self.version) + marker + body + stack + self.domain + u32(0)

    def base_digest(self, prev_script, prev_amount):
        return h2(u32(self.version) + h2(self.outpoint) + h2(u32(0xffffffff)) + self.outpoint +
                  sized(prev_script) + u64(prev_amount) + u32(0xffffffff) +
                  h2(self.outputs) + u32(0) + u32(1))

    def digest(self, prev_script, prev_amount):
        base = self.base_digest(prev_script, prev_amount)
        return h2(b"QuantumPinball/ZAP/spend/v1\0" + self.domain + base) if self.domain else base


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


def signature_context(level, *, funded=False):
    if funded:
        return f"QuantumPinball/ZAP/ML-DSA/{level}/v1"
    return CONTEXT if level == 65 else f"MAZA/zapcpu/v2/{level}/{GENESIS}"


def receiving_program(level, public_key):
    if level not in KEY_BYTES or len(public_key) != KEY_BYTES[level]:
        raise ValueError("Invalid ML-DSA public key length")
    return (b"" if level == 65 else bytes([level])) + h(public_key)


def address(program, *, funded=False):
    hrp = "zap" if funded else "zapcpu"
    data = [2] + convertbits(program, 8, 5)
    checksum = bech32_polymod(bech32_hrp_expand(hrp) + data + [0]*6) ^ BECH32M
    return hrp + "1" + "".join(CHARSET[x] for x in data + [(checksum >> shift) & 31 for shift in range(25, -1, -5)])


def pb_address(program, *, test=True):
    """PB spelling of an ML-DSA-65 payment. The key supplies the decimal digit."""
    if len(program) != 32:
        raise ValueError("The PB format requires the 32-byte ML-DSA-65 program")
    prefix, domain = ("pbt", "pb-zapcpu") if test else ("pb", "pb-zap")
    quotient, digit = divmod(program[0], 10)
    words = [2, digit, quotient, *convertbits(program[1:], 8, 5)]
    checksum = bech32_polymod(bech32_hrp_expand(domain) + words + [0] * 6) ^ BECH32M
    checks = [(checksum >> shift) & 31 for shift in (25, 20, 15, 10, 5, 0)]
    return prefix + str(digit) + "".join(CHARSET[word] for word in words[2:] + checks)


def pb_program(text, *, test=True):
    prefix, domain = ("pbt", "pb-zapcpu") if test else ("pb", "pb-zap")
    if (len(text) != len(prefix) + 58 or not text.startswith(prefix)
            or text[len(prefix)] not in "0123456789" or any(c not in CHARSET for c in text[len(prefix)+1:])):
        raise ValueError("Invalid PB address for this network")
    digit = int(text[len(prefix)])
    words = [2, digit, *(CHARSET.index(c) for c in text[len(prefix)+1:])]
    if bech32_polymod(bech32_hrp_expand(domain) + words) != BECH32M:
        raise ValueError("Invalid PB address checksum")
    first = 10 * words[2] + digit
    tail = convertbits(words[3:-6], 5, 8, False)
    if first > 255 or tail is None or len(tail) != 31:
        raise ValueError("Invalid PB address payload")
    return bytes([first, *tail])


def destination(addr, *, funded=False, allow_witness_v0=False):
    if addr.startswith("pb"):
        return b"\x52" + sized(pb_program(addr, test=not funded))
    if len(addr) > 90 or (addr != addr.lower() and addr != addr.upper()):
        raise ValueError("Invalid research address")
    prefix, sep, data = addr.lower().rpartition("1")
    if not sep or prefix != ("zap" if funded else "zapcpu") or len(data) < 7 or any(c not in CHARSET for c in data):
        raise ValueError("Expected an address for the selected ZAP network")
    words = [CHARSET.index(c) for c in data]
    checksum = bech32_polymod(bech32_hrp_expand(prefix) + words)
    program = bytes(convertbits(words[1:-6], 5, 8, False) or [])
    if funded and allow_witness_v0 and words[0] == 0 and checksum == 1 and len(program) in (20, 32):
        return b"\x00" + sized(program)
    if words[0] != 2 or checksum != BECH32M:
        raise ValueError("Invalid research address checksum or witness version")
    if not (len(program) == 32 or (len(program) == 33 and program[0] in (44, 87))):
        raise ValueError("Unknown address profile")
    return b"\x52" + sized(program)


MAX_CONTENT = 4096
MAX_ENVELOPE = 8192
AGE_HEADER = b"age-encryption.org/v1\n-> mlkem768x25519 "


def record_script(kind, content, media=b""):
    if kind == "pinball-signal":
        if len(content) != 32:
            raise ValueError("PBS1 requires a 32-byte SHA-256 envelope digest")
        return b"\x6a\x24PBS1" + content
    if kind == "sealed":
        # Encryption and authentication are handled by age. This is a format check.
        if not content.startswith(AGE_HEADER) or len(content) > MAX_ENVELOPE - 5:
            raise ValueError("Expected a bounded native post-quantum age envelope")
        body = b"\x03" + content
    else:
        if len(content) > MAX_CONTENT:
            raise ValueError("Research records hold up to 4096 content bytes")
        if kind == "message":
            if not content.decode("utf-8").strip():
                raise ValueError("Enter a nonempty UTF-8 message")
            body = b"\x01" + content
        elif kind == "file":
            if len(media) > 31 or not MIME.fullmatch(media):
                raise ValueError("Use a lowercase MIME type of at most 31 ASCII bytes")
            body = b"\x02" + bytes([len(media)]) + media + content
        else:
            raise ValueError("Unknown record kind")
    version = RECORD_MAGIC if len(body) + 4 <= 80 and kind != "sealed" else b"PBQ\x02"
    payload = version + body
    size = len(payload)
    if size <= 75:
        push = bytes([size])
    elif size <= 255:
        push = b"\x4c" + bytes([size])
    else:
        push = b"\x4d" + size.to_bytes(2, "little")
    return b"\x6a" + push + payload


def read_record(script):
    """Decode Pinball records without interpreting or opening their contents."""
    if not script.startswith(b"\x6a") or len(script) < 2:
        return None
    offset = {0x4c: 3, 0x4d: 4}.get(script[1], 2)
    magic = script[offset:offset + 4]
    if magic == b"PBS1":
        digest = script[offset + 4:]
        if record_script("pinball-signal", digest) != script:
            raise ValueError("Noncanonical PBS1 commitment")
        return "pinball-signal", b"", digest
    if magic not in (RECORD_MAGIC, b"PBQ\x02"):
        return None
    if len(script) > MAX_ENVELOPE + 4:
        raise ValueError("Record exceeds the envelope limit")
    payload = script[offset:]
    if payload[4:5] == b"\x01":
        kind, media, content = "message", b"", payload[5:]
    elif payload[4:5] == b"\x02" and len(payload) >= 6:
        kind, media, content = "file", payload[6:6+payload[5]], payload[6+payload[5]:]
    elif payload[4:5] == b"\x03":
        kind, media, content = "sealed", b"", payload[5:]
    else:
        raise ValueError("Unknown or truncated record")
    if record_script(kind, content, media) != script:
        raise ValueError("Noncanonical record")
    return kind, media, content
