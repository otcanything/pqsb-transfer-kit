"""Self-contained Bitcoin & Espresso PQSB (p2wsh-pins & p2wsh-tags) cryptographic primitives."""
from __future__ import annotations

import bisect
import functools
import hashlib
import hmac
import math
import os
import shutil
import struct
import subprocess
import tempfile

# ---- secp256k1 parameters & Jacobian arithmetic ----
# Note: pure-Python scalar multiplication and ECDSA signing below are NOT constant-time;
# intended for single-user local or air-gapped CLI usage rather than shared multi-tenant servers.
SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP256K1_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)
_JINF = (1, 1, 0)
_G_TABLE: list[list[tuple[int, int]]] = []


def mod_inv(a: int, m: int = SECP256K1_N) -> int:
    return pow(a % m, -1, m)


def _jdbl(p: tuple[int, int, int]) -> tuple[int, int, int]:
    x, y, z = p
    yy = y * y % SECP256K1_P
    s = 4 * x * yy % SECP256K1_P
    m = 3 * x * x % SECP256K1_P
    x3 = (m * m - 2 * s) % SECP256K1_P
    return x3, (m * (s - x3) - 8 * yy * yy) % SECP256K1_P, 2 * y * z % SECP256K1_P


def _jadd(p: tuple[int, int, int], q: tuple[int, int, int]) -> tuple[int, int, int]:
    x1, y1, z1 = p
    x2, y2, z2 = q
    if not z1:
        return q
    if not z2:
        return p
    z1z1, z2z2 = z1 * z1 % SECP256K1_P, z2 * z2 % SECP256K1_P
    u1, s1 = x1 * z2z2 % SECP256K1_P, y1 * z2 * z2z2 % SECP256K1_P
    h = (x2 * z1z1 - u1) % SECP256K1_P
    r = (y2 * z1 * z1z1 - s1) % SECP256K1_P
    if not h:
        return _jdbl(p) if not r else _JINF
    hh = h * h % SECP256K1_P
    hhh, v = h * hh % SECP256K1_P, u1 * hh % SECP256K1_P
    x3 = (r * r - hhh - 2 * v) % SECP256K1_P
    return x3, (r * (v - x3) - s1 * hhh) % SECP256K1_P, h * z1 * z2 % SECP256K1_P


def _jadd_affine(p: tuple[int, int, int], q: tuple[int, int]) -> tuple[int, int, int]:
    x1, y1, z1 = p
    x2, y2 = q
    if not z1:
        return x2, y2, 1
    z1z1 = z1 * z1 % SECP256K1_P
    h = (x2 * z1z1 - x1) % SECP256K1_P
    r = (y2 * z1 * z1z1 - y1) % SECP256K1_P
    if not h:
        return _jdbl(p) if not r else _JINF
    hh = h * h % SECP256K1_P
    hhh, v = h * hh % SECP256K1_P, x1 * hh % SECP256K1_P
    x3 = (r * r - hhh - 2 * v) % SECP256K1_P
    return x3, (r * (v - x3) - y1 * hhh) % SECP256K1_P, h * z1 % SECP256K1_P


def _affine(p: tuple[int, int, int]) -> tuple[int, int] | None:
    x, y, z = p
    if not z:
        return None
    zi = mod_inv(z, SECP256K1_P)
    zz = zi * zi % SECP256K1_P
    return x * zz % SECP256K1_P, y * zz * zi % SECP256K1_P


def _init_g_table() -> None:
    rows = []
    base = (SECP256K1_G[0], SECP256K1_G[1], 1)
    for _ in range(64):
        row = [base]
        for _ in range(14):
            row.append(_jadd(row[-1], base))
        rows.append(row)
        base = _jadd(row[-1], base)
    flat = [pt for row in rows for pt in row]
    acc = 1
    partial: list[int] = []
    for _, _, z in flat:
        partial.append(acc)
        acc = acc * z % SECP256K1_P
    acc = mod_inv(acc, SECP256K1_P)
    out: list[tuple[int, int]] = [(0, 0)] * len(flat)
    for idx in range(len(flat) - 1, -1, -1):
        x, y, z = flat[idx]
        zi = acc * partial[idx] % SECP256K1_P
        acc = acc * z % SECP256K1_P
        zz = zi * zi % SECP256K1_P
        out[idx] = (x * zz % SECP256K1_P, y * zz * zi % SECP256K1_P)
    _G_TABLE.extend(out[15 * i : 15 * i + 15] for i in range(64))


def ec_mul_g(k: int) -> tuple[int, int]:
    k %= SECP256K1_N
    if not k:
        raise ValueError("Scalar cannot be zero")
    if not _G_TABLE:
        _init_g_table()
    out = _JINF
    for row in _G_TABLE:
        d = k & 15
        if d:
            out = _jadd_affine(out, row[d - 1])
        k >>= 4
        if not k:
            break
    pt = _affine(out)
    if pt is None:
        raise ValueError("Unexpected point at infinity")
    return pt


def ec_compress(pt: tuple[int, int]) -> bytes:
    return bytes([2 + (pt[1] & 1)]) + pt[0].to_bytes(32, "big")


def _rfc6979_nonce(key: int, z: int) -> int:
    x = key.to_bytes(32, "big")
    h = (z % SECP256K1_N).to_bytes(32, "big")
    v, k = b"\x01" * 32, b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + x + h, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + x + h, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        n = int.from_bytes(v, "big")
        if 1 <= n < SECP256K1_N:
            return n
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def ecdsa_sign(key: int, z: int) -> tuple[int, int]:
    k = _rfc6979_nonce(key, z)
    r = ec_mul_g(k)[0] % SECP256K1_N
    s = mod_inv(k) * (z + r * key) % SECP256K1_N
    if not r or not s:
        raise ValueError("Invalid ECDSA signature components")
    return r, min(s, SECP256K1_N - s)


def der_int(v: int) -> bytes:
    b = v.to_bytes((v.bit_length() + 7) // 8 or 1, "big")
    return (b"\x00" + b) if (b[0] & 0x80) else b


def der_sig(r: int, s: int, hashtype: int = 1) -> bytes:
    a, b = der_int(r), der_int(s)
    body = b"\x02" + bytes([len(a)]) + a + b"\x02" + bytes([len(b)]) + b
    return b"\x30" + bytes([len(body)]) + body + bytes([hashtype])


# ---- Hashing (SHA256d, RIPEMD160, HASH160) ----
_RL1 = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8, 3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12, 1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2, 4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13]
_RL2 = [5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12, 6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2, 15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13, 8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14, 12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11]
_RS1 = [11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8, 7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12, 11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5, 11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12, 9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6]
_RS2 = [8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6, 9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11, 9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5, 15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8, 8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11]


def _rol32(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


def _ripemd160_py(data: bytes) -> bytes:
    msg = bytearray(data)
    orig_bits = (len(msg) * 8) & 0xFFFFFFFFFFFFFFFF
    msg.append(0x80)
    while (len(msg) % 64) != 56:
        msg.append(0)
    msg += struct.pack("<Q", orig_bits)
    h0, h1, h2, h3, h4 = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0
    for off in range(0, len(msg), 64):
        x = struct.unpack("<16I", msg[off : off + 64])
        al, bl, cl, dl, el = h0, h1, h2, h3, h4
        ar, br, cr, dr, er = h0, h1, h2, h3, h4
        for j in range(80):
            rnd = j >> 4
            if rnd == 0:
                fl, kl = bl ^ cl ^ dl, 0x00000000
                fr, kr = br ^ (cr | (~dr & 0xFFFFFFFF)), 0x50A28BE6
            elif rnd == 1:
                fl, kl = (bl & cl) | ((~bl & 0xFFFFFFFF) & dl), 0x5A827999
                fr, kr = (br & dr) | (cr & (~dr & 0xFFFFFFFF)), 0x5C4DD124
            elif rnd == 2:
                fl, kl = (bl | (~cl & 0xFFFFFFFF)) ^ dl, 0x6ED9EBA1
                fr, kr = (br | (~cr & 0xFFFFFFFF)) ^ dr, 0x6D703EF3
            elif rnd == 3:
                fl, kl = (bl & dl) | (cl & (~dl & 0xFFFFFFFF)), 0x8F1BBCDC
                fr, kr = (br & cr) | ((~br & 0xFFFFFFFF) & dr), 0x7A6D76E9
            else:
                fl, kl = bl ^ (cl | (~dl & 0xFFFFFFFF)), 0xA953FD4E
                fr, kr = br ^ cr ^ dr, 0x00000000
            tl = (_rol32((al + fl + x[_RL1[j]] + kl) & 0xFFFFFFFF, _RS1[j]) + el) & 0xFFFFFFFF
            al, el, dl, cl, bl = el, dl, _rol32(cl, 10), bl, tl
            tr = (_rol32((ar + fr + x[_RL2[j]] + kr) & 0xFFFFFFFF, _RS2[j]) + er) & 0xFFFFFFFF
            ar, er, dr, cr, br = er, dr, _rol32(cr, 10), br, tr
        t = (h1 + cl + dr) & 0xFFFFFFFF
        h1 = (h2 + dl + er) & 0xFFFFFFFF
        h2 = (h3 + el + ar) & 0xFFFFFFFF
        h3 = (h4 + al + br) & 0xFFFFFFFF
        h4 = (h0 + bl + cr) & 0xFFFFFFFF
        h0 = t
    return struct.pack("<5I", h0, h1, h2, h3, h4)


def ripemd160(data: bytes) -> bytes:
    try:
        return hashlib.new("ripemd160", data).digest()
    except ValueError:
        return _ripemd160_py(data)


def hash160(data: bytes) -> bytes:
    return ripemd160(hashlib.sha256(data).digest())


def sha256d(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


# ---- Address codecs (Bech32 / Bech32m / Base58Check) ----
BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
BASE58_MAP = {ch: idx for idx, ch in enumerate(BASE58_ALPHABET)}
BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
BECH32_MAP = {ch: idx for idx, ch in enumerate(BECH32_CHARSET)}

NET_PARAMS = {
    "main": {"hrp": "bc", "p2pkh": 0x00, "p2sh": 0x05},
    "mainnet": {"hrp": "bc", "p2pkh": 0x00, "p2sh": 0x05},
    "regtest": {"hrp": "bcrt", "p2pkh": 0x6F, "p2sh": 0xC4},
    "signet": {"hrp": "tb", "p2pkh": 0x6F, "p2sh": 0xC4},
    "test": {"hrp": "tb", "p2pkh": 0x6F, "p2sh": 0xC4},
}


def normalize_network(network: str) -> str:
    n = str(network or "main").strip().lower()
    if n == "mainnet":
        return "main"
    if n == "testnet":
        return "test"
    if n not in ("main", "regtest", "signet", "test"):
        raise ValueError(f"Unsupported Bitcoin network: {network}")
    return n


def _bech32_polymod(values: list[int]) -> int:
    gen = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    chk = 1
    for v in values:
        b = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            if (b >> i) & 1:
                chk ^= gen[i]
    return chk


def _bech32_hrp_expand(hrp: str) -> list[int]:
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def _convertbits(data: bytes | list[int], frombits: int, tobits: int, pad: bool = True) -> list[int]:
    acc = 0
    bits = 0
    ret: list[int] = []
    maxv = (1 << tobits) - 1
    max_acc = (1 << (frombits + tobits - 1)) - 1
    for value in data:
        if value < 0 or (value >> frombits):
            raise ValueError("Invalid bit group value")
        acc = ((acc << frombits) | value) & max_acc
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad:
        if bits:
            ret.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        raise ValueError("Invalid witness program padding")
    return ret


def segwit_encode(hrp: str, witver: int, witprog: bytes) -> str:
    data = [witver] + _convertbits(witprog, 8, 5, pad=True)
    spec_const = 1 if witver == 0 else 0x2BC830A3
    polymod = _bech32_polymod(_bech32_hrp_expand(hrp) + data + [0, 0, 0, 0, 0, 0]) ^ spec_const
    checksum = [(polymod >> (5 * (5 - i))) & 31 for i in range(6)]
    return hrp + "1" + "".join(BECH32_CHARSET[d] for d in data + checksum)


def segwit_decode(addr: str) -> tuple[str, int, bytes]:
    if addr != addr.lower() and addr != addr.upper():
        raise ValueError("Mixed-case Bech32 address")
    s = addr.lower()
    pos = s.rfind("1")
    if pos < 1 or pos + 7 > len(s) or len(s) > 90:
        raise ValueError("Invalid Bech32 separator or length")
    hrp = s[:pos]
    data: list[int] = []
    for ch in s[pos + 1 :]:
        if ch not in BECH32_MAP:
            raise ValueError("Invalid Bech32 character")
        data.append(BECH32_MAP[ch])
    chk = _bech32_polymod(_bech32_hrp_expand(hrp) + data)
    witver = data[0]
    expected_const = 1 if witver == 0 else 0x2BC830A3
    if chk != expected_const or witver > 16:
        raise ValueError("Invalid Bech32/Bech32m checksum or witness version")
    prog = bytes(_convertbits(data[1:-6], 5, 8, pad=False))
    if len(prog) < 2 or len(prog) > 40:
        raise ValueError("Invalid witness program length")
    if witver == 0 and len(prog) not in (20, 32):
        raise ValueError("Invalid SegWit v0 witness program length")
    return hrp, witver, prog


def b58check_encode(payload: bytes) -> str:
    data = payload + sha256d(payload)[:4]
    num = int.from_bytes(data, "big")
    out: list[str] = []
    while num > 0:
        num, rem = divmod(num, 58)
        out.append(BASE58_ALPHABET[rem])
    for b in data:
        if b == 0:
            out.append("1")
        else:
            break
    return "".join(reversed(out))


def b58check_decode(addr: str) -> bytes:
    num = 0
    for ch in addr:
        if ch not in BASE58_MAP:
            raise ValueError("Invalid Base58 character")
        num = num * 58 + BASE58_MAP[ch]
    raw = num.to_bytes((num.bit_length() + 7) // 8, "big") if num else b""
    leading_zeros = 0
    for ch in addr:
        if ch == "1":
            leading_zeros += 1
        else:
            break
    full = (b"\x00" * leading_zeros) + raw
    if len(full) < 5:
        raise ValueError("Base58 payload too short")
    payload, checksum = full[:-4], full[-4:]
    if sha256d(payload)[:4] != checksum:
        raise ValueError("Invalid Base58Check checksum")
    return payload


def p2wsh_address(script: bytes, network: str = "main") -> str:
    params = NET_PARAMS.get(network)
    if params is None:
        raise ValueError(f"Unsupported network: {network}")
    return segwit_encode(params["hrp"], 0, hashlib.sha256(script).digest())


def script_to_address(script: bytes, network: str = "main") -> tuple[str, str | None]:
    params = NET_PARAMS.get(network)
    if params is None:
        raise ValueError(f"Unsupported network: {network}")
    hrp = params["hrp"]
    n = len(script)
    if n == 34 and script[0] == 0x00 and script[1] == 0x20:
        return "v0_p2wsh", segwit_encode(hrp, 0, script[2:])
    if n == 22 and script[0] == 0x00 and script[1] == 0x14:
        return "v0_p2wpkh", segwit_encode(hrp, 0, script[2:])
    if n == 34 and script[0] == 0x51 and script[1] == 0x20:
        return "v1_p2tr", segwit_encode(hrp, 1, script[2:])
    if n == 25 and script[:3] == b"\x76\xa9\x14" and script[23:] == b"\x88\xac":
        return "p2pkh", b58check_encode(bytes([params["p2pkh"]]) + script[3:23])
    if n == 23 and script[:2] == b"\xa9\x14" and script[22] == 0x87:
        return "p2sh", b58check_encode(bytes([params["p2sh"]]) + script[2:22])
    if n >= 1 and script[0] == 0x6A:
        return "op_return", None
    return "unknown", None


def address_to_script(address: str, network: str = "main") -> bytes:
    params = NET_PARAMS.get(network)
    if params is None:
        raise ValueError(f"Unsupported network: {network}")
    addr = address.strip()
    lower = addr.lower()
    if lower.startswith(params["hrp"] + "1"):
        hrp, witver, prog = segwit_decode(addr)
        if hrp != params["hrp"]:
            raise ValueError("Address network mismatch")
        op = 0x00 if witver == 0 else (0x50 + witver)
        return bytes([op, len(prog)]) + prog
    payload = b58check_decode(addr)
    if len(payload) != 21:
        raise ValueError("Unsupported Base58 payload length")
    ver, h160 = payload[0], payload[1:]
    if ver == params["p2pkh"]:
        return b"\x76\xa9\x14" + h160 + b"\x88\xac"
    if ver == params["p2sh"]:
        return b"\xa9\x14" + h160 + b"\x87"
    raise ValueError("Address version belongs to another network")


# ---- Script helpers & PQSB p2wsh-pins Lock ----
PQSB_LEVELS: dict[int, tuple[tuple[int, ...], int, int]] = {
    64: ((58,) + (59,) * 8, 79, 4),
    72: ((57,) + (59,) * 8, 79, 4),
    80: ((56,) + (59,) * 8, 79, 4),
    87: ((55,) + (59,) * 7, 88, 6),
    88: ((55,) + (59,) * 8, 79, 4),
    95: ((55, 58) + (59,) * 6, 88, 6),
}

PQSB_TAGS_LEVELS: dict[int, tuple[tuple[int, ...], int, str, str, int]] = {
    64: ((58,) + (59,) * 7, 113, "AllBlCllllf", "422", 1),
    72: ((57,) + (59,) * 7, 113, "AllBlCllllf", "422", 1),
    77: ((57,) + (59,) * 8, 82, "AllBlClllllf", "424", 4),
    79: ((56,) + (59,) * 7, 113, "AlBllCllllf", "224", 2),
    80: ((56,) + (59,) * 7, 113, "AllBlCllllf", "422", 1),
    85: ((56,) + (59,) * 8, 82, "AllBlClllllf", "424", 4),
    87: ((55,) + (59,) * 7, 113, "AlBllCllllf", "224", 2),
    88: ((55,) + (59,) * 7, 113, "AllBlCllllf", "422", 1),
    93: ((55,) + (59,) * 8, 82, "AllBlClllllf", "424", 4),
    95: ((54,) + (59,) * 7, 113, "AlBllCllllf", "224", 2),
}

PQSB_TAGS_GROUPS = "ABCD"
PREOPEN_BRIDGE_CSV_BLOCKS = 144
PREOPEN_EPHEMERAL_DOMAIN = b"otcanything-preopen-v1"

PQSB_K = (SECP256K1_N + 1) // 2
PQSB_KINV = 2
PQSB_R = 0x3B78CE563F89A0ED9414F5AA28AD0D96D6795F9C63
PQSB_RINV = mod_inv(PQSB_R)

SEQ_NO_RELATIVE = 0x80000000
LOCKTIME_START = 500_000_000
LOCKTIME_COUNT = 1 << 29


def varint(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def varint_len(n: int) -> int:
    if n < 0xFD:
        return 1
    if n <= 0xFFFF:
        return 3
    if n <= 0xFFFFFFFF:
        return 5
    return 9


def read_varint(b: bytes, i: int) -> tuple[int, int]:
    v = b[i]
    if v < 0xFD:
        return v, i + 1
    if v == 0xFD:
        return int.from_bytes(b[i + 1 : i + 3], "little"), i + 3
    if v == 0xFE:
        return int.from_bytes(b[i + 1 : i + 5], "little"), i + 5
    return int.from_bytes(b[i + 1 : i + 9], "little"), i + 9


def encode_script_num(v: int) -> bytes:
    if v == 0:
        return b""
    out: list[int] = []
    a = abs(v)
    while a > 0:
        out.append(a & 0xFF)
        a >>= 8
    if out[-1] & 0x80:
        out.append(0x80 if v < 0 else 0x00)
    elif v < 0:
        out[-1] |= 0x80
    return bytes(out)


def push_script_data(data: bytes) -> bytes:
    n = len(data)
    if n == 0:
        return b"\x00"
    if n <= 75:
        return bytes([n]) + data
    if n <= 0xFF:
        return b"\x4c" + bytes([n]) + data
    if n <= 0xFFFF:
        return b"\x4d" + struct.pack("<H", n) + data
    return b"\x4e" + struct.pack("<I", n) + data


def push_script_num(v: int) -> bytes:
    if v == 0:
        return b"\x00"
    if 1 <= v <= 16:
        return bytes([0x50 + v])
    if v == -1:
        return b"\x4f"
    return push_script_data(encode_script_num(v))


def _iter_script_ops(script: bytes) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    i = 0
    n = len(script)
    while i < n:
        op = script[i]
        at = i
        i += 1
        if 1 <= op <= 75:
            i += op
        elif op == 0x4C:
            ln = script[i]
            i += 1 + ln
        elif op == 0x4D:
            ln = int.from_bytes(script[i : i + 2], "little")
            i += 2 + ln
        elif op == 0x4E:
            ln = int.from_bytes(script[i : i + 4], "little")
            i += 4 + ln
        out.append((op, at))
    return out


def count_script_ops(script: bytes) -> int:
    return sum(1 for op, _ in _iter_script_ops(script) if op > 0x60)


def separators_after(script: bytes) -> list[int]:
    return [at + 1 for op, at in _iter_script_ops(script) if op == 0xAB]


def build_p2wsh_pins_script(coms: list[bytes], pub33: bytes, limits: tuple[int, ...], k: int) -> bytes:
    n = len(coms)
    h = len(limits)
    below: list[tuple[str, int]] = []
    for i in reversed(range(h)):
        if i < k:
            below.append(("tag", i))
        below += [("T", i), ("A", i), ("H", i), ("B", i), ("idx", i)]
    pool, top = n, 0

    def depth(label: tuple[str, int]) -> int:
        return top + pool + len(below) - 1 - below.index(label)

    s = bytearray()
    for j in range(n, 0, -1):
        s += push_script_data(coms[j - 1])
    for i in range(h):
        if i < k:
            s += push_script_num(depth(("idx", i))) + b"\x79"  # OP_PICK
        else:
            s += push_script_num(depth(("idx", i))) + b"\x7a"  # OP_ROLL
            below.remove(("idx", i))
        s += b"\x7a"  # OP_ROLL
        pool -= 1
        top = 1
        s += push_script_num(depth(("H", i))) + b"\x79\xa9\x88"  # OP_PICK OP_HASH160 OP_EQUALVERIFY
        top = 0
        if i < k:
            s += push_script_num(depth(("idx", i))) + b"\x7a"  # OP_ROLL
            below.remove(("idx", i))
            if i:
                s += push_script_num(i) + b"\x93"  # OP_ADD
            s += b"\x7a"  # OP_ROLL
            pool -= 1
            top = 1
            s += push_script_num(depth(("tag", i))) + b"\x7a\xa6\x88"  # OP_ROLL OP_RIPEMD160 OP_EQUALVERIFY
            below.remove(("tag", i))
            top = 0
    s += (b"\x6d" * (pool // 2)) + (b"\x75" * (pool % 2))
    for i in range(h):
        s += b"\x78" + push_script_num(3) + b"\x79\xad"
        s += push_script_num(3) + b"\x79\x82" + push_script_num(limits[i]) + b"\x88\x78\xad"
        s += b"\xab\xad\xad"
    return bytes(s + push_script_data(pub33) + b"\xac")


def pqsb_bounds(d_len: int) -> tuple[int, int]:
    b = d_len - 28
    if b < 2:
        raise ValueError("D below 30")
    return 1 << (8 * b - 9), (1 << (8 * b - 1)) - 1


def pqsb_sign_of(z0: int, z1: int, s: int, d_len: int) -> int:
    a, hi = pqsb_bounds(d_len)
    d = (z0 - z1) * PQSB_KINV % SECP256K1_N
    for e in (1, -1):
        t = (d + e * s) % SECP256K1_N
        if a <= min(t, SECP256K1_N - t) <= hi:
            return e
    return 0


def pqsb_items(z0: int, z1: int, s: int, e: int) -> tuple[bytes, bytes, bytes] | None:
    t = ((z0 - z1) * PQSB_KINV + e * s) % SECP256K1_N
    c = e * s * PQSB_K % SECP256K1_N
    a = (c - z1) * PQSB_RINV % SECP256K1_N
    b = (-c - z0) * PQSB_RINV % SECP256K1_N
    if a == 0 or b == 0:
        return None
    return der_sig(PQSB_R, min(t, SECP256K1_N - t)), ec_compress(ec_mul_g(a)), ec_compress(ec_mul_g(b))


def pqsb_near_keys(keys: list[int], hi: int, z0: int = 0) -> tuple[int, set[int]]:
    half, m = (SECP256K1_N + 1) // 2, hi // 2 + 1
    n = max(0, min(15, (256 - (2 * m + 1).bit_length()) // 8))
    shift = 256 - 8 * n
    out = {(1 << (8 * n)) - 1}
    for k in keys:
        g = (k + 2 * z0) * half % SECP256K1_N
        for c in (g, g + half):
            out.add(((c - m) % SECP256K1_N) >> shift)
            out.add(((c + m) % SECP256K1_N) >> shift)
    return n, out


def pqsb_picks(n: int, k: int, entries: list[int]) -> tuple[list[int], list[int]] | None:
    pool = list(range(n))
    idx: list[int] = []
    tags: list[int] = []
    for i, e in enumerate(entries):
        if e not in pool:
            return None
        d = pool.index(e)
        pool.pop(d)
        idx.append(d)
        if i < k:
            if d + i >= len(pool) or pool[d + i] in entries[i + 1 :]:
                return None
            tags.append(pool.pop(d + i))
    return idx, tags


def pqsb_arrangements(n: int, h: int, k: int, gates: list[int] | set[int], tags: list[int] | set[int]) -> int:
    gates_s = frozenset(gates)
    tags_s = frozenset(tags)
    rem_fact = math.factorial(h - k)

    @functools.lru_cache(None)
    def go(used: frozenset[int], shown: frozenset[int]) -> int:
        i = len(used)
        if i == k:
            return rem_fact
        gone = used | shown
        total = 0
        for g in gates_s - used:
            at = g + 1
            skip = i
            while at < n and (at in gone or skip):
                if at not in gone:
                    skip -= 1
                at += 1
            if at < n and at in tags_s - shown:
                total += go(used | {g}, shown | {at})
        return total

    return go(frozenset(), frozenset())


class TxInput:
    def __init__(self, txid: str, vout: int, sequence: int = 0xFFFFFFFF, script_sig: bytes = b"", witness: list[bytes] | None = None):
        self.txid = txid.strip().lower()
        self.vout = int(vout)
        self.sequence = int(sequence)
        self.script_sig = bytes(script_sig)
        self.witness = list(witness or [])

    def outpoint(self) -> bytes:
        return bytes.fromhex(self.txid)[::-1] + struct.pack("<I", self.vout)


class RawTx:
    def __init__(self, version: int = 2, locktime: int = 0):
        self.version = int(version)
        self.locktime = int(locktime)
        self.inputs: list[TxInput] = []
        self.outputs: list[tuple[int, bytes]] = []

    def serialize(self, witness: bool = True) -> bytes:
        wit = witness and any(inp.witness for inp in self.inputs)
        b = struct.pack("<i", self.version) + (b"\x00\x01" if wit else b"") + varint(len(self.inputs))
        for inp in self.inputs:
            b += inp.outpoint() + varint(len(inp.script_sig)) + inp.script_sig + struct.pack("<I", inp.sequence)
        b += varint(len(self.outputs))
        for val, spk in self.outputs:
            b += struct.pack("<q", val) + varint(len(spk)) + spk
        if wit:
            for inp in self.inputs:
                b += varint(len(inp.witness)) + b"".join(varint(len(x)) + x for x in inp.witness)
        return b + struct.pack("<I", self.locktime)

    def txid(self) -> str:
        return sha256d(self.serialize(witness=False))[::-1].hex()

    def outputs_bytes(self) -> bytes:
        return b"".join(struct.pack("<q", val) + varint(len(spk)) + spk for val, spk in self.outputs)

    def bip143_preimage(self, index: int, script_code: bytes, amount: int, sighash_type: int = 0x01) -> bytes:
        inp = self.inputs[index]
        any_can_pay = (sighash_type & 0x80) != 0
        base_type = sighash_type & 0x1F
        prevouts = b"\x00" * 32 if any_can_pay else sha256d(b"".join(x.outpoint() for x in self.inputs))
        if not any_can_pay and base_type not in (0x02, 0x03):
            sequences = sha256d(b"".join(struct.pack("<I", x.sequence) for x in self.inputs))
        else:
            sequences = b"\x00" * 32
        if base_type not in (0x02, 0x03):
            outs = sha256d(self.outputs_bytes())
        elif base_type == 0x03 and index < len(self.outputs):
            vo_val, vo_spk = self.outputs[index]
            outs = sha256d(struct.pack("<q", vo_val) + varint(len(vo_spk)) + vo_spk)
        else:
            outs = b"\x00" * 32
        return (
            struct.pack("<i", self.version)
            + prevouts
            + sequences
            + inp.outpoint()
            + varint(len(script_code))
            + script_code
            + struct.pack("<qI", int(amount), inp.sequence)
            + outs
            + struct.pack("<II", self.locktime, int(sighash_type))
        )

    def bip143_digest(self, index: int, script_code: bytes, amount: int, sighash_type: int = 0x01) -> int:
        return int.from_bytes(sha256d(self.bip143_preimage(index, script_code, amount, sighash_type=sighash_type)), "big")


def parse_raw_tx(raw: bytes) -> RawTx:
    tx = RawTx(struct.unpack("<i", raw[:4])[0])
    seg = len(raw) >= 6 and raw[4] == 0 and raw[5] == 1
    i = 6 if seg else 4
    n, i = read_varint(raw, i)
    for _ in range(n):
        txid = raw[i : i + 32][::-1].hex()
        vout = struct.unpack("<I", raw[i + 32 : i + 36])[0]
        i += 36
        ls, i = read_varint(raw, i)
        ss = raw[i : i + ls]
        i += ls
        seq = struct.unpack("<I", raw[i : i + 4])[0]
        i += 4
        tx.inputs.append(TxInput(txid, vout, seq, ss))
    n, i = read_varint(raw, i)
    for _ in range(n):
        val = struct.unpack("<q", raw[i : i + 8])[0]
        i += 8
        ls, i = read_varint(raw, i)
        tx.outputs.append((val, raw[i : i + ls]))
        i += ls
    if seg:
        for inp in tx.inputs:
            cnt, i = read_varint(raw, i)
            for _ in range(cnt):
                ls, i = read_varint(raw, i)
                inp.witness.append(raw[i : i + ls])
                i += ls
    tx.locktime = struct.unpack("<I", raw[i : i + 4])[0]
    if i + 4 != len(raw):
        raise ValueError("Trailing bytes after transaction")
    return tx


class PinLock:
    """Self-contained Espresso PQSB `p2wsh-pins` lock and witness builder."""

    lock_type = "p2wsh-pins"

    def __init__(self, scalars: list[int], key: int, limits: tuple[int, ...], k: int, cutoff: int | None = None):
        self.s = [int(x) for x in scalars]
        self.key = int(key)
        self.D = tuple(int(x) for x in limits)
        self.k = int(k)
        self.n = len(self.s)
        self.h = len(self.D)
        self.cutoff = cutoff or math.factorial(self.h - self.k)
        self.openings = [der_sig(PQSB_R, s) for s in self.s]
        self.coms = [hash160(o) for o in self.openings]
        self.tags = [hashlib.sha256(o).digest() for o in self.openings]
        self.pub = ec_compress(ec_mul_g(self.key))
        self.script = build_p2wsh_pins_script(self.coms, self.pub, self.D, self.k)
        self.codes = [0] + separators_after(self.script)
        if len(self.codes) != self.h + 1:
            raise ValueError("Script separator count mismatch")
        self._check_setup()
        self._signed_table: list[tuple[int, int, int]] | None = None
        self._signed_keys: list[int] | None = None

    def _check_setup(self) -> None:
        _, hi = pqsb_bounds(max(self.D))
        if not all(hi < x <= (SECP256K1_N - 1) // 2 for x in self.s):
            raise ValueError("Scalar outside L < s <= (N - 1) // 2")
        if len(set(self.coms)) != self.n:
            raise ValueError("Duplicate opening commitments")
        signed = sorted(v for x in self.s for v in (x, SECP256K1_N - x))
        gaps = [b - a for a, b in zip(signed, signed[1:])] + [signed[0] + SECP256K1_N - signed[-1]]
        if min(gaps) <= 2 * hi:
            raise ValueError("Acceptance windows overlap")
        if count_script_ops(self.script) > 201:
            raise ValueError("Script exceeds 201 non-push operations")

    def level_number(self) -> int:
        for lvl, (lims, n_cnt, k_cnt) in PQSB_LEVELS.items():
            if (lims, n_cnt, k_cnt) == (self.D, self.n, self.k):
                return lvl
        return 80

    def _table(self) -> tuple[list[tuple[int, int, int]], list[int]]:
        if self._signed_table is None or self._signed_keys is None:
            self._signed_table = sorted(
                (v, j, e) for j, x in enumerate(self.s) for v, e in ((x, 1), (SECP256K1_N - x, -1))
            )
            self._signed_keys = [v for v, _, _ in self._signed_table]
        return self._signed_table, self._signed_keys

    def digests(self, tx: RawTx, amount: int) -> list[int]:
        return [tx.bip143_digest(0, self.script[at:], amount) for at in self.codes]

    def matches(self, z0: int, z1: int, d_len: int) -> list[tuple[int, int]]:
        table, keys = self._table()
        d = (z0 - z1) * PQSB_KINV % SECP256K1_N
        i = bisect.bisect_left(keys, (-d) % SECP256K1_N)
        out: list[tuple[int, int]] = []
        for t in (i - 1, i, 0, len(table) - 1):
            if 0 <= t < len(table):
                _, j, e = table[t]
                if pqsb_sign_of(z0, z1, self.s[j], d_len) == e and (j, e) not in out:
                    out.append((j, e))
        return out

    def _assign(self, cand: list[list[tuple[int, int]]]) -> list[tuple[int, int]] | None:
        out: list[tuple[int, int]] = []

        def go(i: int) -> bool:
            if i == self.h:
                entries = [j for j, _ in out]
                got = pqsb_picks(self.n, self.k, entries)
                return bool(got) and pqsb_arrangements(self.n, self.h, self.k, entries, got[1]) <= self.cutoff
            for j, e in cand[i]:
                if all(j != x for x, _ in out):
                    out.append((j, e))
                    if go(i + 1):
                        return True
                    out.pop()
            return False

        return list(out) if go(0) else None

    def try_tx(self, tx: RawTx, amount: int) -> list[tuple[int, int]] | None:
        dig: dict[int, int] = {}

        def get_d(idx: int) -> int:
            if idx not in dig:
                dig[idx] = tx.bip143_digest(0, self.script[self.codes[idx] :], amount)
            return dig[idx]

        cand: list[list[tuple[int, int]]] = [[] for _ in range(self.h)]
        for i in sorted(range(self.h), key=lambda x: self.D[x]):
            m = self.matches(get_d(i + 1), get_d(i), self.D[i])
            if not m:
                return None
            cand[i] = m
        return self._assign(cand)

    def items_ok(self, tx: RawTx, amount: int, sol: list[tuple[int, int]]) -> bool:
        dig = self.digests(tx, amount)
        return all(pqsb_items(dig[i + 1], dig[i], self.s[j], e) is not None for i, (j, e) in enumerate(sol))

    def witness(self, tx: RawTx, amount: int, sol: list[tuple[int, int]]) -> list[bytes]:
        dig = self.digests(tx, amount)
        entries = [j for j, _ in sol]
        got = pqsb_picks(self.n, self.k, entries)
        if not got:
            raise ValueError("PQSB pin constraints cannot be satisfied for solution")
        idx, tags = got
        left = pqsb_arrangements(self.n, self.h, self.k, entries, tags)
        if left > self.cutoff:
            raise ValueError(f"Solution leaves {left} arrangements (cutoff {self.cutoff})")
        groups: list[list[bytes]] = []
        for i, (j, e) in enumerate(sol):
            triple = pqsb_items(dig[i + 1], dig[i], self.s[j], e)
            if triple is None:
                raise ValueError("Degenerate zero-key ECDSA item")
            t_sig, a_pub, b_pub = triple
            groups.append(
                ([self.tags[tags[i]]] if i < self.k else [])
                + [t_sig, a_pub, self.openings[j], b_pub, encode_script_num(idx[i])]
            )
        last_sig = der_sig(*ecdsa_sign(self.key, dig[-1]))
        return [last_sig] + [x for grp in reversed(groups) for x in grp] + [self.script]

    def search_python(
        self,
        tx: RawTx,
        amount: int,
        max_tries: int | None = None,
        progress_callback=None,
    ) -> tuple[list[tuple[int, int]] | None, int]:
        tries = 0
        first = min(range(self.h), key=lambda i: self.D[i])
        n_pref, prefixes = pqsb_near_keys(self._table()[1], pqsb_bounds(self.D[first])[1])
        shift = 256 - 8 * n_pref
        sha = hashlib.sha256
        pack = struct.Struct("<II").pack
        from_bytes = int.from_bytes
        for seq in range(1, 1 << 31):
            tx.inputs[0].sequence = SEQ_NO_RELATIVE | seq
            h1 = sha(tx.bip143_preimage(0, self.script[self.codes[first] :], amount)[:-8])
            h0 = sha(tx.bip143_preimage(0, self.script[self.codes[first + 1] :], amount)[:-8])
            for lt in range(LOCKTIME_START, LOCKTIME_START + LOCKTIME_COUNT):
                tries += 1
                end = pack(lt, 1)
                x = h1.copy()
                x.update(end)
                y = h0.copy()
                y.update(end)
                z1 = from_bytes(sha(x.digest()).digest(), "big")
                z0 = from_bytes(sha(y.digest()).digest(), "big")
                if ((z1 - z0) % SECP256K1_N) >> shift in prefixes:
                    tx.locktime = lt
                    sol = self.try_tx(tx, amount)
                    if sol and self.items_ok(tx, amount, sol):
                        return sol, tries
                if progress_callback is not None and (tries & 0xFFFFF) == 0:
                    progress_callback(tries)
                if max_tries is not None and tries >= max_tries:
                    tx.locktime = lt
                    return None, tries
        return None, tries

    @classmethod
    def from_json(cls, doc: dict) -> PinLock:
        if not isinstance(doc, dict) or doc.get("lock") != "p2wsh-pins":
            raise ValueError("Vault JSON must be of type 'p2wsh-pins'")
        scalars = [int(x, 16) for x in doc["scalars"]]
        key = int(doc["key"], 16)
        limits = tuple(int(x) for x in doc["limits"])
        pins = int(doc["pins"])
        lock = cls(scalars, key, limits, pins)
        if lock.script.hex() != str(doc["script"]).strip().lower():
            raise ValueError("Vault JSON scalars/key do not reproduce its witness script")
        if doc.get("address"):
            net = normalize_network(doc.get("network") or "main")
            expected_addr = p2wsh_address(lock.script, net)
            if expected_addr.lower() != str(doc["address"]).strip().lower():
                raise ValueError("Vault JSON address does not match its witness script")
        return lock


def pqsb_tags_events(sched: str, sizes: str) -> tuple[list[list], dict[int, list[int]], int]:
    m = [2 if c == "2" else 3 for c in sizes]
    st: list[tuple[int, int]] = []
    ev: list[list] = []
    pos = 0
    copies: dict[int, dict[int, int]] = {}
    for c in sched:
        if c in PQSB_TAGS_GROUPS:
            g = PQSB_TAGS_GROUPS.index(c)
            st.extend((g, j) for j in range(m[g]))
            ev.append(["T", g, None, len(st), None])
        elif c == "l":
            if not st:
                raise ValueError("Schedule lookup has no active group")
            g, j = st.pop()
            ev.append(["l", g, j, len(st), pos])
            copies.setdefault(g, {})[j] = pos
            pos += 1
        elif c == "f":
            ev.append(["f", None, None, len(st), pos])
            pos += 1
        else:
            raise ValueError(f"Unsupported schedule symbol: {c!r}")
    if st:
        raise ValueError("Schedule has unconsumed group lookups")
    return ev, {g: [copies[g][j] for j in range(m[g])] for g in copies}, pos


def pqsb_tags_check_schedule(sched: str, sizes: str) -> None:
    if not isinstance(sched, str) or not isinstance(sizes, str):
        raise ValueError("schedule and joins must be strings")
    if not (1 <= len(sizes) <= len(PQSB_TAGS_GROUPS)) or any(c not in ("2", "3", "4") for c in sizes):
        raise ValueError("joins must contain 1..4 digits from {'2', '3', '4'}")
    if [c for c in sched if c in PQSB_TAGS_GROUPS] != list(PQSB_TAGS_GROUPS[: len(sizes)]):
        raise ValueError("schedule group tags must appear once in ABCD order")
    pqsb_tags_events(sched, sizes)


def pqsb_tags_join(kind: str, w: list[int]) -> int:
    if kind == "2":
        return abs(w[0] - w[1])
    if kind == "3":
        return w[0] + w[1] - w[2]
    if kind == "4":
        return w[0] - w[1] + w[2]
    raise ValueError(f"Unsupported join kind: {kind!r}")


def build_p2wsh_tags_script(
    coms: list[bytes],
    pub33: bytes,
    limits: tuple[int, ...],
    sched: str,
    sizes: str,
) -> bytes:
    pqsb_tags_check_schedule(sched, sizes)
    ev, cp, h = pqsb_tags_events(sched, sizes)
    if h != len(limits):
        raise ValueError("Schedule position count does not match limits length")
    n = len(coms)
    g_cnt = len(sizes)
    if n <= h + g_cnt:
        raise ValueError("Not enough commitments for positions and group tags")

    # Group tags sit right above the ordinary signature on the witness stack, sorted by group label.
    below: list[tuple] = [("tag", g) for g in sorted(cp)]
    for i in reversed(range(h)):
        below += [("T", i), ("A", i), ("H", i), ("B", i), ("idx", i)]
    copies: list[tuple[int, int]] = []
    pool = n

    def depth(label: tuple, extra: int = 0) -> int:
        return extra + len(copies) + pool + len(below) - 1 - below.index(label)

    join_ops = {
        "2": b"\x6e\x94\x90",  # OP_2DUP OP_SUB OP_ABS
        "3": b"\x6f\x94\x93",  # OP_3DUP OP_SUB OP_ADD
        "4": b"\x6f\x94\x94",  # OP_3DUP OP_SUB OP_SUB
    }

    s = bytearray()
    for j in range(n, 0, -1):
        s += push_script_data(coms[j - 1])

    for typ, g, j, above, p in ev:
        if typ == "T":
            assert g is not None
            for k_idx, pos_q in enumerate(cp[g]):
                s += push_script_num(depth(("idx", pos_q), k_idx)) + b"\x7a"  # OP_ROLL
                below.remove(("idx", pos_q))
            s += join_ops[sizes[g]]
            copies.extend((g, jj) for jj in range(len(cp[g])))
            s += b"\x7a"  # OP_ROLL
            pool -= 1
            s += push_script_num(depth(("tag", g), 1)) + b"\x7a\xa6\x88"  # OP_ROLL OP_RIPEMD160 OP_EQUALVERIFY
            below.remove(("tag", g))
        else:
            assert p is not None
            if typ == "l":
                copies.pop()
            else:
                s += push_script_num(depth(("idx", p))) + b"\x7a"  # OP_ROLL
                below.remove(("idx", p))
            s += b"\x7a"  # OP_ROLL
            pool -= 1
            s += push_script_num(depth(("H", p), 1)) + b"\x79\xa9\x88"  # OP_PICK OP_HASH160 OP_EQUALVERIFY

    s += (b"\x6d" * (pool // 2)) + (b"\x75" * (pool % 2))
    for i in range(h):
        s += b"\x78" + push_script_num(3) + b"\x79\xad"
        s += push_script_num(3) + b"\x79\x82" + push_script_num(limits[i]) + b"\x88\x78\xad"
        s += b"\xab\xad\xad"
    return bytes(s + push_script_data(pub33) + b"\xac")


def _pqsb_tags_prep(sched: str, sizes: str):
    ev, cp, h = pqsb_tags_events(sched, sizes)
    at_t = {g: i for i, (t, g, *_) in enumerate(ev) if t == "T"}
    last = {g: max(i for i, (t, gg, *_) in enumerate(ev) if t == "l" and gg == g) for g in cp}
    inner = {g: all(t != "T" for t, *_ in ev[at_t[g] + 1 : last[g]]) for g in cp}
    return ev, cp, h, last, inner


def pqsb_solve_tags(n: int, sched: str, sizes: str, by_pos: tuple[int, ...] | list[int]):
    ev, cp, h, last, inner = _pqsb_tags_prep(sched, sizes)
    opens = set(by_pos)

    def go(i: int, pool: list[int], trank: dict, w: list[int | None], tags: dict[int, int]):
        if i == len(ev):
            return tags, [int(x) for x in w]  # type: ignore[arg-type]
        typ, g, j, above, p = ev[i]
        if typ == "T":
            if inner[g]:
                cands: list[int] = []
                pp = list(pool)
                r0: dict[int, int] = {}
                oo: dict[int, int] = {}
                ab: dict[int, int] = {}
                for k_idx in range(i + 1, last[g] + 1):
                    t2, _g2, j2, a2, p2 = ev[k_idx]
                    o = by_pos[p2]
                    if o not in pp:
                        return None
                    if t2 == "l":
                        r0[j2] = pp.index(o)
                        oo[j2] = o
                        ab[j2] = a2
                    pp.remove(o)
                m = len(cp[g])
                for mask in range(1 << m):
                    r_val = pqsb_tags_join(
                        sizes[g],
                        [r0[q] - ((mask >> q) & 1) + ab[q] for q in range(m)],
                    ) - above
                    if 0 <= r_val < len(pool):
                        t_cand = pool[r_val]
                        if t_cand not in opens and all((t_cand < oo[q]) == bool((mask >> q) & 1) for q in range(m)):
                            cands.append(t_cand)
            else:
                cands = [t_cand for t_cand in pool if t_cand not in opens]
            for t_cand in cands:
                p2 = list(pool)
                r_idx = p2.index(t_cand)
                p2.remove(t_cand)
                got = go(i + 1, p2, {**trank, g: (r_idx, above)}, w, {**tags, g: t_cand})
                if got:
                    return got
            return None
        o = by_pos[p]
        if o not in pool:
            return None
        w2 = list(w)
        w2[p] = pool.index(o) + above
        p2 = list(pool)
        p2.remove(o)
        if typ == "l" and i == last[g]:
            r_idx, ab_val = trank[g]
            if pqsb_tags_join(sizes[g], [int(w2[q]) for q in cp[g]]) - ab_val != r_idx:  # type: ignore[arg-type]
                return None
        return go(i + 1, p2, trank, w2, tags)

    return go(0, list(range(n)), {}, [None] * h, {})


def pqsb_tags_arrangements(
    n: int,
    sched: str,
    sizes: str,
    opens: list[int] | set[int],
    tags: list[int] | set[int],
    cap: int = 1_000_000,
) -> int:
    ev, cp, h, last, _inner = _pqsb_tags_prep(sched, sizes)
    found = 0

    def go(i: int, pool: list[int], usedo: frozenset[int], usedt: frozenset[int], trank: dict, w: list[int | None]) -> None:
        nonlocal found
        if found > cap:
            return
        if i == len(ev):
            found += 1
            return
        typ, g, _j, above, p = ev[i]
        if typ == "T":
            for t_cand in tags:
                if t_cand in usedt or t_cand not in pool:
                    continue
                p2 = list(pool)
                r_idx = p2.index(t_cand)
                p2.remove(t_cand)
                go(i + 1, p2, usedo, usedt | {t_cand}, {**trank, g: (r_idx, above)}, w)
            return
        for o_cand in opens:
            if o_cand in usedo or o_cand not in pool:
                continue
            w2 = list(w)
            w2[p] = pool.index(o_cand) + above
            if typ == "l" and i == last[g]:
                r_idx, ab_val = trank[g]
                if pqsb_tags_join(sizes[g], [int(w2[q]) for q in cp[g]]) - ab_val != r_idx:  # type: ignore[arg-type]
                    continue
            p2 = list(pool)
            p2.remove(o_cand)
            go(i + 1, p2, usedo | {o_cand}, usedt, trank, w2)

    go(0, list(range(n)), frozenset(), frozenset(), {}, [None] * h)
    return found


class TagLock:
    """Self-contained Espresso PQSB `p2wsh-tags` lock and witness builder."""

    lock_type = "p2wsh-tags"

    def __init__(
        self,
        scalars: list[int],
        key: int,
        limits: tuple[int, ...],
        schedule: str,
        joins: str,
        cutoff: int,
    ):
        pqsb_tags_check_schedule(schedule, joins)
        if not isinstance(cutoff, int) or isinstance(cutoff, bool) or cutoff < 1:
            raise ValueError("cap (cutoff) must be a positive integer")
        self.s = [int(x) for x in scalars]
        self.key = int(key)
        self.D = tuple(int(x) for x in limits)
        self.sched = str(schedule)
        self.sizes = str(joins)
        self.cutoff = int(cutoff)
        self.groups = len(self.sizes)
        self.n = len(self.s)
        self.h = len(self.D)
        self.openings = [der_sig(PQSB_R, s) for s in self.s]
        self.coms = [hash160(o) for o in self.openings]
        self.tags = [hashlib.sha256(o).digest() for o in self.openings]
        self.pub = ec_compress(ec_mul_g(self.key))
        self.script = build_p2wsh_tags_script(self.coms, self.pub, self.D, self.sched, self.sizes)
        self.codes = [0] + separators_after(self.script)
        if len(self.codes) != self.h + 1:
            raise ValueError("Script separator count mismatch")
        self._check_setup()
        self._signed_table: list[tuple[int, int, int]] | None = None
        self._signed_keys: list[int] | None = None

    def _check_setup(self) -> None:
        _, hi = pqsb_bounds(max(self.D))
        if not all(hi < x <= (SECP256K1_N - 1) // 2 for x in self.s):
            raise ValueError("Scalar outside L < s <= (N - 1) // 2")
        if len(set(self.coms)) != self.n:
            raise ValueError("Duplicate opening commitments")
        signed = sorted(v for x in self.s for v in (x, SECP256K1_N - x))
        gaps = [b - a for a, b in zip(signed, signed[1:])] + [signed[0] + SECP256K1_N - signed[-1]]
        if min(gaps) <= 2 * hi:
            raise ValueError("Acceptance windows overlap")
        if count_script_ops(self.script) > 201:
            raise ValueError("Script exceeds 201 non-push operations")

    def level_number(self) -> int:
        for lvl, (lims, n_cnt, sched, joins, cap) in PQSB_TAGS_LEVELS.items():
            if (lims, n_cnt, sched, joins, cap) == (self.D, self.n, self.sched, self.sizes, self.cutoff):
                return lvl
        return 80

    def _table(self) -> tuple[list[tuple[int, int, int]], list[int]]:
        if self._signed_table is None or self._signed_keys is None:
            self._signed_table = sorted(
                (v, j, e) for j, x in enumerate(self.s) for v, e in ((x, 1), (SECP256K1_N - x, -1))
            )
            self._signed_keys = [v for v, _, _ in self._signed_table]
        return self._signed_table, self._signed_keys

    def digests(self, tx: RawTx, amount: int) -> list[int]:
        return [tx.bip143_digest(0, self.script[at:], amount) for at in self.codes]

    def matches(self, z0: int, z1: int, d_len: int) -> list[tuple[int, int]]:
        table, keys = self._table()
        d = (z0 - z1) * PQSB_KINV % SECP256K1_N
        i = bisect.bisect_left(keys, (-d) % SECP256K1_N)
        out: list[tuple[int, int]] = []
        for t in (i - 1, i, 0, len(table) - 1):
            if 0 <= t < len(table):
                _, j, e = table[t]
                if pqsb_sign_of(z0, z1, self.s[j], d_len) == e and (j, e) not in out:
                    out.append((j, e))
        return out

    def plan(self, entries: tuple[int, ...] | list[int]):
        got = pqsb_solve_tags(self.n, self.sched, self.sizes, entries)
        if not got:
            return None
        tags, w = got
        arr = pqsb_tags_arrangements(self.n, self.sched, self.sizes, list(entries), list(tags.values()), self.cutoff)
        return tags, w, arr

    def _assign(self, cand: list[list[tuple[int, int]]]) -> list[tuple[int, int]] | None:
        out: list[tuple[int, int]] = []

        def go(i: int) -> bool:
            if i == self.h:
                got = self.plan(tuple(j for j, _ in out))
                return bool(got) and got[2] <= self.cutoff
            for j, e in cand[i]:
                if all(j != x for x, _ in out):
                    out.append((j, e))
                    if go(i + 1):
                        return True
                    out.pop()
            return False

        return list(out) if go(0) else None

    def try_tx(self, tx: RawTx, amount: int) -> list[tuple[int, int]] | None:
        dig: dict[int, int] = {}

        def get_d(idx: int) -> int:
            if idx not in dig:
                dig[idx] = tx.bip143_digest(0, self.script[self.codes[idx] :], amount)
            return dig[idx]

        cand: list[list[tuple[int, int]]] = [[] for _ in range(self.h)]
        for i in sorted(range(self.h), key=lambda x: self.D[x]):
            m = self.matches(get_d(i + 1), get_d(i), self.D[i])
            if not m:
                return None
            cand[i] = m
        return self._assign(cand)

    def items_ok(self, tx: RawTx, amount: int, sol: list[tuple[int, int]]) -> bool:
        dig = self.digests(tx, amount)
        return all(pqsb_items(dig[i + 1], dig[i], self.s[j], e) is not None for i, (j, e) in enumerate(sol))

    def witness(self, tx: RawTx, amount: int, sol: list[tuple[int, int]]) -> list[bytes]:
        dig = self.digests(tx, amount)
        got = self.plan(tuple(j for j, _ in sol))
        if not got:
            raise ValueError("PQSB tag constraints cannot be satisfied for solution")
        tags, w, left = got
        if left > self.cutoff:
            raise ValueError(f"Solution leaves {left} arrangements (cutoff {self.cutoff})")
        groups: list[list[bytes]] = []
        for i, (j, e) in enumerate(sol):
            triple = pqsb_items(dig[i + 1], dig[i], self.s[j], e)
            if triple is None:
                raise ValueError("Degenerate zero-key ECDSA item")
            t_sig, a_pub, b_pub = triple
            groups.append([t_sig, a_pub, self.openings[j], b_pub, encode_script_num(w[i])])
        last_sig = der_sig(*ecdsa_sign(self.key, dig[-1]))
        return (
            [last_sig]
            + [self.tags[tags[g]] for g in sorted(tags)]
            + [x for grp in reversed(groups) for x in grp]
            + [self.script]
        )

    def search_python(
        self,
        tx: RawTx,
        amount: int,
        max_tries: int | None = None,
        progress_callback=None,
    ) -> tuple[list[tuple[int, int]] | None, int]:
        tries = 0
        first = min(range(self.h), key=lambda i: self.D[i])
        n_pref, prefixes = pqsb_near_keys(self._table()[1], pqsb_bounds(self.D[first])[1])
        shift = 256 - 8 * n_pref
        sha = hashlib.sha256
        pack = struct.Struct("<II").pack
        from_bytes = int.from_bytes
        for seq in range(1, 1 << 31):
            tx.inputs[0].sequence = SEQ_NO_RELATIVE | seq
            h1 = sha(tx.bip143_preimage(0, self.script[self.codes[first] :], amount)[:-8])
            h0 = sha(tx.bip143_preimage(0, self.script[self.codes[first + 1] :], amount)[:-8])
            for lt in range(LOCKTIME_START, LOCKTIME_START + LOCKTIME_COUNT):
                tries += 1
                end = pack(lt, 1)
                x = h1.copy()
                x.update(end)
                y = h0.copy()
                y.update(end)
                z1 = from_bytes(sha(x.digest()).digest(), "big")
                z0 = from_bytes(sha(y.digest()).digest(), "big")
                if ((z1 - z0) % SECP256K1_N) >> shift in prefixes:
                    tx.locktime = lt
                    sol = self.try_tx(tx, amount)
                    if sol and self.items_ok(tx, amount, sol):
                        return sol, tries
                if progress_callback is not None and (tries & 0xFFFFF) == 0:
                    progress_callback(tries)
                if max_tries is not None and tries >= max_tries:
                    tx.locktime = lt
                    return None, tries
        return None, tries

    @classmethod
    def from_json(cls, doc: dict) -> TagLock:
        if not isinstance(doc, dict) or doc.get("lock") != "p2wsh-tags":
            raise ValueError("Vault JSON must be of type 'p2wsh-tags'")
        scalars = [int(x, 16) for x in doc["scalars"]]
        key = int(doc["key"], 16)
        limits = tuple(int(x) for x in doc["limits"])
        schedule = str(doc["schedule"])
        joins = str(doc["joins"])
        cap = int(doc["cap"])
        lock = cls(scalars, key, limits, schedule, joins, cap)
        if lock.script.hex() != str(doc["script"]).strip().lower():
            raise ValueError("Vault JSON scalars/key do not reproduce its witness script")
        if doc.get("address"):
            net = normalize_network(doc.get("network") or "main")
            expected_addr = p2wsh_address(lock.script, net)
            if expected_addr.lower() != str(doc["address"]).strip().lower():
                raise ValueError("Vault JSON address does not match its witness script")
        return lock


def load_pqsb_lock_from_json(doc: dict) -> PinLock | TagLock:
    if not isinstance(doc, dict):
        raise ValueError("Vault JSON must be a dictionary")
    lt = str(doc.get("lock") or "").strip()
    if lt == "p2wsh-tags":
        return TagLock.from_json(doc)
    if lt == "p2wsh-pins":
        return PinLock.from_json(doc)
    raise ValueError(f"Unsupported PQSB vault lock type: {lt!r} (expected 'p2wsh-tags' or 'p2wsh-pins')")


def derive_preopen_ephemeral_seckey(vault_script: bytes, vault_key32: bytes, vault_outpoint: str) -> bytes:
    """Deterministically derive an isolated 32-byte secp256k1 ephemeral bridge key from vault secrets & outpoint."""
    if not isinstance(vault_script, (bytes, bytearray)) or len(vault_script) < 400:
        raise ValueError("Invalid vault_script for ephemeral bridge key derivation")
    if not isinstance(vault_key32, (bytes, bytearray)) or len(vault_key32) != 32:
        raise ValueError("vault_key32 must be 32 bytes")
    op_clean = str(vault_outpoint or "").strip().lower()
    if ":" not in op_clean:
        raise ValueError("Invalid vault_outpoint format")
    msg = hashlib.sha256(bytes(vault_script)).digest() + bytes(vault_key32) + op_clean.encode("ascii")
    digest = hmac.new(PREOPEN_EPHEMERAL_DOMAIN, msg, hashlib.sha256).digest()
    scalar = (int.from_bytes(digest, "big") % (SECP256K1_N - 1)) + 1
    return scalar.to_bytes(32, "big")


def build_preopen_bridge_script(
    seller_eph_pub33: bytes,
    otc_cosign_pub33: bytes,
    csv_blocks: int = PREOPEN_BRIDGE_CSV_BLOCKS,
) -> bytes:
    """Build 113-byte 2-of-2 + CSV (default 144 blocks) trustless unilateral self-rescue P2WSH bridge script."""
    if len(seller_eph_pub33) != 33 or seller_eph_pub33[0] not in (0x02, 0x03):
        raise ValueError("seller_eph_pub33 must be 33-byte compressed secp256k1 pubkey")
    if len(otc_cosign_pub33) != 33 or otc_cosign_pub33[0] not in (0x02, 0x03):
        raise ValueError("otc_cosign_pub33 must be 33-byte compressed secp256k1 pubkey")
    csv_int = int(csv_blocks)
    if not (1 <= csv_int <= 65535):
        raise ValueError("csv_blocks must be in 1..65535")
    return (
        b"\x63"
        + push_script_data(seller_eph_pub33)
        + b"\xad"
        + push_script_data(otc_cosign_pub33)
        + b"\xac"
        + b"\x67"
        + push_script_num(csv_int)
        + b"\xb2\x75"
        + push_script_data(seller_eph_pub33)
        + b"\xac"
        + b"\x68"
    )


# ---- Optional native QSBJOB3 solver interop ----
_SHA_K = [
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3, 0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13, 0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208, 0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
]
_M32 = 0xFFFFFFFF


def _sha256_compress(state: list[int] | tuple[int, ...], block: bytes, rounds: int = 64) -> tuple[int, ...]:
    w = list(struct.unpack(">16I", block)) if rounds == 64 else list(struct.unpack(f">{rounds}I", block[: 4 * rounds]))
    for i in range(16, rounds):
        x, y = w[i - 15], w[i - 2]
        w.append(
            (
                w[i - 16]
                + (((x >> 7) | (x << 25)) ^ ((x >> 18) | (x << 14)) ^ (x >> 3))
                + w[i - 7]
                + (((y >> 17) | (y << 15)) ^ ((y >> 19) | (y << 13)) ^ (y >> 10))
            )
            & _M32
        )
    a, b, c, d, e, f, g, h = state
    for k, x in zip(_SHA_K, w):
        t1 = h + (((e >> 6) | (e << 26)) ^ ((e >> 11) | (e << 21)) ^ ((e >> 25) | (e << 7))) + (g ^ (e & (f ^ g))) + k + x
        t2 = (((a >> 2) | (a << 30)) ^ ((a >> 13) | (a << 19)) ^ ((a >> 22) | (a << 10))) + ((a & b) | (c & (a | b)))
        h, g, f, e, d, c, b, a = g, f, e, (d + t1) & _M32, c, b, a, (t1 + t2) & _M32
    return a, b, c, d, e, f, g, h


def _sha256_midstate(data: bytes) -> list[int]:
    s = [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19]
    for off in range(0, len(data), 64):
        s = [(x + y) & _M32 for x, y in zip(s, _sha256_compress(s, data[off : off + 64]))]
    return s


def _limbs256(v: int) -> bytes:
    return struct.pack("<4Q", *[(v >> (64 * i)) & 0xFFFFFFFFFFFFFFFF for i in range(4)])


def _digest_block(pre: bytes) -> bytes:
    cut = (len(pre) - 8) // 64 * 64
    mid = _sha256_midstate(pre[:cut])
    at = len(pre) - 8 - cut
    return (
        struct.pack("<8I", *mid)
        + struct.pack("<QII", len(pre), len(pre) - cut, at)
        + struct.pack("<8I", *_sha256_compress(mid, pre[cut:], at // 4))
        + pre[cut:]
    )


def build_qsbjob3_bytes(lock: PinLock | TagLock, tx: RawTx, amount: int, start: int = LOCKTIME_START, count: int = LOCKTIME_COUNT) -> bytes:
    order = sorted(range(lock.h), key=lambda i: lock.D[i])
    out = b"QSBJOB3\0" + struct.pack("<4I", 4, 1, 0, 1) + bytes(200) + struct.pack("<IIQ", lock.h, start, count)
    out += struct.pack("<II", lock.n, 1 | 4 | 8)
    out += b"".join(_limbs256(x) for x in lock.s) + _limbs256(PQSB_KINV)
    targets = sorted((v % SECP256K1_N, j) for j, x in enumerate(lock.s) for v in (x, -x))
    out += struct.pack("<I", len(targets)) + b"".join(_limbs256(v) + struct.pack("<I", j) for v, j in targets)
    out += struct.pack("<I", lock.h + 1)
    for i in order:
        a, hi = pqsb_bounds(lock.D[i])
        out += _limbs256(hi) + _limbs256(a - 1) + struct.pack("<II", i, i + 1)
    return out + b"".join(_digest_block(tx.bip143_preimage(0, lock.script[at:], amount)) for at in lock.codes)


def discover_native_solver(explicit_path: str | None = None) -> str | None:
    """Locate an optional external native QSBJOB3 solver binary (via --solver, PQSB_SOLVER_BIN, or PATH)."""
    if explicit_path:
        p = os.path.abspath(explicit_path)
        if os.path.isfile(p):
            return p
        raise FileNotFoundError(f"Configured PQSB native solver binary not found: {explicit_path}")
    env_p = os.environ.get("PQSB_SOLVER_BIN", "").strip()
    if env_p and os.path.isfile(env_p):
        return os.path.abspath(env_p)
    for name in ("pqsb-search", "pqsb_search"):
        found = shutil.which(name)
        if found and os.path.isfile(found):
            return os.path.abspath(found)
    return None


def _secure_job_temp_dir() -> str | None:
    if os.name != "nt" and os.path.isdir("/dev/shm") and os.access("/dev/shm", os.W_OK | os.X_OK):
        return "/dev/shm"
    return None


def _secure_wipe_and_unlink(path: str) -> None:
    try:
        if os.path.isfile(path):
            size = os.path.getsize(path)
            if size > 0:
                with open(path, "r+b", buffering=0) as wf:
                    wf.write(b"\x00" * size)
                    wf.flush()
                    os.fsync(wf.fileno())
    except OSError:
        pass
    try:
        os.unlink(path)
    except OSError:
        pass


def solve_with_native_binary(lock: PinLock | TagLock, tx: RawTx, amount: int, solver_bin: str) -> tuple[list[tuple[int, int]], int, float]:
    is_cpu_bin = os.path.basename(solver_bin).lower().replace(".exe", "").endswith("_cpu")
    batch = 1 << 20 if is_cpu_bin else 1 << 24
    max_hits = 64
    tries = 0
    seconds = 0.0
    seq = 1
    lt_start = LOCKTIME_START
    lt_end = LOCKTIME_START + LOCKTIME_COUNT
    shm_dir = _secure_job_temp_dir()
    while True:
        tx.inputs[0].sequence = SEQ_NO_RELATIVE | seq
        job_bytes = build_qsbjob3_bytes(lock, tx, amount, start=lt_start, count=lt_end - lt_start)
        fd, job_path = tempfile.mkstemp(prefix="pqsb_", suffix=".qsbjob", dir=shm_dir)
        try:
            if os.name != "nt":
                try:
                    os.fchmod(fd, 0o600)
                except OSError:
                    pass
            with os.fdopen(fd, "wb") as fh:
                fh.write(job_bytes)
                fh.flush()
        except Exception:
            _secure_wipe_and_unlink(job_path)
            raise
        try:
            cmd = [solver_bin, job_path, "--max-hits", str(max_hits)]
            if is_cpu_bin:
                cmd += ["--threads", str(os.cpu_count() or 1), "--batch", str(batch)]
            else:
                cmd += ["--batch", str(batch)]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=3600)
            if proc.returncode != 0:
                raise RuntimeError(f"Native PQSB solver failed ({proc.returncode}): {proc.stderr.strip()}")
            lines = [ln.split() for ln in proc.stdout.splitlines() if ln.strip()]
        finally:
            _secure_wipe_and_unlink(job_path)
        for parts in lines:
            if parts[0] == "DONE":
                kv = dict(w.split("=") for w in parts[1:] if "=" in w)
                tries += int(kv.get("searched", 0))
                seconds += float(kv.get("seconds", 0.0))
        hit_lts: list[int] = []
        for parts in lines:
            if parts[0] == "HIT":
                kv = dict(w.split("=") for w in parts[1:] if "=" in w)
                lt = int(kv["b"])
                hit_lts.append(lt)
                tx.inputs[0].sequence = SEQ_NO_RELATIVE | seq
                tx.locktime = lt
                sol = lock.try_tx(tx, amount)
                if sol and lock.items_ok(tx, amount, sol):
                    return sol, tries, seconds
        if len(hit_lts) >= max_hits:
            lt_start = max(lt_start + 1, max(hit_lts) + 1)
            if lt_start >= lt_end:
                seq += 1
                lt_start = LOCKTIME_START
        else:
            seq += 1
            lt_start = LOCKTIME_START
