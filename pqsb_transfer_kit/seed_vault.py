"""Deterministic 32-byte seed expansion to PQSB (`p2wsh-pins` & `p2wsh-tags`) vaults and encrypted `otcvault1:` rescue code codec."""
from __future__ import annotations

import base64
import hashlib
import os
import struct

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .crypto_primitives import (
    PQSB_LEVELS,
    PQSB_TAGS_LEVELS,
    SECP256K1_N,
    PinLock,
    TagLock,
    load_pqsb_lock_from_json,
    normalize_network,
    p2wsh_address,
)

RESCUE_CODE_VERSION = 1
RESCUE_CODE_VERSION_TAGS = 2
RESCUE_PBKDF2_ITERATIONS = 600_000
RESCUE_AAD = b"OTCVAULT1"
MIN_PASSPHRASE_CHARS = 6

NET_TO_CODE = {
    "main": 1,
    "mainnet": 1,
    "regtest": 2,
    "signet": 3,
    "test": 4,
    "testnet": 4,
}

CODE_TO_NET = {
    1: "main",
    2: "regtest",
    3: "signet",
    4: "test",
}

STANDARD_VAULT_JSON_KEYS = (
    "lock",
    "network",
    "limits",
    "pins",
    "scalars",
    "key",
    "script",
    "address",
    "spent_by",
)

STANDARD_TAGS_VAULT_JSON_KEYS = (
    "lock",
    "network",
    "limits",
    "schedule",
    "joins",
    "cap",
    "scalars",
    "key",
    "script",
    "address",
    "spent_by",
)


def _coerce_seed32(seed32: bytes | bytearray | memoryview) -> bytes:
    if not isinstance(seed32, (bytes, bytearray, memoryview)):
        raise TypeError("seed32 must be 32 raw bytes")
    raw = bytes(seed32)
    if len(raw) != 32:
        raise ValueError(f"seed32 must be exactly 32 bytes (got {len(raw)})")
    return raw


def prf_block(seed32: bytes, label_ascii: str, ctr: int) -> bytes:
    """Domain-separated SHA-256 PRF block: SHA256(seed32 || utf8(label) || uint32_be(ctr))."""
    raw_seed = _coerce_seed32(seed32)
    if ctr < 0 or ctr > 0xFFFFFFFF:
        raise ValueError("PRF counter out of uint32 range")
    return hashlib.sha256(raw_seed + label_ascii.encode("utf-8") + struct.pack(">I", ctr)).digest()


def det_below(seed32: bytes, label_ascii: str, stream_state: dict, max_exclusive: int) -> int:
    """Unbiased rejection sampling from a stateful domain-separated SHA-256 byte stream."""
    raw_seed = _coerce_seed32(seed32)
    max_int = int(max_exclusive)
    if max_int <= 0:
        raise ValueError("max_exclusive must be >= 1")
    if max_int == 1:
        return 0

    bit_len = max_int.bit_length()
    byte_len = (bit_len + 7) // 8
    mask = (1 << bit_len) - 1

    buf = bytes(stream_state.get("buf", b""))
    ctr = int(stream_state.get("ctr", 0))

    while True:
        while len(buf) < byte_len:
            buf += prf_block(raw_seed, label_ascii, ctr)
            ctr += 1
        chunk = buf[:byte_len]
        buf = buf[byte_len:]
        v = int.from_bytes(chunk, "big") & mask
        if v < max_int:
            stream_state["buf"] = buf
            stream_state["ctr"] = ctr
            return v


def derive_pin_lock_vault_from_seed(seed32: bytes, level: int = 80, network: str = "main") -> dict:
    """Deterministically expand a 32-byte seed into a standard Espresso `p2wsh-pins` vault JSON object.

    Note: `seed32` is NEVER included in the returned dictionary so exported `.json` files remain
    100% compatible with standard PQSB lock files.
    """
    raw_seed = _coerce_seed32(seed32)
    lvl = int(level)
    if lvl not in PQSB_LEVELS:
        raise ValueError(f"Unsupported PQSB security level: {level} (expected one of {sorted(PQSB_LEVELS)})")
    net_norm = normalize_network(network)

    limits, n, k = PQSB_LEVELS[lvl]
    max_limit = max(limits)
    hi_window = (1 << (8 * (max_limit - 28) - 1)) - 1
    lo = hi_window + 1
    hi = ((SECP256K1_N - 1) >> 1) - hi_window
    width = (hi - lo + 1) // n
    spread = width - 2 * hi_window - 1
    if spread < (1 << 200):
        raise ValueError("Cell spread below 2^200 safety threshold")

    cells = list(range(n))
    shuffle_state: dict = {"buf": b"", "ctr": 0}
    for i in range(n - 1, 0, -1):
        j = det_below(raw_seed, "PQSB_SEED_V1:shuffle", shuffle_state, i + 1)
        cells[i], cells[j] = cells[j], cells[i]

    scalar_state: dict = {"buf": b"", "ctr": 0}
    scalars = [lo + c * width + det_below(raw_seed, "PQSB_SEED_V1:scalars", scalar_state, spread) for c in cells]

    key_state: dict = {"buf": b"", "ctr": 0}
    key = 1 + det_below(raw_seed, "PQSB_SEED_V1:ecdsa_key", key_state, SECP256K1_N - 1)

    lock = PinLock(scalars, key, limits, k)
    addr = p2wsh_address(lock.script, net_norm)

    return {
        "lock": "p2wsh-pins",
        "network": net_norm,
        "limits": list(limits),
        "pins": k,
        "scalars": [f"{x:064x}" for x in scalars],
        "key": f"{key:064x}",
        "script": lock.script.hex(),
        "address": addr,
        "spent_by": None,
    }


def derive_tag_lock_vault_from_seed(seed32: bytes, level: int = 80, network: str = "main") -> dict:
    """Deterministically expand a 32-byte seed into a standard Espresso PQSB `p2wsh-tags` vault JSON object."""
    raw_seed = _coerce_seed32(seed32)
    lvl = int(level)
    if lvl not in PQSB_TAGS_LEVELS:
        raise ValueError(f"Unsupported PQSB tags security level: {level} (expected one of {sorted(PQSB_TAGS_LEVELS)})")
    net_norm = normalize_network(network)

    limits, n, schedule, joins, cap = PQSB_TAGS_LEVELS[lvl]
    max_limit = max(limits)
    hi_window = (1 << (8 * (max_limit - 28) - 1)) - 1
    lo = hi_window + 1
    hi = ((SECP256K1_N - 1) >> 1) - hi_window
    width = (hi - lo + 1) // n
    spread = width - 2 * hi_window - 1
    if spread < (1 << 200):
        raise ValueError("Cell spread below 2^200 safety threshold")

    cells = list(range(n))
    shuffle_state: dict = {"buf": b"", "ctr": 0}
    for i in range(n - 1, 0, -1):
        j = det_below(raw_seed, "PQSB_TAGS_SEED_V2:shuffle", shuffle_state, i + 1)
        cells[i], cells[j] = cells[j], cells[i]

    scalar_state: dict = {"buf": b"", "ctr": 0}
    scalars = [lo + c * width + det_below(raw_seed, "PQSB_TAGS_SEED_V2:scalars", scalar_state, spread) for c in cells]

    key_state: dict = {"buf": b"", "ctr": 0}
    key = 1 + det_below(raw_seed, "PQSB_TAGS_SEED_V2:ecdsa_key", key_state, SECP256K1_N - 1)

    lock = TagLock(scalars, key, limits, schedule, joins, cap)
    addr = p2wsh_address(lock.script, net_norm)

    return {
        "lock": "p2wsh-tags",
        "network": net_norm,
        "limits": list(limits),
        "schedule": schedule,
        "joins": joins,
        "cap": cap,
        "scalars": [f"{x:064x}" for x in scalars],
        "key": f"{key:064x}",
        "script": lock.script.hex(),
        "address": addr,
        "spent_by": None,
    }


def derive_vault_from_seed(
    seed32: bytes,
    level: int = 80,
    network: str = "main",
    lock_type: str = "p2wsh-pins",
) -> dict:
    lt = str(lock_type or "p2wsh-pins").strip().lower()
    if lt == "p2wsh-tags":
        return derive_tag_lock_vault_from_seed(seed32, level=level, network=network)
    if lt == "p2wsh-pins":
        return derive_pin_lock_vault_from_seed(seed32, level=level, network=network)
    raise ValueError(f"Unsupported PQSB lock_type: {lock_type!r}")


def export_clean_vault_json(vault_or_decoded: dict) -> dict:
    """Return a strictly sanitized standard `p2wsh-pins` or `p2wsh-tags` JSON dict guaranteed free of `seed32`."""
    src = vault_or_decoded.get("vault") if isinstance(vault_or_decoded.get("vault"), dict) else vault_or_decoded
    if not isinstance(src, dict) or src.get("lock") not in ("p2wsh-pins", "p2wsh-tags"):
        raise ValueError("Input does not contain a valid PQSB vault object (p2wsh-pins or p2wsh-tags)")
    key_order = STANDARD_TAGS_VAULT_JSON_KEYS if src.get("lock") == "p2wsh-tags" else STANDARD_VAULT_JSON_KEYS
    clean = {k: src.get(k) for k in key_order}
    assert "seed" not in clean and "seed32" not in clean and "seed_hex" not in clean
    # Cryptographically verify that scalars + key reproduce script & address
    load_pqsb_lock_from_json(clean)
    return clean


def encode_rescue_code(
    seed32: bytes,
    passphrase: str,
    *,
    level: int = 80,
    network: str = "main",
    lock_type: str = "p2wsh-pins",
    salt16: bytes | None = None,
    iv12: bytes | None = None,
) -> str:
    """Encrypt a 32-byte vault seed into a compact `otcvault1:<addrTail6>:<b64url>` rescue code."""
    raw_seed = _coerce_seed32(seed32)
    if not isinstance(passphrase, str) or len(passphrase) < MIN_PASSPHRASE_CHARS:
        raise ValueError(f"Passphrase must be at least {MIN_PASSPHRASE_CHARS} characters")
    lt = str(lock_type or "p2wsh-pins").strip().lower()
    if lt not in ("p2wsh-pins", "p2wsh-tags"):
        raise ValueError(f"Unsupported lock_type for rescue code: {lock_type!r}")
    lvl = int(level)
    valid_levels = PQSB_TAGS_LEVELS if lt == "p2wsh-tags" else PQSB_LEVELS
    if lvl not in valid_levels:
        raise ValueError(f"Unsupported PQSB security level {level} for {lt}")
    net_key = str(network or "main").strip().lower()
    if net_key not in NET_TO_CODE:
        raise ValueError(f"Unsupported network for rescue code: {network}")
    net_code = NET_TO_CODE[net_key]

    vault = derive_vault_from_seed(raw_seed, level=lvl, network=normalize_network(net_key), lock_type=lt)
    addr_tail6 = vault["address"][-6:].lower()

    salt = bytes(salt16) if salt16 is not None else os.urandom(16)
    iv = bytes(iv12) if iv12 is not None else os.urandom(12)
    if len(salt) != 16:
        raise ValueError("salt16 must be exactly 16 bytes")
    if len(iv) != 12:
        raise ValueError("iv12 must be exactly 12 bytes")

    ver_byte = RESCUE_CODE_VERSION_TAGS if lt == "p2wsh-tags" else RESCUE_CODE_VERSION
    plain35 = bytes([ver_byte, net_code, lvl]) + raw_seed
    kek32 = hashlib.pbkdf2_hmac(
        "sha256",
        passphrase.encode("utf-8"),
        salt,
        RESCUE_PBKDF2_ITERATIONS,
        dklen=32,
    )
    ct_tag51 = AESGCM(kek32).encrypt(iv, plain35, RESCUE_AAD)
    payload79 = salt + iv + ct_tag51
    b64url_payload = base64.urlsafe_b64encode(payload79).rstrip(b"=").decode("ascii")
    return f"otcvault1:{addr_tail6}:{b64url_payload}"


def decode_rescue_code(rescue_code: str, passphrase: str) -> dict:
    """Decrypt an `otcvault1:` (or `.otcvault1:`) rescue code and reconstruct the full `p2wsh-tags` or `p2wsh-pins` vault."""
    if not isinstance(passphrase, str) or len(passphrase) < MIN_PASSPHRASE_CHARS:
        raise ValueError(f"Passphrase must be at least {MIN_PASSPHRASE_CHARS} characters")
    if not isinstance(rescue_code, str):
        raise ValueError("rescue_code must be a string")

    s = rescue_code.strip()
    if s.startswith("."):
        s = s[1:].strip()

    parts = s.split(":")
    if len(parts) != 3 or parts[0].strip().lower() != "otcvault1":
        raise ValueError("Invalid rescue code format (expected 'otcvault1:<addrTail6>:<payload>')")

    addr_tail6 = parts[1].strip().lower()
    if len(addr_tail6) != 6 or not addr_tail6.isalnum():
        raise ValueError("Invalid rescue code 6-character address tail")

    b64_part = parts[2].strip()
    if not b64_part:
        raise ValueError("Empty rescue code payload")
    pad = "=" * ((4 - (len(b64_part) % 4)) % 4)
    try:
        payload79 = base64.urlsafe_b64decode((b64_part + pad).encode("ascii"))
    except Exception as exc:
        raise ValueError("Invalid Base64URL payload in rescue code") from exc

    if len(payload79) != 79:
        raise ValueError(f"Invalid rescue code payload byte length (expected 79, got {len(payload79)})")

    salt16 = payload79[:16]
    iv12 = payload79[16:28]
    ct_tag51 = payload79[28:]

    kek32 = hashlib.pbkdf2_hmac(
        "sha256",
        passphrase.encode("utf-8"),
        salt16,
        RESCUE_PBKDF2_ITERATIONS,
        dklen=32,
    )
    try:
        plain35 = AESGCM(kek32).decrypt(iv12, ct_tag51, RESCUE_AAD)
    except InvalidTag as exc:
        raise ValueError("Rescue code decryption failed: incorrect passphrase or tampered payload") from exc

    if len(plain35) != 35:
        raise ValueError("Decrypted rescue plaintext length mismatch")

    ver, net_code, lvl = plain35[0], plain35[1], plain35[2]
    seed32 = plain35[3:]
    if ver == RESCUE_CODE_VERSION:
        lt = "p2wsh-pins"
        valid_levels = PQSB_LEVELS
    elif ver == RESCUE_CODE_VERSION_TAGS:
        lt = "p2wsh-tags"
        valid_levels = PQSB_TAGS_LEVELS
    else:
        raise ValueError(f"Unsupported rescue code version: {ver}")
    if net_code not in CODE_TO_NET:
        raise ValueError(f"Unsupported rescue code network id: {net_code}")
    if lvl not in valid_levels:
        raise ValueError(f"Unsupported rescue code PQSB level: {lvl}")

    network = CODE_TO_NET[net_code]
    vault = derive_vault_from_seed(seed32, level=lvl, network=network, lock_type=lt)
    if vault["address"][-6:].lower() != addr_tail6:
        raise ValueError(
            f"Derived vault address tail '{vault['address'][-6:].lower()}' does not match rescue code tag '{addr_tail6}'"
        )

    return {
        "version": ver,
        "lock_type": lt,
        "network": network,
        "level": lvl,
        "seed32": seed32,
        "seed_hex": seed32.hex(),
        "address": vault["address"],
        "vault": vault,
    }


def get_deterministic_test_vectors() -> dict:
    """Return cross-language byte-exact test vectors for fixed seed `bytes(range(32))` (both `p2wsh-pins` and `p2wsh-tags`)."""
    seed32 = bytes(range(32))
    vault_main = derive_pin_lock_vault_from_seed(seed32, level=80, network="main")
    vault_regtest = derive_pin_lock_vault_from_seed(seed32, level=80, network="regtest")
    tags_main = derive_tag_lock_vault_from_seed(seed32, level=80, network="main")
    tags_regtest = derive_tag_lock_vault_from_seed(seed32, level=80, network="regtest")
    fixed_salt = bytes(range(100, 116))
    fixed_iv = bytes(range(200, 212))
    fixed_passphrase = "correct-horse-battery-staple"
    rescue_code = encode_rescue_code(
        seed32,
        fixed_passphrase,
        level=80,
        network="main",
        lock_type="p2wsh-pins",
        salt16=fixed_salt,
        iv12=fixed_iv,
    )
    rescue_code_tags = encode_rescue_code(
        seed32,
        fixed_passphrase,
        level=80,
        network="main",
        lock_type="p2wsh-tags",
        salt16=fixed_salt,
        iv12=fixed_iv,
    )
    return {
        "seed_hex": seed32.hex(),
        "level": 80,
        "lock_type": "p2wsh-pins",
        "mainnet_address": vault_main["address"],
        "mainnet_addr_tail6": vault_main["address"][-6:].lower(),
        "regtest_address": vault_regtest["address"],
        "ecdsa_key_hex": vault_main["key"],
        "scalar_0_hex": vault_main["scalars"][0],
        "scalar_1_hex": vault_main["scalars"][1],
        "scalar_78_hex": vault_main["scalars"][78],
        "script_byte_length": len(vault_main["script"]) // 2,
        "script_sha256": hashlib.sha256(bytes.fromhex(vault_main["script"])).hexdigest(),
        "fixed_rescue_vector": {
            "passphrase": fixed_passphrase,
            "salt16_hex": fixed_salt.hex(),
            "iv12_hex": fixed_iv.hex(),
            "rescue_code": rescue_code,
        },
        "p2wsh_tags_vector": {
            "seed_hex": seed32.hex(),
            "level": 80,
            "lock_type": "p2wsh-tags",
            "mainnet_address": tags_main["address"],
            "mainnet_addr_tail6": tags_main["address"][-6:].lower(),
            "regtest_address": tags_regtest["address"],
            "ecdsa_key_hex": tags_main["key"],
            "scalar_0_hex": tags_main["scalars"][0],
            "scalar_112_hex": tags_main["scalars"][112],
            "script_byte_length": len(tags_main["script"]) // 2,
            "script_sha256": hashlib.sha256(bytes.fromhex(tags_main["script"])).hexdigest(),
            "fixed_rescue_vector": {
                "passphrase": fixed_passphrase,
                "salt16_hex": fixed_salt.hex(),
                "iv12_hex": fixed_iv.hex(),
                "rescue_code": rescue_code_tags,
            },
        },
    }
