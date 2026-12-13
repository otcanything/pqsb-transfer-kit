"""Encrypted Multi-Vault Keyring Bundle (`.otckeyring.json`) & Zero-Secret Public Address Pool (`00_PUBLIC_ADDRESS_POOL.json`).

Cross-compatible between WebCrypto browser clients and the MIT CLI/SDK (`pqsb-transfer`):
- Supports independent 256-bit CSPRNG vault seeds, deterministic HD sub-vault derivation (`HMAC-SHA256`), and full `p2wsh-tags` / `p2wsh-pins` `vault.json` bundles.
- Encrypts the secret keyring at rest with PBKDF2-HMAC-SHA256 (210,000 iterations) + AES-256-GCM.
- Authenticates the outer public address pool (`public_slots_sha256`) inside AES-256-GCM AAD AND verifies decrypted vault addresses 1-for-1 against outer public slots to prevent address-pool poisoning.
- Backward-compatible decryption for both `otckeyring-v1` and `otc_encrypted_pqsb_keyring` schemas.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import struct
import time

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .crypto_primitives import load_pqsb_lock_from_json, normalize_network, p2wsh_address
from .seed_vault import derive_vault_from_seed, export_clean_vault_json

KEYRING_SCHEMA = "otckeyring-v1"
KEYRING_KIND = "otc_encrypted_pqsb_keyring"
KEYRING_VERSION = 1
KEYRING_AAD = b"OTC_KEYRING_V1"  # Backward-compatible AAD constant retained for earlier keyring files
KEYRING_PBKDF2_ITERS = 210_000
MIN_KEYRING_PASSPHRASE_CHARS = 8
HD_SUBVAULT_DOMAIN = b"PQSB_HD_SUBVAULT_V1"


def compute_public_slots_sha256(addresses: list[str]) -> str:
    """Compute canonical SHA-256 digest of ordered `(1-based-slot, lowercase-address)` entries for AAD binding."""
    canonical = "|".join(f"{idx + 1}:{str(addr or '').strip().lower()}" for idx, addr in enumerate(addresses))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def build_canonical_keyring_aad(network: str, vault_count: int, public_slots_sha256: str) -> bytes:
    net_norm = normalize_network(network)
    return f"{KEYRING_SCHEMA}|{net_norm}|count={int(vault_count)}|pool_sha256={public_slots_sha256}".encode("utf-8")


def derive_hd_subvault_seed(master_seed32: bytes, slot_index: int) -> bytes:
    """Deterministically derive an isolated 32-byte sub-vault seed from a 32-byte master seed."""
    if not isinstance(master_seed32, (bytes, bytearray)) or len(master_seed32) != 32:
        raise ValueError("master_seed32 must be exactly 32 bytes")
    idx = int(slot_index)
    if idx < 0 or idx > 0xFFFFFFFF:
        raise ValueError("slot_index must be a non-negative 32-bit integer")
    msg = HD_SUBVAULT_DOMAIN + b"\x00" + struct.pack(">I", idx)
    return hmac.new(bytes(master_seed32), msg, hashlib.sha256).digest()


def create_encrypted_keyring(
    *,
    passphrase: str,
    count: int = 10,
    level: int = 80,
    network: str = "main",
    derivation_mode: str = "independent_random",
    master_seed32: bytes | None = None,
    start_index: int = 0,
    label: str = "PQSB Multi-Vault Keyring",
    vault_docs: list[dict] | None = None,
    lock_type: str = "p2wsh-pins",
) -> dict:
    """Create a cross-platform encrypted `.otckeyring.json` document + zero-secret `public_address_pool`."""
    if not isinstance(passphrase, str) or len(passphrase) < MIN_KEYRING_PASSPHRASE_CHARS:
        raise ValueError(f"Keyring passphrase must be at least {MIN_KEYRING_PASSPHRASE_CHARS} characters")
    net_norm = normalize_network(network)
    lvl = int(level)
    lt_default = str(lock_type or "p2wsh-pins").strip().lower()
    if lt_default not in ("p2wsh-pins", "p2wsh-tags"):
        raise ValueError(f"Unsupported keyring lock_type: {lock_type!r}")

    secret_slots: list[dict] = []
    full_vaults: list[dict] = []
    public_slots: list[dict] = []

    if vault_docs is not None:
        if not vault_docs or len(vault_docs) > 500:
            raise ValueError("vault_docs count must be between 1 and 500")
        mode = "imported_vaults"
        cnt = len(vault_docs)
        for offset, raw_doc in enumerate(vault_docs):
            v_obj = dict(raw_doc.get("vault_json") or raw_doc.get("vaultJson") or raw_doc)
            lock = load_pqsb_lock_from_json(v_obj)
            v_lt = str(v_obj.get("lock") or getattr(lock, "lock_type", "p2wsh-pins"))
            addr = p2wsh_address(lock.script, net_norm)
            if v_obj.get("address") and str(v_obj["address"]).strip().lower() != addr.lower():
                raise ValueError(f"Vault #{offset + 1} address does not match witness script")
            v_lvl = lock.level_number()
            script_sha = hashlib.sha256(lock.script).hexdigest()
            slot_num = int(start_index) + offset
            slot_id = f"{slot_num + 1:03d}"
            file_tag = f"vault_{slot_id}_{addr[-8:]}.json"
            clean_v = {**v_obj, "address": addr, "network": net_norm}
            full_vaults.append(clean_v)
            public_slots.append(
                {
                    "slot": slot_num + 1,
                    "slot_id": slot_id,
                    "slot_index": slot_num,
                    "address": addr,
                    "label": str(raw_doc.get("label") or f"Vault #{slot_id}"),
                    "level": v_lvl,
                    "lock_type": v_lt,
                    "script_sha256": script_sha,
                    "file_name": file_tag,
                }
            )
    else:
        cnt = int(count)
        if cnt < 1 or cnt > 500:
            raise ValueError("count must be between 1 and 500")
        mode = str(derivation_mode or "independent_random").strip().lower()
        if mode not in ("independent_random", "hd_master_seed"):
            raise ValueError("derivation_mode must be 'independent_random' or 'hd_master_seed'")

        eff_master = (
            bytes(master_seed32)
            if master_seed32 is not None
            else (secrets.token_bytes(32) if mode == "hd_master_seed" else b"")
        )
        if mode == "hd_master_seed" and len(eff_master) != 32:
            raise ValueError("master_seed32 must be 32 bytes when derivation_mode='hd_master_seed'")

        for offset in range(cnt):
            slot_num = int(start_index) + offset
            slot_id = f"{slot_num + 1:03d}"
            seed32 = derive_hd_subvault_seed(eff_master, slot_num) if mode == "hd_master_seed" else secrets.token_bytes(32)
            derived = derive_vault_from_seed(seed32, level=lvl, network=net_norm, lock_type=lt_default)
            addr = derived["address"]
            script_sha = hashlib.sha256(bytes.fromhex(str(derived["script"]))).hexdigest()
            file_tag = f"vault_{slot_id}_{addr[-8:]}.json"
            clean_v = export_clean_vault_json(derived)
            full_vaults.append(clean_v)
            secret_slots.append(
                {
                    "slot": slot_id,
                    "slot_index": slot_num,
                    "address": addr,
                    "addr_tail6": addr[-6:],
                    "level": lvl,
                    "lock_type": lt_default,
                    "seed_hex": seed32.hex(),
                    "script_sha256": script_sha,
                    "file_name": file_tag,
                }
            )
            public_slots.append(
                {
                    "slot": slot_num + 1,
                    "slot_id": slot_id,
                    "slot_index": slot_num,
                    "address": addr,
                    "label": f"Vault #{slot_id}",
                    "level": lvl,
                    "lock_type": lt_default,
                    "script_sha256": script_sha,
                    "file_name": file_tag,
                }
            )

    pool_sha256 = compute_public_slots_sha256([s["address"] for s in public_slots])
    aad_bytes = build_canonical_keyring_aad(net_norm, cnt, pool_sha256)
    aad_str = aad_bytes.decode("utf-8")

    pool_lock_types = {str(s.get("lock_type") or lt_default) for s in public_slots}
    summary_lock_type = next(iter(pool_lock_types)) if len(pool_lock_types) == 1 else "mixed"

    secret_payload = {
        "derivation_mode": mode,
        "master_seed_hex": (
            (bytes(master_seed32).hex() if master_seed32 is not None else eff_master.hex())
            if (vault_docs is None and mode == "hd_master_seed")
            else None
        ),
        "network": net_norm,
        "level": lvl,
        "lock_type": summary_lock_type,
        "slots": secret_slots,
        "vaults": full_vaults,
    }
    plain_bytes = bytearray(json.dumps(secret_payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    try:
        salt = secrets.token_bytes(16)
        nonce = secrets.token_bytes(12)
        kek = hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt, KEYRING_PBKDF2_ITERS, dklen=32)
        ct = AESGCM(kek).encrypt(nonce, bytes(plain_bytes), aad_bytes)
    finally:
        for idx in range(len(plain_bytes)):
            plain_bytes[idx] = 0

    ts_now = int(time.time())
    salt_b64 = base64.b64encode(salt).decode("ascii")
    nonce_b64 = base64.b64encode(nonce).decode("ascii")
    ct_b64 = base64.b64encode(ct).decode("ascii")

    public_pool = {
        "kind": "public_address_pool",
        "schema": "otc-public-pool-v1",
        "version": 1,
        "label": label,
        "lock_type": summary_lock_type,
        "network": net_norm,
        "level": lvl,
        "total_slots": cnt,
        "contains_private_keys": False,
        "public_slots_sha256": pool_sha256,
        "created_at": ts_now,
        "slots": public_slots,
    }
    keyring_doc = {
        "schema": KEYRING_SCHEMA,
        "kind": KEYRING_KIND,
        "version": KEYRING_VERSION,
        "label": label,
        "lock_type": summary_lock_type,
        "network": net_norm,
        "level": lvl,
        "derivation_mode": mode,
        "slot_count": cnt,
        "vault_count": cnt,
        "created_at": ts_now,
        "kdf_alg": "PBKDF2-HMAC-SHA256",
        "kdf_iterations": KEYRING_PBKDF2_ITERS,
        "cipher_alg": "AES-256-GCM",
        "aad": aad_str,
        "salt_b64": salt_b64,
        "nonce_b64": nonce_b64,
        "ciphertext_b64": ct_b64,
        "public_slots_sha256": pool_sha256,
        "public_slots": public_slots,
        "kdf": {
            "alg": "PBKDF2-HMAC-SHA256",
            "iterations": KEYRING_PBKDF2_ITERS,
            "salt_b64": salt_b64,
        },
        "cipher": {
            "alg": "AES-256-GCM",
            "aad": aad_str,
            "nonce_b64": nonce_b64,
            "ciphertext_b64": ct_b64,
        },
        "public_address_pool": public_pool,
    }
    return {
        "keyring_doc": keyring_doc,
        "public_address_pool": public_pool,
    }


def _extract_outer_public_slots(keyring_doc: dict) -> list[dict] | None:
    if isinstance(keyring_doc.get("public_slots"), list):
        return keyring_doc["public_slots"]
    pool = keyring_doc.get("public_address_pool")
    if isinstance(pool, dict) and isinstance(pool.get("slots"), list):
        return pool["slots"]
    return None


def decrypt_encrypted_keyring(keyring_doc: dict, passphrase: str, *, materialize_vaults: bool = True) -> dict:
    """Decrypt a Web or CLI `.otckeyring.json` document and verify 1-for-1 public address pool integrity."""
    if not isinstance(keyring_doc, dict):
        raise ValueError("Invalid encrypted PQSB keyring document")
    is_web_schema = keyring_doc.get("schema") == KEYRING_SCHEMA
    is_cli_kind = keyring_doc.get("kind") == KEYRING_KIND
    if not is_web_schema and not is_cli_kind:
        raise ValueError("Invalid encrypted PQSB keyring document (expected otckeyring-v1 or otc_encrypted_pqsb_keyring)")
    if not isinstance(passphrase, str) or not passphrase:
        raise ValueError("Keyring passphrase is required")

    kdf_obj = keyring_doc.get("kdf") if isinstance(keyring_doc.get("kdf"), dict) else {}
    cipher_obj = keyring_doc.get("cipher") if isinstance(keyring_doc.get("cipher"), dict) else {}

    iters = int(keyring_doc.get("kdf_iterations") or kdf_obj.get("iterations") or KEYRING_PBKDF2_ITERS)
    if iters < 100_000 or iters > 2_000_000:
        raise ValueError("Invalid PBKDF2 iteration count in keyring (must be 100,000..2,000,000)")

    salt_b64 = keyring_doc.get("salt_b64") or kdf_obj.get("salt_b64")
    nonce_b64 = keyring_doc.get("nonce_b64") or cipher_obj.get("nonce_b64")
    ct_b64 = keyring_doc.get("ciphertext_b64") or cipher_obj.get("ciphertext_b64")
    if not salt_b64 or not nonce_b64 or not ct_b64:
        raise ValueError("Encrypted keyring is missing salt_b64, nonce_b64, or ciphertext_b64")

    salt = base64.b64decode(str(salt_b64))
    nonce = base64.b64decode(str(nonce_b64))
    ct = base64.b64decode(str(ct_b64))

    net_doc = normalize_network(keyring_doc.get("network") or "main")
    expected_count = int(keyring_doc.get("vault_count") or keyring_doc.get("slot_count") or 0)
    outer_slots = _extract_outer_public_slots(keyring_doc)
    if outer_slots is not None and expected_count > 0 and len(outer_slots) != expected_count:
        raise ValueError("Keyring outer public_slots length does not match vault_count")

    # Build deterministic candidate AADs strictly from canonical metadata (never blindly trusting arbitrary untrusted AAD)
    candidate_aads: list[bytes] = []
    if outer_slots is not None:
        computed_pool_sha = compute_public_slots_sha256([str(s.get("address") or "") for s in outer_slots])
        declared_sha = str(keyring_doc.get("public_slots_sha256") or "").strip().lower()
        if declared_sha and declared_sha != computed_pool_sha:
            raise ValueError("Keyring outer public_slots tampered (SHA-256 mismatch)")
        eff_cnt = expected_count or len(outer_slots)
        candidate_aads.append(build_canonical_keyring_aad(net_doc, eff_cnt, computed_pool_sha))
    elif keyring_doc.get("public_slots_sha256") and expected_count > 0:
        candidate_aads.append(
            build_canonical_keyring_aad(net_doc, expected_count, str(keyring_doc["public_slots_sha256"]).strip().lower())
        )

    if is_web_schema and expected_count > 0 and not keyring_doc.get("public_slots_sha256"):
        candidate_aads.append(f"{KEYRING_SCHEMA}|{keyring_doc.get('network') or net_doc}|count={expected_count}".encode("utf-8"))
    if is_cli_kind and not keyring_doc.get("public_slots_sha256"):
        candidate_aads.append(KEYRING_AAD)

    kek = hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt, iters, dklen=32)
    aes = AESGCM(kek)
    plain_bytes: bytes | None = None
    last_exc: Exception | None = None
    for cand_aad in candidate_aads:
        try:
            plain_bytes = aes.decrypt(nonce, ct, cand_aad)
            break
        except Exception as exc:
            last_exc = exc

    if plain_bytes is None:
        raise ValueError("Wrong keyring passphrase or tampered ciphertext/public address pool") from last_exc

    plain_buf = bytearray(plain_bytes)
    try:
        payload = json.loads(plain_buf.decode("utf-8"))
    finally:
        for idx in range(len(plain_buf)):
            plain_buf[idx] = 0

    net_norm = normalize_network(payload.get("network") or net_doc)
    raw_slots = payload.get("slots") if isinstance(payload.get("slots"), list) else []
    raw_vaults = payload.get("vaults") if isinstance(payload.get("vaults"), list) else []

    vaults: list[dict] = []
    verified_addrs: list[str] = []

    if raw_slots:
        for idx, s in enumerate(raw_slots):
            seed32 = bytes.fromhex(str(s["seed_hex"]))
            lvl = int(s.get("level") or payload.get("level") or 80)
            slot_lt = str(
                s.get("lock_type")
                or (outer_slots[idx].get("lock_type") if (outer_slots and idx < len(outer_slots)) else None)
                or payload.get("lock_type")
                or keyring_doc.get("lock_type")
                or "p2wsh-pins"
            ).strip().lower()
            if slot_lt not in ("p2wsh-pins", "p2wsh-tags"):
                slot_lt = "p2wsh-pins"
            derived = derive_vault_from_seed(seed32, level=lvl, network=net_norm, lock_type=slot_lt)
            if s.get("address") and derived["address"].lower() != str(s["address"]).strip().lower():
                raise ValueError(f"Keyring slot {s.get('slot', idx + 1)} address mismatch during derivation")
            verified_addrs.append(derived["address"])
            if materialize_vaults:
                vaults.append(
                    {
                        "slot": s.get("slot", f"{idx + 1:03d}"),
                        "address": derived["address"],
                        "lock_type": slot_lt,
                        "file_name": s.get("file_name") or f"vault_{idx + 1:03d}_{derived['address'][-8:]}.json",
                        "vault_json": export_clean_vault_json(derived),
                    }
                )
    elif raw_vaults:
        for idx, v_doc in enumerate(raw_vaults):
            lock = load_pqsb_lock_from_json(v_doc)
            derived_addr = p2wsh_address(lock.script, net_norm)
            if v_doc.get("address") and derived_addr.lower() != str(v_doc["address"]).strip().lower():
                raise ValueError(f"Keyring vault #{idx + 1} address does not match witness script")
            verified_addrs.append(derived_addr)
            if materialize_vaults:
                clean_v = {k: v for k, v in v_doc.items() if k != "derivedAddress"}
                clean_v["address"] = derived_addr
                vaults.append(
                    {
                        "slot": f"{idx + 1:03d}",
                        "address": derived_addr,
                        "lock_type": str(v_doc.get("lock") or getattr(lock, "lock_type", "p2wsh-pins")),
                        "file_name": f"vault_{idx + 1:03d}_{derived_addr[-8:]}.json",
                        "vault_json": clean_v,
                    }
                )
    else:
        raise ValueError("Decrypted keyring contains neither valid slots nor vaults")

    if expected_count > 0 and len(verified_addrs) != expected_count:
        raise ValueError(f"Decrypted vault count ({len(verified_addrs)}) does not match vault_count ({expected_count})")
    if outer_slots is not None:
        if len(outer_slots) != len(verified_addrs):
            raise ValueError("Outer public_slots count does not match decrypted vault count")
        for idx, (pub_s, dec_addr) in enumerate(zip(outer_slots, verified_addrs)):
            if str(pub_s.get("address") or "").strip().lower() != dec_addr.lower():
                raise ValueError(f"Outer public_slots[{idx}] address does not match decrypted vault address")

    return {
        "network": net_norm,
        "level": int(payload.get("level") or keyring_doc.get("level") or 80),
        "derivation_mode": payload.get("derivation_mode") or ("imported_vaults" if raw_vaults and not raw_slots else None),
        "vault_count": len(verified_addrs),
        "slots": raw_slots,
        "vaults": vaults,
    }
