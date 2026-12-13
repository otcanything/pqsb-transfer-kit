"""Ordinals-safe PQSB vault transfer builders, Esplora mempool double-sign guard, and CPFP guidance."""
from __future__ import annotations

import base64
from decimal import Decimal, ROUND_CEILING, ROUND_FLOOR, InvalidOperation
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
import time
from typing import Callable
import urllib.error
import urllib.request

from .crypto_primitives import (
    PQSB_LEVELS,
    PQSB_TAGS_LEVELS,
    PREOPEN_BRIDGE_CSV_BLOCKS,
    PinLock,
    RawTx,
    TagLock,
    TxInput,
    address_to_script,
    build_preopen_bridge_script,
    der_sig,
    derive_preopen_ephemeral_seckey,
    discover_native_solver,
    ec_compress,
    ec_mul_g,
    ecdsa_sign,
    load_pqsb_lock_from_json,
    normalize_network,
    p2wsh_address,
    script_to_address,
    solve_with_native_binary,
    varint,
    varint_len,
)

MIN_FEE_RATE_SAT_VB = Decimal("0.15")
MAX_FEE_RATE_SAT_VB = Decimal("10000")

DEFAULT_ESPLORA_BASES: dict[str, tuple[str, ...]] = {
    "main": ("https://mempool.space/api", "https://blockstream.info/api"),
    "signet": ("https://mempool.space/signet/api",),
    "test": ("https://mempool.space/testnet/api",),
    "regtest": (),
}

HTTP_USER_AGENT = "pqsb-transfer-kit/0.2 (+https://otcanything.com)"


def check_fresh_vault_never_spent(
    vault_address: str,
    *,
    network: str = "main",
    esplora_bases: tuple[str, ...] | list[str] | None = None,
    http_get_json: Callable[[str], dict] | None = None,
    allow_offline: bool = False,
) -> dict:
    """Verify via Esplora `/address/{addr}` that a one-time PQSB vault address has 0 prior spends."""
    net_norm = normalize_network(network)
    addr = str(vault_address or "").strip()
    spk = address_to_script(addr, net_norm)
    stype, _ = script_to_address(spk, net_norm)
    if stype != "v0_p2wsh":
        raise TransferKitSafetyError(f"Destination vault must be a 62-char v0_p2wsh address (got {stype})")

    if allow_offline and http_get_json is None:
        return {"checked_online": False, "reason": "offline_override", "address": addr}

    if net_norm == "regtest" and http_get_json is None and not esplora_bases:
        return {"checked_online": False, "reason": "regtest_local", "address": addr, "spent_txo_count": 0}

    bases = list(esplora_bases) if esplora_bases is not None else list(DEFAULT_ESPLORA_BASES.get(net_norm, ()))

    def _default_fetch(url: str) -> dict:
        req = urllib.request.Request(url, headers={"User-Agent": HTTP_USER_AGENT, "Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=8.0) as resp:
            return json.loads(resp.read().decode("utf-8"))

    fetcher = http_get_json or _default_fetch
    last_err: Exception | None = None
    for base in bases:
        url = f"{base.rstrip('/')}/address/{addr}"
        try:
            data = fetcher(url)
            if not isinstance(data, dict):
                continue
            chain_stats = data.get("chain_stats") or {}
            mempool_stats = data.get("mempool_stats") or {}
            spent_cnt = int(chain_stats.get("spent_txo_count") or 0) + int(mempool_stats.get("spent_txo_count") or 0)
            funded_cnt = int(chain_stats.get("funded_txo_count") or 0) + int(mempool_stats.get("funded_txo_count") or 0)
            if spent_cnt > 0:
                raise TransferKitSafetyError(
                    f"CRITICAL ONE-TIME VAULT REUSE BLOCKED: destination vault {addr} already has "
                    f"{spent_cnt} historical spend(s) on-chain/mempool! Generate a brand-new PQSB vault."
                )
            if funded_cnt > 0:
                raise TransferKitSafetyError(
                    f"Destination one-time PQSB vault {addr} already holds {funded_cnt} funded UTXO(s); "
                    "use one dedicated fresh vault per inscription to avoid multi-spend exposure."
                )
            return {"checked_online": True, "source": url, "address": addr, "spent_txo_count": 0, "funded_txo_count": 0}
        except TransferKitSafetyError:
            raise
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            last_err = exc
            continue

    if allow_offline or (not bases and http_get_json is None):
        return {"checked_online": False, "reason": "offline_override", "address": addr}
    raise TransferKitSafetyError(
        f"Unable to verify destination vault freshness online ({last_err}). Pass allow_offline=True only if verified locally."
    )


class TransferKitError(RuntimeError):
    """Base error for pqsb-transfer-kit."""


class TransferKitSafetyError(TransferKitError):
    """Raised when a transfer violates one-time PQSB signature or Ordinals postage safety."""


class VaultAlreadySpentError(TransferKitSafetyError):
    """Raised when the PQSB vault UTXO is already confirmed spent on-chain."""

    def __init__(self, vault_outpoint: str, spending_txid: str):
        self.vault_outpoint = vault_outpoint
        self.spending_txid = spending_txid
        super().__init__(
            f"Vault UTXO {vault_outpoint} is already confirmed spent on-chain by txid {spending_txid}. "
            "One-time PQSB vaults must never be reused or re-signed."
        )


class MempoolDoubleSignBlockedError(TransferKitSafetyError):
    """Hard gate raised when an unconfirmed spend already exists in mempool for this one-time PQSB vault."""

    def __init__(self, vault_outpoint: str, spending_txid: str, cpfp_guide: str):
        self.vault_outpoint = vault_outpoint
        self.spending_txid = spending_txid
        self.cpfp_guide = cpfp_guide
        super().__init__(
            f"CRITICAL PQSB DOUBLE-SIGN BLOCKED: Vault {vault_outpoint} already has an unconfirmed spend "
            f"in mempool (txid: {spending_txid}). Re-solving or RBF-resigning a second transaction would "
            f"expose a second set of PQSB openings and compromise quantum forgery bounds!\n\n{cpfp_guide}"
        )


def build_cpfp_acceleration_guide(vault_outpoint: str, spending_txid: str) -> str:
    """Return Child-Pays-For-Parent (CPFP) fee acceleration instructions instead of RBF."""
    return (
        "=== CPFP Acceleration Guide ===\n"
        f"Pending Parent Txid: {spending_txid}\n"
        f"Protected One-Time Vault Outpoint: {vault_outpoint}\n"
        "1. DO NOT RBF THE VAULT:\n"
        "   Never change fee rate or destination and re-sign the same PQSB vault. Doing so reveals extra gate openings.\n"
        "2. Accelerate via CPFP:\n"
        f"   - If {spending_txid} was a dual-input transfer, spend its wallet change output ({spending_txid}:1) in your "
        "BTC wallet (Sparrow / UniSat / Bitcoin Core `bumpfee` on child) with a high fee rate covering both parent + child vsize.\n"
        f"   - If {spending_txid} was a single-input transfer to a wallet or new vault you control, spend {spending_txid}:0 "
        "into a fresh destination with enough fee to lift the combined parent+child package effective sat/vB."
    )


def _default_http_get_json(url: str) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": HTTP_USER_AGENT, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as resp:
        raw = resp.read().decode("utf-8")
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("Expected JSON object from Esplora outspend endpoint")
    return data


def check_mempool_outspend_guard(
    vault_txid: str,
    vault_vout: int,
    *,
    network: str = "main",
    esplora_bases: tuple[str, ...] | list[str] | None = None,
    http_get_json: Callable[[str], dict] | None = None,
    allow_offline: bool = False,
) -> dict:
    """Query Esplora `/tx/{txid}/outspend/{vout}` and hard-block if the vault has any mempool or confirmed spend."""
    clean_txid = str(vault_txid or "").strip().lower()
    if len(clean_txid) != 64:
        raise TransferKitSafetyError("vault_txid must be a 64-character hex txid")
    v_idx = int(vault_vout)
    if v_idx < 0:
        raise TransferKitSafetyError("vault_vout must be >= 0")

    net_norm = normalize_network(network)
    bases = tuple(esplora_bases) if esplora_bases is not None else DEFAULT_ESPLORA_BASES.get(net_norm, ())
    fetcher = http_get_json or _default_http_get_json
    outpoint = f"{clean_txid}:{v_idx}"

    if allow_offline and http_get_json is None:
        return {"outpoint": outpoint, "spent": False, "offline_skipped": True}

    if not bases and http_get_json is None:
        if allow_offline:
            return {"outpoint": outpoint, "spent": False, "offline_skipped": True}
        raise TransferKitSafetyError(
            f"No Esplora endpoint configured for network '{net_norm}'. "
            "Provide --esplora-url to verify mempool outspend state or explicitly pass --offline for air-gapped signing."
        )

    probe_bases = bases if bases else ("https://offline-mock.local/api",)
    errors: list[str] = []
    checked_urls: list[str] = []
    for base in probe_bases:
        url = f"{base.rstrip('/')}/tx/{clean_txid}/outspend/{v_idx}"
        try:
            res = fetcher(url)
        except Exception as exc:
            errors.append(f"{base}: {exc}")
            continue

        if bool(res.get("spent")):
            spending_txid = str(res.get("txid") or "unknown")
            status = res.get("status") if isinstance(res.get("status"), dict) else {}
            if bool(status.get("confirmed")):
                raise VaultAlreadySpentError(outpoint, spending_txid)
            guide = build_cpfp_acceleration_guide(outpoint, spending_txid)
            raise MempoolDoubleSignBlockedError(outpoint, spending_txid, guide)

        checked_urls.append(url)

    if checked_urls:
        rep: dict = {
            "outpoint": outpoint,
            "spent": False,
            "checked_url": checked_urls[0],
            "checked_urls": checked_urls,
            "offline_skipped": False,
        }
        if errors:
            rep["partial_quorum"] = True
            rep["probe_errors"] = errors
        return rep

    if allow_offline:
        return {"outpoint": outpoint, "spent": False, "offline_skipped": True, "probe_errors": errors}
    raise TransferKitSafetyError(
        f"Unable to verify mempool outspend status for {outpoint} across Esplora endpoints ({'; '.join(errors)}). "
        "Refusing to sign blindly; check connectivity or pass --offline if signing on an air-gapped machine."
    )


def dust_limit_for_script_type(script_type: str) -> int:
    if script_type in ("v1_p2tr", "v0_p2wsh"):
        return 330
    if script_type == "v0_p2wpkh":
        return 294
    return 546


def max_pqsb_vin0_witness_bytes(
    level: int = 80,
    script_len: int | None = None,
    lock_type: str = "p2wsh-pins",
) -> int:
    lt = str(lock_type or "p2wsh-pins").strip().lower()
    if lt == "p2wsh-tags" or (lt == "p2wsh-pins" and level not in PQSB_LEVELS and level in PQSB_TAGS_LEVELS):
        if level not in PQSB_TAGS_LEVELS:
            raise TransferKitSafetyError(f"Unsupported PQSB tags level: {level}")
        limits, n_cnt, _sched, joins, _cap = PQSB_TAGS_LEVELS[level]
        default_slen = 2036 if n_cnt == 82 else 2686
        slen = script_len or default_slen
        g_cnt = len(joins)
        idx_len = 1 if (n_cnt + g_cnt) <= 128 else 2
        items = [73] + [32] * g_cnt
        for d_len in limits:
            items.extend([d_len, 33, 73, 33, idx_len])
        items.append(slen)
        return varint_len(len(items)) + sum(varint_len(x) + x for x in items)

    if level not in PQSB_LEVELS:
        raise TransferKitSafetyError(f"Unsupported PQSB level: {level}")
    limits, n, k = PQSB_LEVELS[level]
    default_slen = 2178 if n == 88 else 1985
    slen = script_len or default_slen
    items = [73]
    for i, d_len in enumerate(limits):
        if i < k:
            items.append(32)
        items.extend([d_len, 33, 73, 33, 1])
    items.append(slen)
    return varint_len(len(items)) + sum(varint_len(x) + x for x in items)


def sponsor_input_witness_bytes(sponsor_input_type: str) -> int:
    st = sponsor_input_type.lower()
    if st in ("p2tr", "v1_p2tr"):
        return 1 + 1 + 65
    return 1 + (1 + 73) + (1 + 33)


def parse_fee_rate_decimal(fee_rate: float | int | str | Decimal) -> Decimal:
    try:
        rate = fee_rate if isinstance(fee_rate, Decimal) else Decimal(str(fee_rate))
    except (InvalidOperation, ValueError, TypeError) as exc:
        raise TransferKitSafetyError("Invalid fee_rate format") from exc
    if not rate.is_finite() or rate < MIN_FEE_RATE_SAT_VB or rate > MAX_FEE_RATE_SAT_VB:
        raise TransferKitSafetyError("fee_rate must be between 0.15 and 10000 sat/vB")
    return rate


def _resolve_dest_script(dest_address: str, network: str) -> tuple[bytes, str]:
    raw = str(dest_address or "").strip()
    if not raw:
        raise TransferKitSafetyError("Destination address cannot be empty")
    low = raw.lower()
    if low.startswith("op_return") or (len(low) >= 2 and len(low) % 2 == 0 and low.startswith("6a")):
        raise TransferKitSafetyError("OP_RETURN burn output is strictly forbidden")
    try:
        spk = address_to_script(raw, network)
    except ValueError as exc:
        raise TransferKitSafetyError(f"Invalid destination address for network '{network}': {exc}") from exc
    stype, _ = script_to_address(spk, network)
    if stype == "op_return" or (spk and spk[0] == 0x6A):
        raise TransferKitSafetyError("OP_RETURN burn output is strictly forbidden")
    return spk, stype


def estimate_pqsb_transfer(
    *,
    vault_amount: int,
    dest_address: str,
    fee_rate: float | str | Decimal,
    mode: str = "auto",
    sponsor_input_type: str = "p2wpkh",
    change_address: str | None = None,
    inscription_offset: int = 0,
    level: int = 80,
    network: str = "main",
    require_quantum_dest: bool = False,
    topup_sats: int = 0,
    lock_type: str = "p2wsh-pins",
) -> dict:
    net_norm = normalize_network(network)
    rate = parse_fee_rate_decimal(fee_rate)
    v_amt = int(vault_amount)
    ins_off = int(inscription_offset)
    topup_int = int(topup_sats)
    if topup_int < 0:
        raise TransferKitSafetyError("topup_sats cannot be negative")
    if ins_off < 0:
        raise TransferKitSafetyError("inscription_offset cannot be negative")

    dest_spk, dest_type = _resolve_dest_script(dest_address, net_norm)
    if require_quantum_dest and dest_type != "v0_p2wsh":
        raise TransferKitSafetyError("Destination must be a fresh 62-char P2WSH quantum vault address")

    safe_floor = max(546, dust_limit_for_script_type(dest_type), ins_off + 546)
    vin0_wit = max_pqsb_vin0_witness_bytes(level=level, lock_type=lock_type)

    single_base = 4 + 1 + 41 + 1 + (8 + varint_len(len(dest_spk)) + len(dest_spk)) + 4
    single_wit = 2 + vin0_wit
    single_vsize = (4 * single_base + single_wit + 3) // 4
    single_fee = int((rate * Decimal(single_vsize)).to_integral_value(rounding=ROUND_CEILING))
    single_out = v_amt - single_fee
    single_ok = (topup_int == 0) and (ins_off < v_amt) and (single_out >= safe_floor)
    max_single_dec = (
        (Decimal(max(0, v_amt - safe_floor)) / Decimal(single_vsize)).quantize(Decimal("0.01"), rounding=ROUND_FLOOR)
        if v_amt > safe_floor
        else Decimal("0.00")
    )

    chg_spk = address_to_script(change_address, net_norm) if change_address else (b"\x00\x14" + b"\x00" * 20)
    dual_base = (
        4
        + 1
        + 41
        + 41
        + 1
        + (8 + varint_len(len(dest_spk)) + len(dest_spk))
        + (8 + varint_len(len(chg_spk)) + len(chg_spk))
        + 4
    )
    dual_wit = 2 + vin0_wit + sponsor_input_witness_bytes(sponsor_input_type)
    dual_vsize = (4 * dual_base + dual_wit + 3) // 4
    dual_fee = int((rate * Decimal(dual_vsize)).to_integral_value(rounding=ROUND_CEILING))

    chosen = ("single" if single_ok else "dual") if mode == "auto" else mode
    if chosen == "single":
        return {
            "mode": "single",
            "feasible": single_ok,
            "recommended_mode": "single" if single_ok else "dual",
            "max_vsize": single_vsize,
            "fee_sats": single_fee,
            "vault_output_sats": single_out,
            "topup_sats": 0,
            "required_sponsor_sats": 0,
            "safe_postage_floor": safe_floor,
            "max_single_fee_rate": str(max_single_dec),
        }

    if v_amt <= 0 or ins_off >= v_amt or (v_amt + topup_int) < dust_limit_for_script_type(dest_type):
        raise TransferKitSafetyError("Invalid vault_amount or inscription_offset out of range")

    return {
        "mode": "dual",
        "feasible": True,
        "recommended_mode": "dual",
        "max_vsize": dual_vsize,
        "fee_sats": dual_fee,
        "vault_output_sats": v_amt + topup_int,
        "topup_sats": topup_int,
        "required_sponsor_sats": dual_fee + topup_int + 546,
        "safe_postage_floor": safe_floor,
        "max_single_fee_rate": str(max_single_dec),
    }


def _psbt_kv(key_type: int, value: bytes, key_data: bytes = b"") -> bytes:
    key = bytes([key_type]) + key_data
    return varint(len(key)) + key + varint(len(value)) + value


def _serialize_witness_stack(items: list[bytes]) -> bytes:
    return varint(len(items)) + b"".join(varint(len(x)) + x for x in items)


def reserve_local_vault_intent(
    reservations_dir: Path | None,
    *,
    script_sha256: str,
    outpoint: str,
    intent_hash: str,
) -> Path | None:
    if reservations_dir is None:
        return None
    root = Path(reservations_dir).resolve()
    root.mkdir(parents=True, exist_ok=True)
    keys = [f"vault:{script_sha256.lower()}", f"outpoint:{outpoint.lower()}"]
    paths = [root / (hashlib.sha256(k.encode("utf-8")).hexdigest() + ".json") for k in keys]

    for p in paths:
        if p.exists():
            existing = json.loads(p.read_text(encoding="utf-8"))
            if existing.get("intent_hash") != intent_hash:
                raise TransferKitSafetyError(
                    f"Local one-time PQSB lock guard triggered for {outpoint}: a different transfer intent "
                    "was already signed for this vault! Never RBF or re-sign a one-time PQSB vault."
                )

    doc = {"intent_hash": intent_hash, "script_sha256": script_sha256.lower(), "outpoint": outpoint.lower()}
    for p in paths:
        if not p.exists():
            tmp = p.with_name(f"{p.name}.{os.getpid()}.tmp")
            tmp.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
            os.replace(tmp, p)
    return paths[0]


def _execute_vault_transfer(
    *,
    action_kind: str,
    vault_doc: dict | None,
    vault_txid: str,
    vault_vout: int,
    vault_amount: int,
    vault_address: str | None,
    dest_address: str,
    fee_rate: float | str | Decimal = Decimal("1.0"),
    inscription_offset: int = 0,
    topup_sats: int = 0,
    sponsor_txid: str | None = None,
    sponsor_vout: int | None = None,
    sponsor_amount: int | None = None,
    sponsor_address: str | None = None,
    change_address: str | None = None,
    network: str | None = None,
    level: int = 80,
    require_quantum_dest: bool = True,
    forbid_quantum_dest: bool = False,
    solve: bool = False,
    solver_bin: str | None = None,
    max_python_tries: int | None = None,
    solved_vin0_sequence: int | None = None,
    solved_locktime: int | None = None,
    esplora_bases: tuple[str, ...] | list[str] | None = None,
    http_get_json: Callable[[str], dict] | None = None,
    allow_offline: bool = False,
    reservations_dir: Path | None = None,
    lock_type: str = "p2wsh-pins",
) -> dict:
    lock: PinLock | TagLock | None = None
    if vault_doc is not None:
        lock = load_pqsb_lock_from_json(vault_doc)
        eff_lock_type = str(vault_doc.get("lock") or getattr(lock, "lock_type", "p2wsh-pins"))
        net_norm = normalize_network(network or vault_doc.get("network") or "main")
        derived_addr = p2wsh_address(lock.script, net_norm)
        if vault_address and derived_addr.lower() != vault_address.strip().lower():
            raise TransferKitSafetyError("Provided vault_address does not match vault JSON witness script")
        v_addr = derived_addr
        lvl = lock.level_number()
        script_len = len(lock.script)
        script_sha256 = hashlib.sha256(lock.script).hexdigest()
    else:
        if solve or solved_vin0_sequence is not None or solved_locktime is not None:
            raise TransferKitSafetyError(
                "vault_doc (vault.json) is required when solve=True or pre-solved witness parameters are supplied"
            )
        if not vault_address:
            raise TransferKitSafetyError("Either vault_doc or vault_address must be provided")
        net_norm = normalize_network(network or "main")
        v_addr = vault_address.strip()
        lvl = int(level)
        eff_lock_type = str(lock_type or "p2wsh-pins")
        script_len = None
        v_spk_check = address_to_script(v_addr, net_norm)
        v_stype_check, _ = script_to_address(v_spk_check, net_norm)
        if v_stype_check != "v0_p2wsh" or len(v_spk_check) != 34 or v_spk_check[:2] != b"\x00\x20":
            raise TransferKitSafetyError("Source vault_address must be a 62-char v0_p2wsh quantum vault")
        # In SegWit v0 P2WSH (OP_0 <32-byte witnessScript SHA-256>), bytes [2:] ARE sha256(witnessScript).
        script_sha256 = v_spk_check[2:].hex()

    # 1. Hard Esplora mempool outspend guard BEFORE touching secrets or solving!
    guard_report = check_mempool_outspend_guard(
        vault_txid,
        vault_vout,
        network=net_norm,
        esplora_bases=esplora_bases,
        http_get_json=http_get_json,
        allow_offline=allow_offline,
    )

    v_amt = int(vault_amount)
    v_vout = int(vault_vout)
    ins_off = int(inscription_offset)
    topup_int = int(topup_sats)
    if v_amt <= 0 or ins_off < 0 or ins_off >= v_amt:
        raise TransferKitSafetyError(
            f"Invalid vault_amount ({v_amt}) or inscription_offset ({ins_off}) outside [0, {v_amt})"
        )
    if topup_int < 0:
        raise TransferKitSafetyError("topup_sats cannot be negative")

    vault_spk = address_to_script(v_addr, net_norm)
    v_stype, _ = script_to_address(vault_spk, net_norm)
    if v_stype != "v0_p2wsh":
        raise TransferKitSafetyError("Source vault_address must be a 62-char v0_p2wsh quantum vault")

    dest_spk, dest_type = _resolve_dest_script(dest_address, net_norm)
    if dest_spk == vault_spk:
        raise TransferKitSafetyError("Refusing to send back to the same one-time PQSB vault address")
    if require_quantum_dest and dest_type != "v0_p2wsh":
        raise TransferKitSafetyError(
            f"{action_kind} requires a fresh 62-char P2WSH quantum vault destination (got {dest_type})"
        )
    if require_quantum_dest:
        check_fresh_vault_never_spent(
            dest_address,
            network=net_norm,
            esplora_bases=esplora_bases,
            http_get_json=http_get_json,
            allow_offline=allow_offline,
        )
    if forbid_quantum_dest and dest_type == "v0_p2wsh":
        raise TransferKitSafetyError(
            "unvault extracts an asset to a standard non-quantum Ordinals wallet (such as bc1p v1_p2tr); "
            "use 'rotate' or 'p2p-send' for quantum-to-quantum vault transfers."
        )

    rate = parse_fee_rate_decimal(fee_rate)
    clean_vtxid = vault_txid.strip().lower()
    outpoint = f"{clean_vtxid}:{v_vout}"
    has_sponsor = sponsor_txid is not None

    if has_sponsor:
        if sponsor_vout is None or sponsor_amount is None or not sponsor_address:
            raise TransferKitSafetyError("Dual-input mode requires sponsor_txid, sponsor_vout, sponsor_amount, and sponsor_address")
        s_txid = sponsor_txid.strip().lower()
        s_vout = int(sponsor_vout)
        if f"{s_txid}:{s_vout}" == outpoint:
            raise TransferKitSafetyError("Sponsor UTXO must be distinct from the source vault outpoint")
        s_amt = int(sponsor_amount)
        s_addr = sponsor_address.strip()
        chg_addr = (change_address or s_addr).strip()
        sponsor_spk = address_to_script(s_addr, net_norm)
        sponsor_stype, _ = script_to_address(sponsor_spk, net_norm)
        if sponsor_stype not in ("v0_p2wpkh", "v1_p2tr"):
            raise TransferKitSafetyError(
                f"Sponsor input must be native SegWit (v0_p2wpkh bc1q... or v1_p2tr bc1p...) for BIP-174 WITNESS_UTXO PSBT (got {sponsor_stype})"
            )
        chg_spk = address_to_script(chg_addr, net_norm)
        chg_stype, _ = script_to_address(chg_spk, net_norm)

        vin0_wit = max_pqsb_vin0_witness_bytes(level=lvl, script_len=script_len, lock_type=eff_lock_type)
        dual_base = (
            4
            + 1
            + 41
            + 41
            + 1
            + (8 + varint_len(len(dest_spk)) + len(dest_spk))
            + (8 + varint_len(len(chg_spk)) + len(chg_spk))
            + 4
        )
        dual_wit = 2 + vin0_wit + sponsor_input_witness_bytes(sponsor_stype)
        max_vsize = (4 * dual_base + dual_wit + 3) // 4
        fee_sats = int((rate * Decimal(max_vsize)).to_integral_value(rounding=ROUND_CEILING))
        needed_sats = fee_sats + topup_int
        if s_amt < needed_sats:
            raise TransferKitSafetyError(
                f"Sponsor UTXO insufficient: needs {needed_sats} sats (fee {fee_sats} + topup {topup_int}), got {s_amt} sats"
            )
        vout0_sats = v_amt + topup_int
        safe_floor = max(546, dust_limit_for_script_type(dest_type), ins_off + 546)
        if vout0_sats < safe_floor:
            raise TransferKitSafetyError(
                f"Dual-input postage safety gate: vault_output_sats={vout0_sats} is below safe Ordinals floor "
                f"{safe_floor} sats (offset={ins_off}). Increase topup_sats to preserve inscription!"
            )
        change_sats = s_amt - needed_sats
        chg_dust = max(546, dust_limit_for_script_type(chg_stype))
        tx_outputs: list[tuple[int, bytes, str]] = [(vout0_sats, dest_spk, dest_address)]
        if change_sats >= chg_dust:
            tx_outputs.append((change_sats, chg_spk, chg_addr))
        else:
            fee_sats = s_amt - topup_int
            change_sats = 0

        tx = RawTx(version=2, locktime=int(solved_locktime if solved_locktime is not None else 500_000_000))
        tx.inputs.append(
            TxInput(clean_vtxid, v_vout, sequence=int(solved_vin0_sequence if solved_vin0_sequence is not None else 0x80000001))
        )
        tx.inputs.append(TxInput(s_txid, s_vout, sequence=0xFFFFFFFE))
        for val, spk, _ in tx_outputs:
            tx.outputs.append((val, spk))

        intent_payload = {
            "action": action_kind,
            "mode": "dual",
            "network": net_norm,
            "vault_outpoint": outpoint,
            "vault_amount": v_amt,
            "topup_sats": topup_int,
            "sponsor_outpoint": f"{s_txid}:{s_vout}",
            "sponsor_amount": s_amt,
            "outputs": [{"address": a, "value": v} for v, _, a in tx_outputs],
            "fee_sats": fee_sats,
        }
    else:
        if topup_int > 0:
            raise TransferKitSafetyError("topup_sats > 0 requires a sponsor UTXO (dual-input mode)")
        vin0_wit = max_pqsb_vin0_witness_bytes(level=lvl, script_len=script_len, lock_type=eff_lock_type)
        single_base = 4 + 1 + 41 + 1 + (8 + varint_len(len(dest_spk)) + len(dest_spk)) + 4
        single_wit = 2 + vin0_wit
        max_vsize = (4 * single_base + single_wit + 3) // 4
        fee_sats = int((rate * Decimal(max_vsize)).to_integral_value(rounding=ROUND_CEILING))
        vout0_sats = v_amt - fee_sats
        safe_floor = max(546, dust_limit_for_script_type(dest_type), ins_off + 546)
        if vout0_sats < safe_floor:
            raise TransferKitSafetyError(
                f"Single-input postage safety gate: {v_amt} - {fee_sats} = {vout0_sats} sats is below "
                f"safe Ordinals floor {safe_floor} sats (offset={ins_off}). Refusing to cut/burn inscription!"
            )
        tx_outputs = [(vout0_sats, dest_spk, dest_address)]
        tx = RawTx(version=2, locktime=int(solved_locktime if solved_locktime is not None else 500_000_000))
        tx.inputs.append(
            TxInput(clean_vtxid, v_vout, sequence=int(solved_vin0_sequence if solved_vin0_sequence is not None else 0x80000001))
        )
        tx.outputs.append((vout0_sats, dest_spk))
        intent_payload = {
            "action": action_kind,
            "mode": "single",
            "network": net_norm,
            "vault_outpoint": outpoint,
            "vault_amount": v_amt,
            "dest_address": dest_address,
            "vault_output_sats": vout0_sats,
            "fee_sats": fee_sats,
        }

    intent_hash = hashlib.sha256(json.dumps(intent_payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    reserve_local_vault_intent(
        reservations_dir,
        script_sha256=script_sha256,
        outpoint=outpoint,
        intent_hash=intent_hash,
    )

    vin0_witness: list[bytes] | None = None
    solve_tries = 0
    solver_used: str | None = None

    if lock is not None and (solve or (solved_vin0_sequence is not None and solved_locktime is not None)):
        if solved_vin0_sequence is not None and solved_locktime is not None and not solve:
            tx.inputs[0].sequence = int(solved_vin0_sequence)
            tx.locktime = int(solved_locktime)
            sol = lock.try_tx(tx, v_amt)
            if not sol or not lock.items_ok(tx, v_amt, sol):
                raise TransferKitSafetyError("Provided (solved_vin0_sequence, solved_locktime) does not satisfy PQSB lock")
            vin0_witness = lock.witness(tx, v_amt, sol)
            solver_used = "pre_solved_header"
        elif solve:
            native_bin = discover_native_solver(solver_bin)
            if native_bin:
                sol, solve_tries, _ = solve_with_native_binary(lock, tx, v_amt, native_bin)
                vin0_witness = lock.witness(tx, v_amt, sol)
                solver_used = f"native:{os.path.basename(native_bin)}"
            else:
                lock_level = lock.level_number()
                progress_cb = None
                if lock_level >= 72 and (max_python_tries is None or max_python_tries > 1_048_576):
                    lock_kind = (
                        "p2wsh-tags (~1.86e8 expected tries at Level-80)"
                        if isinstance(lock, TagLock)
                        else "p2wsh-pins (~3.75e9 expected tries at Level-80)"
                    )
                    sys.stderr.write(
                        f"[pqsb-transfer] Notice: running pure-Python single-core reference solver on Level-{lock_level} {lock_kind} "
                        "(no --solver binary provided). Expect minutes to hours in pure Python; "
                        "for sub-second GPU solving, pass --solver /path/to/qsb_solver or browser WebGPU (--solved-sequence / --solved-locktime).\n"
                    )
                    sys.stderr.flush()
                    t_start = time.monotonic()
                    t_last = [t_start]

                    def _report_progress(done_tries: int) -> None:
                        now = time.monotonic()
                        if now - t_last[0] >= 5.0:
                            elapsed = max(now - t_start, 1e-6)
                            rate = done_tries / elapsed
                            sys.stderr.write(
                                f"[pqsb-transfer] pure-Python solver progress: {done_tries:,} tries ({rate:,.0f} tries/s)...\n"
                            )
                            sys.stderr.flush()
                            t_last[0] = now

                    progress_cb = _report_progress
                sol, solve_tries = lock.search_python(
                    tx,
                    v_amt,
                    max_tries=max_python_tries,
                    progress_callback=progress_cb,
                )
                if not sol:
                    raise TransferKitSafetyError(
                        f"Python fallback solver did not find a valid nonce within {solve_tries} tries. "
                        "Provide --solver pointing to the native search binary for Level-80 vaults."
                    )
                vin0_witness = lock.witness(tx, v_amt, sol)
                solver_used = "python"

    unsigned_tx_bytes = tx.serialize(witness=False)

    if has_sponsor:
        psbt = bytearray(b"psbt\xff")
        psbt += _psbt_kv(0x00, unsigned_tx_bytes)
        psbt += b"\x00"

        in0_utxo = struct.pack("<Q", v_amt) + varint(len(vault_spk)) + vault_spk
        psbt += _psbt_kv(0x01, in0_utxo)
        if vin0_witness is not None:
            psbt += _psbt_kv(0x08, _serialize_witness_stack(vin0_witness))
        psbt += b"\x00"

        s_spk = address_to_script(sponsor_address.strip(), net_norm)  # type: ignore[union-attr]
        in1_utxo = struct.pack("<Q", int(sponsor_amount)) + varint(len(s_spk)) + s_spk  # type: ignore[arg-type]
        psbt += _psbt_kv(0x01, in1_utxo)
        if not (len(s_spk) == 34 and s_spk[:2] == b"\x51\x20"):
            psbt += _psbt_kv(0x03, struct.pack("<I", 1))
        psbt += b"\x00"

        for _ in tx_outputs:
            psbt += b"\x00"

        psbt_bytes = bytes(psbt)
        return {
            "action": action_kind,
            "mode": "dual",
            "network": net_norm,
            "dest_address": dest_address,
            "dest_script_type": dest_type,
            "vault_outpoint": outpoint,
            "inscription_offset": ins_off,
            "preserved_output_offset": ins_off,
            "vault_output_sats": vout0_sats,
            "topup_sats": topup_int,
            "fee_sats": fee_sats,
            "max_vsize": max_vsize,
            "effective_fee_rate": str((Decimal(fee_sats) / Decimal(max_vsize)).quantize(Decimal("0.01"))),
            "sequence_vin0": tx.inputs[0].sequence,
            "locktime": tx.locktime,
            "vin0_solved": vin0_witness is not None,
            "solver_used": solver_used,
            "solve_tries": solve_tries,
            "intent_hash": intent_hash,
            "mempool_guard": guard_report,
            "unsigned_tx_hex": unsigned_tx_bytes.hex(),
            "psbt_hex": psbt_bytes.hex(),
            "psbt_base64": base64.b64encode(psbt_bytes).decode("ascii"),
            "outputs": [{"address": a, "value": v} for v, _, a in tx_outputs],
        }

    signed_tx_hex: str | None = None
    txid_str = tx.txid()
    if vin0_witness is not None:
        tx.inputs[0].witness = vin0_witness
        signed_tx_hex = tx.serialize(witness=True).hex()
        txid_str = tx.txid()

    return {
        "action": action_kind,
        "mode": "single",
        "network": net_norm,
        "dest_address": dest_address,
        "dest_script_type": dest_type,
        "vault_outpoint": outpoint,
        "inscription_offset": ins_off,
        "preserved_output_offset": ins_off,
        "vault_output_sats": vout0_sats,
        "topup_sats": 0,
        "fee_sats": fee_sats,
        "max_vsize": max_vsize,
        "effective_fee_rate": str((Decimal(fee_sats) / Decimal(max_vsize)).quantize(Decimal("0.01"))),
        "sequence_vin0": tx.inputs[0].sequence,
        "locktime": tx.locktime,
        "vin0_solved": vin0_witness is not None,
        "solver_used": solver_used,
        "solve_tries": solve_tries,
        "intent_hash": intent_hash,
        "mempool_guard": guard_report,
        "txid": txid_str,
        "unsigned_tx_hex": unsigned_tx_bytes.hex(),
        "signed_tx_hex": signed_tx_hex,
    }


def rotate_vault(
    *,
    vault_txid: str,
    vault_vout: int,
    vault_amount: int,
    new_vault_address: str,
    vault_doc: dict | None = None,
    vault_address: str | None = None,
    fee_rate: float | str | Decimal = Decimal("1.0"),
    inscription_offset: int = 0,
    topup_sats: int = 0,
    sponsor_txid: str | None = None,
    sponsor_vout: int | None = None,
    sponsor_amount: int | None = None,
    sponsor_address: str | None = None,
    change_address: str | None = None,
    network: str | None = None,
    level: int = 80,
    lock_type: str = "p2wsh-pins",
    solve: bool = False,
    solver_bin: str | None = None,
    max_python_tries: int | None = None,
    solved_vin0_sequence: int | None = None,
    solved_locktime: int | None = None,
    esplora_bases: tuple[str, ...] | list[str] | None = None,
    http_get_json: Callable[[str], dict] | None = None,
    allow_offline: bool = False,
    reservations_dir: Path | None = None,
) -> dict:
    """Rotate a PQSB vault into a brand-new 62-char `v0_p2wsh` quantum vault (with optional postage top-up)."""
    return _execute_vault_transfer(
        action_kind="rotate",
        vault_doc=vault_doc,
        vault_txid=vault_txid,
        vault_vout=vault_vout,
        vault_amount=vault_amount,
        vault_address=vault_address,
        dest_address=new_vault_address,
        fee_rate=fee_rate,
        inscription_offset=inscription_offset,
        topup_sats=topup_sats,
        sponsor_txid=sponsor_txid,
        sponsor_vout=sponsor_vout,
        sponsor_amount=sponsor_amount,
        sponsor_address=sponsor_address,
        change_address=change_address,
        network=network,
        level=level,
        lock_type=lock_type,
        require_quantum_dest=True,
        forbid_quantum_dest=False,
        solve=solve,
        solver_bin=solver_bin,
        max_python_tries=max_python_tries,
        solved_vin0_sequence=solved_vin0_sequence,
        solved_locktime=solved_locktime,
        esplora_bases=esplora_bases,
        http_get_json=http_get_json,
        allow_offline=allow_offline,
        reservations_dir=reservations_dir,
    )


def p2p_send_vault(
    *,
    vault_txid: str,
    vault_vout: int,
    vault_amount: int,
    recipient_vault_address: str,
    vault_doc: dict | None = None,
    vault_address: str | None = None,
    fee_rate: float | str | Decimal = Decimal("1.0"),
    inscription_offset: int = 0,
    topup_sats: int = 0,
    sponsor_txid: str | None = None,
    sponsor_vout: int | None = None,
    sponsor_amount: int | None = None,
    sponsor_address: str | None = None,
    change_address: str | None = None,
    network: str | None = None,
    level: int = 80,
    lock_type: str = "p2wsh-pins",
    solve: bool = False,
    solver_bin: str | None = None,
    max_python_tries: int | None = None,
    solved_vin0_sequence: int | None = None,
    solved_locktime: int | None = None,
    esplora_bases: tuple[str, ...] | list[str] | None = None,
    http_get_json: Callable[[str], dict] | None = None,
    allow_offline: bool = False,
    reservations_dir: Path | None = None,
) -> dict:
    """Peer-to-peer transfer from one PQSB quantum vault to a recipient's 62-char `v0_p2wsh` quantum vault."""
    return _execute_vault_transfer(
        action_kind="p2p-send",
        vault_doc=vault_doc,
        vault_txid=vault_txid,
        vault_vout=vault_vout,
        vault_amount=vault_amount,
        vault_address=vault_address,
        dest_address=recipient_vault_address,
        fee_rate=fee_rate,
        inscription_offset=inscription_offset,
        topup_sats=topup_sats,
        sponsor_txid=sponsor_txid,
        sponsor_vout=sponsor_vout,
        sponsor_amount=sponsor_amount,
        sponsor_address=sponsor_address,
        change_address=change_address,
        network=network,
        level=level,
        lock_type=lock_type,
        require_quantum_dest=True,
        forbid_quantum_dest=False,
        solve=solve,
        solver_bin=solver_bin,
        max_python_tries=max_python_tries,
        solved_vin0_sequence=solved_vin0_sequence,
        solved_locktime=solved_locktime,
        esplora_bases=esplora_bases,
        http_get_json=http_get_json,
        allow_offline=allow_offline,
        reservations_dir=reservations_dir,
    )


def unvault_to_classic_wallet(
    *,
    vault_txid: str,
    vault_vout: int,
    vault_amount: int,
    classic_wallet_address: str,
    confirm_permanent_unvault: bool = False,
    vault_doc: dict | None = None,
    vault_address: str | None = None,
    fee_rate: float | str | Decimal = Decimal("1.0"),
    inscription_offset: int = 0,
    topup_sats: int = 0,
    sponsor_txid: str | None = None,
    sponsor_vout: int | None = None,
    sponsor_amount: int | None = None,
    sponsor_address: str | None = None,
    change_address: str | None = None,
    network: str | None = None,
    level: int = 80,
    lock_type: str = "p2wsh-pins",
    solve: bool = False,
    solver_bin: str | None = None,
    max_python_tries: int | None = None,
    solved_vin0_sequence: int | None = None,
    solved_locktime: int | None = None,
    esplora_bases: tuple[str, ...] | list[str] | None = None,
    http_get_json: Callable[[str], dict] | None = None,
    allow_offline: bool = False,
    reservations_dir: Path | None = None,
) -> dict:
    """Safely unvault an inscription to a standard Ordinals wallet (e.g. `bc1p` Taproot) with zero-burn offset check.

    Requires `confirm_permanent_unvault=True` because leaving a quantum vault permanently transitions
    the asset's consensus lineage from `PURE_QUANTUM` to `UNLOCKED_CLASSIC` (or `REVAULTED` if later re-vaulted).
    """
    if not confirm_permanent_unvault:
        raise TransferKitSafetyError(
            "Permanent unvault confirmation required: pass confirm_permanent_unvault=True "
            "(CLI flag --confirm-permanent-unvault). Unvaulting permanently strips PURE_QUANTUM lineage!"
        )
    res = _execute_vault_transfer(
        action_kind="unvault",
        vault_doc=vault_doc,
        vault_txid=vault_txid,
        vault_vout=vault_vout,
        vault_amount=vault_amount,
        vault_address=vault_address,
        dest_address=classic_wallet_address,
        fee_rate=fee_rate,
        inscription_offset=inscription_offset,
        topup_sats=topup_sats,
        sponsor_txid=sponsor_txid,
        sponsor_vout=sponsor_vout,
        sponsor_amount=sponsor_amount,
        sponsor_address=sponsor_address,
        change_address=change_address,
        network=network,
        level=level,
        lock_type=lock_type,
        require_quantum_dest=False,
        forbid_quantum_dest=True,
        solve=solve,
        solver_bin=solver_bin,
        max_python_tries=max_python_tries,
        solved_vin0_sequence=solved_vin0_sequence,
        solved_locktime=solved_locktime,
        esplora_bases=esplora_bases,
        http_get_json=http_get_json,
        allow_offline=allow_offline,
        reservations_dir=reservations_dir,
    )
    res["lineage_transition"] = "UNLOCKED_CLASSIC"
    return res


def bridge_csv_rescue(
    *,
    vault_doc: dict,
    original_vault_outpoint: str,
    bridge_txid: str,
    bridge_vout: int,
    bridge_amount: int,
    dest_address: str,
    otc_cosign_pubkey_hex: str | None = None,
    bridge_script_hex: str | None = None,
    csv_blocks: int = PREOPEN_BRIDGE_CSV_BLOCKS,
    fee_rate: float | str | Decimal = Decimal("1.0"),
    inscription_offset: int = 0,
    topup_sats: int = 0,
    sponsor_txid: str | None = None,
    sponsor_vout: int | None = None,
    sponsor_amount: int | None = None,
    sponsor_address: str | None = None,
    change_address: str | None = None,
    network: str | None = None,
    require_quantum_dest: bool = True,
    esplora_bases: tuple[str, ...] | list[str] | None = None,
    http_get_json: Callable[[str], dict] | None = None,
    allow_offline: bool = False,
) -> dict:
    """Trustlessly recover a 2-of-2 + CSV pre-opened bridge P2WSH output after `csv_blocks` (default 144 blocks) with zero cosigner cooperation."""
    lock = load_pqsb_lock_from_json(vault_doc)
    net_norm = normalize_network(network or vault_doc.get("network") or "main")
    orig_parts = str(original_vault_outpoint or "").strip().lower().split(":")
    if len(orig_parts) != 2 or len(orig_parts[0]) != 64:
        raise TransferKitSafetyError("original_vault_outpoint must be in '<64-hex-txid>:<vout>' format")
    norm_orig_op = f"{orig_parts[0]}:{int(orig_parts[1])}"

    eph_sk_bytes = derive_preopen_ephemeral_seckey(lock.script, lock.key.to_bytes(32, "big"), norm_orig_op)
    eph_sk_int = int.from_bytes(eph_sk_bytes, "big")
    eph_pub33 = ec_compress(ec_mul_g(eph_sk_int))

    if bridge_script_hex:
        b_script = bytes.fromhex(str(bridge_script_hex).strip())
        if otc_cosign_pubkey_hex:
            expected_bs = build_preopen_bridge_script(
                eph_pub33,
                bytes.fromhex(str(otc_cosign_pubkey_hex).strip()),
                csv_blocks=int(csv_blocks),
            )
            if b_script != expected_bs:
                raise TransferKitSafetyError("Provided bridge_script_hex does not match derived ephemeral key + otc_cosign_pubkey_hex")
        elif eph_pub33 not in b_script:
            raise TransferKitSafetyError("Derived ephemeral pubkey is not present in provided bridge_script_hex")
    elif otc_cosign_pubkey_hex:
        b_script = build_preopen_bridge_script(
            eph_pub33,
            bytes.fromhex(str(otc_cosign_pubkey_hex).strip()),
            csv_blocks=int(csv_blocks),
        )
    else:
        raise TransferKitSafetyError("Provide either otc_cosign_pubkey_hex or bridge_script_hex to reconstruct the bridge P2WSH script")

    bridge_addr = p2wsh_address(b_script, net_norm)
    bridge_spk = address_to_script(bridge_addr, net_norm)
    dest_spk, dest_type = _resolve_dest_script(dest_address, net_norm)
    if dest_spk == bridge_spk:
        raise TransferKitSafetyError("Destination address cannot equal the source bridge address")
    if require_quantum_dest:
        if dest_type != "v0_p2wsh":
            raise TransferKitSafetyError(f"CSV bridge rescue requires a fresh 62-char v0_p2wsh vault destination (got {dest_type})")
        check_fresh_vault_never_spent(
            dest_address,
            network=net_norm,
            esplora_bases=esplora_bases,
            http_get_json=http_get_json,
            allow_offline=allow_offline,
        )

    clean_btxid = str(bridge_txid or "").strip().lower()
    if len(clean_btxid) != 64:
        raise TransferKitSafetyError("bridge_txid must be a 64-char hex txid")
    b_vout = int(bridge_vout)
    b_amt = int(bridge_amount)
    ins_off = int(inscription_offset)
    topup_int = int(topup_sats)
    csv_int = int(csv_blocks)
    if not (1 <= csv_int <= 65535):
        raise TransferKitSafetyError("csv_blocks must be in 1..65535")
    if topup_int < 0:
        raise TransferKitSafetyError("topup_sats cannot be negative")
    if b_amt <= 0 or ins_off < 0 or ins_off >= b_amt:
        raise TransferKitSafetyError("Invalid bridge_amount or inscription_offset")

    rate = parse_fee_rate_decimal(fee_rate)
    # CSV OP_ELSE witness stack: [sig_seller_0x01 (<=73B), b"" (0B), bridge_script (113B)]
    vin0_wit = 1 + (1 + 73) + 1 + (varint_len(len(b_script)) + len(b_script))
    has_sponsor = sponsor_txid is not None

    if has_sponsor:
        if sponsor_vout is None or sponsor_amount is None or not sponsor_address:
            raise TransferKitSafetyError("Sponsored CSV rescue requires sponsor_txid, sponsor_vout, sponsor_amount, and sponsor_address")
        s_txid = str(sponsor_txid).strip().lower()
        if len(s_txid) != 64:
            raise TransferKitSafetyError("sponsor_txid must be a 64-char hex txid")
        s_vout = int(sponsor_vout)
        if f"{s_txid}:{s_vout}" == f"{clean_btxid}:{b_vout}":
            raise TransferKitSafetyError("Sponsor UTXO must be distinct from the bridge outpoint")
        s_amt = int(sponsor_amount)
        s_addr = sponsor_address.strip()
        chg_addr = (change_address or s_addr).strip()
        s_spk = address_to_script(s_addr, net_norm)
        s_stype, _ = script_to_address(s_spk, net_norm)
        if s_stype not in ("v0_p2wpkh", "v1_p2tr"):
            raise TransferKitSafetyError(
                f"Sponsor input must be native SegWit (v0_p2wpkh bc1q... or v1_p2tr bc1p...) for BIP-174 WITNESS_UTXO PSBT (got {s_stype})"
            )
        chg_spk = address_to_script(chg_addr, net_norm)
        chg_stype, _ = script_to_address(chg_spk, net_norm)

        dual_base = 4 + 1 + 41 + 41 + 1 + (8 + varint_len(len(dest_spk)) + len(dest_spk)) + (8 + varint_len(len(chg_spk)) + len(chg_spk)) + 4
        dual_wit = 2 + vin0_wit + sponsor_input_witness_bytes(s_stype)
        max_vsize = (4 * dual_base + dual_wit + 3) // 4
        fee_sats = int((rate * Decimal(max_vsize)).to_integral_value(rounding=ROUND_CEILING))
        needed_sats = fee_sats + topup_int
        if s_amt < needed_sats:
            raise TransferKitSafetyError(f"Sponsor UTXO insufficient: needs {needed_sats} sats, got {s_amt} sats")
        vout0_sats = b_amt + topup_int
        safe_floor = max(546, dust_limit_for_script_type(dest_type), ins_off + 546)
        if vout0_sats < safe_floor:
            raise TransferKitSafetyError(f"Output {vout0_sats} sats is below safe Ordinals floor {safe_floor} sats")
        change_sats = s_amt - needed_sats
        chg_dust = max(546, dust_limit_for_script_type(chg_stype))
        tx_outputs: list[tuple[int, bytes, str]] = [(vout0_sats, dest_spk, dest_address)]
        if change_sats >= chg_dust:
            tx_outputs.append((change_sats, chg_spk, chg_addr))
        else:
            fee_sats = s_amt - topup_int

        tx = RawTx(version=2, locktime=0)
        tx.inputs.append(TxInput(clean_btxid, b_vout, sequence=csv_int))
        tx.inputs.append(TxInput(s_txid, s_vout, sequence=0xFFFFFFFD))
        for val, spk, _ in tx_outputs:
            tx.outputs.append((val, spk))

        z0 = tx.bip143_digest(0, b_script, b_amt, sighash_type=0x01)
        sig0 = der_sig(*ecdsa_sign(eph_sk_int, z0), hashtype=0x01)
        wit0 = [sig0, b"", b_script]
        unsigned_bytes = tx.serialize(witness=False)

        psbt = bytearray(b"psbt\xff")
        psbt += _psbt_kv(0x00, unsigned_bytes) + b"\x00"
        psbt += _psbt_kv(0x01, struct.pack("<Q", b_amt) + varint(len(bridge_spk)) + bridge_spk)
        psbt += _psbt_kv(0x08, _serialize_witness_stack(wit0)) + b"\x00"
        psbt += _psbt_kv(0x01, struct.pack("<Q", s_amt) + varint(len(s_spk)) + s_spk)
        if not (len(s_spk) == 34 and s_spk[:2] == b"\x51\x20"):
            psbt += _psbt_kv(0x03, struct.pack("<I", 1))
        psbt += b"\x00"
        for _ in tx_outputs:
            psbt += b"\x00"
        psbt_bytes = bytes(psbt)
        return {
            "action": "bridge-csv-rescue",
            "mode": "dual",
            "network": net_norm,
            "bridge_address": bridge_addr,
            "bridge_outpoint": f"{clean_btxid}:{b_vout}",
            "csv_blocks": csv_int,
            "dest_address": dest_address,
            "vault_output_sats": vout0_sats,
            "fee_sats": fee_sats,
            "max_vsize": max_vsize,
            "psbt_hex": psbt_bytes.hex(),
            "psbt_base64": base64.b64encode(psbt_bytes).decode("ascii"),
            "outputs": [{"address": a, "value": v} for v, _, a in tx_outputs],
        }

    if topup_int > 0:
        raise TransferKitSafetyError("topup_sats > 0 requires a sponsor UTXO")
    single_base = 4 + 1 + 41 + 1 + (8 + varint_len(len(dest_spk)) + len(dest_spk)) + 4
    single_wit = 2 + vin0_wit
    max_vsize = (4 * single_base + single_wit + 3) // 4
    fee_sats = int((rate * Decimal(max_vsize)).to_integral_value(rounding=ROUND_CEILING))
    vout0_sats = b_amt - fee_sats
    safe_floor = max(546, dust_limit_for_script_type(dest_type), ins_off + 546)
    if vout0_sats < safe_floor:
        raise TransferKitSafetyError(
            f"Bridge balance {b_amt} - fee {fee_sats} = {vout0_sats} sats is below safe floor {safe_floor} sats; provide --sponsor-outpoint"
        )
    tx = RawTx(version=2, locktime=0)
    tx.inputs.append(TxInput(clean_btxid, b_vout, sequence=csv_int))
    tx.outputs.append((vout0_sats, dest_spk))
    z0 = tx.bip143_digest(0, b_script, b_amt, sighash_type=0x01)
    sig0 = der_sig(*ecdsa_sign(eph_sk_int, z0), hashtype=0x01)
    tx.inputs[0].witness = [sig0, b"", b_script]
    signed_hex = tx.serialize(witness=True).hex()
    return {
        "action": "bridge-csv-rescue",
        "mode": "single",
        "network": net_norm,
        "bridge_address": bridge_addr,
        "bridge_outpoint": f"{clean_btxid}:{b_vout}",
        "csv_blocks": csv_int,
        "dest_address": dest_address,
        "vault_output_sats": vout0_sats,
        "fee_sats": fee_sats,
        "max_vsize": max_vsize,
        "txid": tx.txid(),
        "signed_tx_hex": signed_hex,
    }
