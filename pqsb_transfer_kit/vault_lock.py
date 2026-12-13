"""Lock or re-vault an existing classic (`bc1p` / `bc1q`) Ordinals inscription into a fresh 62-char PQSB (`v0_p2wsh`) quantum vault.

Enforces four strict Ordinals FIFO zero-burn invariants:
1. Co-located multi-inscription UTXO protection: refuses to split if `co_located_inscriptions_count > 1`.
2. Destination fresh-vault hygiene: destination MUST be a 62-char `v0_p2wsh` quantum vault with 0 historical on-chain spends.
3. `offset == 0` normalization (`normalize_offset_to_zero=True`):
   - `inscription_offset == 0`: `vin[0] = inscription_utxo`, `vin[1] = fee_utxo` -> `vout[0] = dest_vault` (`new_offset == 0`).
   - `inscription_offset >= change_dust`: `vin[0] = inscription_utxo`, `vin[1] = fee_utxo` -> `vout[0] = leading_peel (ins_offset)`,
     `vout[1] = dest_vault` (`new_offset == 0`).
   - `0 < inscription_offset < change_dust`: prepends `vin[0] = dummy_utxo (>= 600 sats)` before `vin[1] = inscription_utxo`,
     `vin[2] = fee_utxo` -> `vout[0] = dummy_amount + ins_offset` (returned to user wallet above dust!),
     `vout[1] = dest_vault` (`new_offset == 0`).
4. Fee input (`vin_fee`) is ALWAYS placed strictly AFTER `inscription_utxo` so fee inputs never push the inscription sat into change or miner fee.
"""
from __future__ import annotations

import base64
from decimal import Decimal, ROUND_CEILING
import secrets
import struct
from typing import Callable

from .crypto_primitives import (
    RawTx,
    TxInput,
    address_to_script,
    normalize_network,
    script_to_address,
    varint,
    varint_len,
)
from .seed_vault import derive_vault_from_seed, encode_rescue_code, export_clean_vault_json
from .transfer_core import (
    TransferKitSafetyError,
    _psbt_kv,
    _resolve_dest_script,
    check_fresh_vault_never_spent,
    dust_limit_for_script_type,
    parse_fee_rate_decimal,
    sponsor_input_witness_bytes,
)

DEFAULT_TARGET_VAULT_POSTAGE_SATS = 1000
MIN_DUMMY_ALIGN_SATS = 600


def lock_inscription_into_vault(
    *,
    inscription_txid: str,
    inscription_vout: int,
    inscription_amount: int,
    inscription_address: str,
    fee_txid: str,
    fee_vout: int,
    fee_amount: int,
    fee_address: str,
    dest_vault_address: str | None = None,
    generate_fresh_vault: bool = False,
    fresh_seed_hex: str | None = None,
    rescue_passphrase: str | None = None,
    inscription_offset: int = 0,
    co_located_inscriptions_count: int = 1,
    target_vault_postage_sats: int = DEFAULT_TARGET_VAULT_POSTAGE_SATS,
    normalize_offset_to_zero: bool = True,
    dummy_txid: str | None = None,
    dummy_vout: int | None = None,
    dummy_amount: int | None = None,
    dummy_address: str | None = None,
    change_address: str | None = None,
    fee_rate: float | str | Decimal = Decimal("2.0"),
    level: int = 80,
    network: str = "main",
    lock_type: str = "p2wsh-pins",
    esplora_bases: tuple[str, ...] | list[str] | None = None,
    http_get_json: Callable[[str], dict] | None = None,
    allow_offline: bool = False,
) -> dict:
    """Build an Ordinals-safe PSBT locking a `bc1p`/`bc1q` inscription into a fresh 62-char `v0_p2wsh` vault."""
    net_norm = normalize_network(network)
    rate = parse_fee_rate_decimal(fee_rate)

    if int(co_located_inscriptions_count) > 1:
        raise TransferKitSafetyError(
            f"Refusing to lock UTXO {inscription_txid}:{inscription_vout} containing "
            f"{co_located_inscriptions_count} co-located inscriptions; split them first to prevent sat-cutting."
        )

    ins_txid_clean = str(inscription_txid or "").strip().lower()
    fee_txid_clean = str(fee_txid or "").strip().lower()
    if len(ins_txid_clean) != 64 or len(fee_txid_clean) != 64:
        raise TransferKitSafetyError("inscription_txid and fee_txid must be 64-char hex txids")
    ins_vout_int = int(inscription_vout)
    fee_vout_int = int(fee_vout)
    if f"{ins_txid_clean}:{ins_vout_int}" == f"{fee_txid_clean}:{fee_vout_int}":
        raise TransferKitSafetyError("fee_utxo must be distinct from inscription_utxo")

    ins_val = int(inscription_amount)
    ins_off = int(inscription_offset)
    fee_val = int(fee_amount)
    target_postage = int(target_vault_postage_sats)

    if ins_val <= 0 or ins_off < 0 or ins_off >= ins_val:
        raise TransferKitSafetyError(
            f"Invalid inscription_amount ({ins_val}) or inscription_offset ({ins_off}) outside [0, {ins_val})"
        )
    if fee_val < 546:
        raise TransferKitSafetyError(f"fee_amount ({fee_val}) is below 546 sats")
    if target_postage < 546:
        raise TransferKitSafetyError(f"target_vault_postage_sats ({target_postage}) must be >= 546 sats")

    ins_spk = address_to_script(inscription_address.strip(), net_norm)
    ins_stype, _ = script_to_address(ins_spk, net_norm)
    if ins_stype == "v0_p2wsh":
        raise TransferKitSafetyError(
            "Source inscription is already inside a v0_p2wsh vault; use rotate_vault or p2p_send_vault instead."
        )
    if ins_stype not in ("v0_p2wpkh", "v1_p2tr"):
        raise TransferKitSafetyError(
            f"Source inscription input must be native SegWit (v0_p2wpkh bc1q... or v1_p2tr bc1p...) for BIP-174 WITNESS_UTXO PSBT (got {ins_stype})"
        )

    fee_spk = address_to_script(fee_address.strip(), net_norm)
    fee_stype, _ = script_to_address(fee_spk, net_norm)
    if fee_stype not in ("v0_p2wpkh", "v1_p2tr"):
        raise TransferKitSafetyError(
            f"Fee input must be native SegWit (v0_p2wpkh bc1q... or v1_p2tr bc1p...) for BIP-174 WITNESS_UTXO PSBT (got {fee_stype})"
        )
    chg_addr = (change_address or fee_address).strip()
    chg_spk = address_to_script(chg_addr, net_norm)
    chg_stype, _ = script_to_address(chg_spk, net_norm)
    chg_dust = max(546, dust_limit_for_script_type(chg_stype))

    generated_vault: dict | None = None
    rescue_code: str | None = None
    if generate_fresh_vault or not dest_vault_address:
        seed_bytes = bytes.fromhex(fresh_seed_hex) if fresh_seed_hex else secrets.token_bytes(32)
        derived = derive_vault_from_seed(seed_bytes, level=int(level), network=net_norm, lock_type=lock_type)
        dest_addr = derived["address"]
        generated_vault = export_clean_vault_json(derived)
        if rescue_passphrase:
            rescue_code = encode_rescue_code(
                seed_bytes,
                rescue_passphrase,
                level=int(level),
                network=net_norm,
                lock_type=lock_type,
            )
    else:
        dest_addr = dest_vault_address.strip()

    dest_spk, dest_type = _resolve_dest_script(dest_addr, net_norm)
    if dest_type != "v0_p2wsh":
        raise TransferKitSafetyError(f"Destination vault must be a 62-char v0_p2wsh quantum vault (got {dest_type})")
    if dest_spk == ins_spk:
        raise TransferKitSafetyError("Destination vault cannot equal source inscription script")

    fresh_report = check_fresh_vault_never_spent(
        dest_addr,
        network=net_norm,
        esplora_bases=esplora_bases,
        http_get_json=http_get_json,
        allow_offline=allow_offline,
    )

    vins: list[tuple[str, int, int, bytes, str]] = []
    leading_peel_sats = 0
    new_offset = 0

    if ins_off == 0:
        vins.append((ins_txid_clean, ins_vout_int, ins_val, ins_spk, ins_stype))
        vins.append((fee_txid_clean, fee_vout_int, fee_val, fee_spk, fee_stype))
        vault_out_sats = target_postage
        new_offset = 0
    elif normalize_offset_to_zero:
        if ins_off >= chg_dust:
            leading_peel_sats = ins_off
            vins.append((ins_txid_clean, ins_vout_int, ins_val, ins_spk, ins_stype))
            vins.append((fee_txid_clean, fee_vout_int, fee_val, fee_spk, fee_stype))
            vault_out_sats = target_postage
            new_offset = 0
        else:
            # 0 < ins_off < chg_dust: MUST prepend a >= 600-sat dummy UTXO at vin[0] to prevent dust rejection!
            if dummy_txid is None or dummy_vout is None or dummy_amount is None or not dummy_address:
                raise TransferKitSafetyError(
                    f"inscription_offset={ins_off} is positive but below change dust ({chg_dust} sats). "
                    f"Provide a clean dummy UTXO (>= {MIN_DUMMY_ALIGN_SATS} sats) via dummy_txid/dummy_vout/dummy_amount/dummy_address "
                    "to normalize new_offset=0 safely, or pass normalize_offset_to_zero=False."
                )
            d_txid = str(dummy_txid).strip().lower()
            d_vout = int(dummy_vout)
            d_val = int(dummy_amount)
            if len(d_txid) != 64 or d_val < MIN_DUMMY_ALIGN_SATS:
                raise TransferKitSafetyError(f"dummy_utxo must have valid 64-char txid and amount >= {MIN_DUMMY_ALIGN_SATS} sats")
            used_ops = {f"{ins_txid_clean}:{ins_vout_int}", f"{fee_txid_clean}:{fee_vout_int}"}
            if f"{d_txid}:{d_vout}" in used_ops:
                raise TransferKitSafetyError("dummy_utxo must be distinct from inscription_utxo and fee_utxo")
            d_spk = address_to_script(dummy_address.strip(), net_norm)
            d_stype, _ = script_to_address(d_spk, net_norm)
            if d_stype not in ("v0_p2wpkh", "v1_p2tr"):
                raise TransferKitSafetyError(
                    f"Dummy input must be native SegWit (v0_p2wpkh bc1q... or v1_p2tr bc1p...) for BIP-174 WITNESS_UTXO PSBT (got {d_stype})"
                )
            leading_peel_sats = d_val + ins_off
            vins.append((d_txid, d_vout, d_val, d_spk, d_stype))
            vins.append((ins_txid_clean, ins_vout_int, ins_val, ins_spk, ins_stype))
            vins.append((fee_txid_clean, fee_vout_int, fee_val, fee_spk, fee_stype))
            vault_out_sats = target_postage
            new_offset = 0
    else:
        vins.append((ins_txid_clean, ins_vout_int, ins_val, ins_spk, ins_stype))
        vins.append((fee_txid_clean, fee_vout_int, fee_val, fee_spk, fee_stype))
        vault_out_sats = max(target_postage, ins_off + 546)
        new_offset = ins_off

    # Estimate exact SegWit vsize with change output present
    prelim_outputs: list[tuple[int, bytes, str]] = []
    if leading_peel_sats > 0:
        prelim_outputs.append((leading_peel_sats, chg_spk, chg_addr))
    vault_vout_index = len(prelim_outputs)
    prelim_outputs.append((vault_out_sats, dest_spk, dest_addr))
    prelim_outputs.append((chg_dust, chg_spk, chg_addr))

    base_bytes = 4 + varint_len(len(vins)) + (41 * len(vins)) + varint_len(len(prelim_outputs))
    for _, ospk, _ in prelim_outputs:
        base_bytes += 8 + varint_len(len(ospk)) + len(ospk)
    base_bytes += 4
    wit_bytes = 2 + sum(sponsor_input_witness_bytes(st) for _, _, _, _, st in vins)
    max_vsize = (4 * base_bytes + wit_bytes + 3) // 4
    miner_fee_sats = int((rate * Decimal(max_vsize)).to_integral_value(rounding=ROUND_CEILING))

    total_in_sats = sum(v[2] for v in vins)
    needed_without_change = leading_peel_sats + vault_out_sats + miner_fee_sats
    if total_in_sats < needed_without_change:
        raise TransferKitSafetyError(
            f"Insufficient input sats to lock inscription: inputs total {total_in_sats} sats, "
            f"requires {needed_without_change} sats (peel={leading_peel_sats}, vault={vault_out_sats}, fee={miner_fee_sats})"
        )

    change_sats = total_in_sats - needed_without_change
    final_outputs: list[tuple[int, bytes, str]] = []
    if leading_peel_sats > 0:
        final_outputs.append((leading_peel_sats, chg_spk, chg_addr))
    final_outputs.append((vault_out_sats, dest_spk, dest_addr))
    if change_sats >= chg_dust:
        final_outputs.append((change_sats, chg_spk, chg_addr))
    else:
        miner_fee_sats += change_sats
        change_sats = 0

    # Final Ordinals FIFO mathematical proof check before emitting PSBT!
    ins_input_pos = next(idx for idx, v in enumerate(vins) if v[0] == ins_txid_clean and v[1] == ins_vout_int)
    tx_ins_sat_index = sum(v[2] for v in vins[:ins_input_pos]) + ins_off
    sats_before_vault = sum(o[0] for o in final_outputs[:vault_vout_index])
    computed_new_offset = tx_ins_sat_index - sats_before_vault
    if computed_new_offset != new_offset or not (0 <= computed_new_offset < vault_out_sats):
        raise TransferKitSafetyError(
            f"FIFO offset invariant failed: computed_new_offset={computed_new_offset}, expected={new_offset}"
        )

    tx = RawTx(version=2, locktime=0)
    for v_txid, v_vout, _, _, _ in vins:
        tx.inputs.append(TxInput(v_txid, v_vout, sequence=0xFFFFFFFD))
    for val, ospk, _ in final_outputs:
        tx.outputs.append((val, ospk))

    unsigned_tx_bytes = tx.serialize(witness=False)
    psbt = bytearray(b"psbt\xff")
    psbt += _psbt_kv(0x00, unsigned_tx_bytes)
    psbt += b"\x00"
    for _, _, v_amt, v_spk, _ in vins:
        utxo_ser = struct.pack("<Q", int(v_amt)) + varint(len(v_spk)) + v_spk
        psbt += _psbt_kv(0x01, utxo_ser)
        if not (len(v_spk) == 34 and v_spk[:2] == b"\x51\x20"):
            psbt += _psbt_kv(0x03, struct.pack("<I", 1))  # SIGHASH_ALL for non-Taproot inputs
        psbt += b"\x00"
    for _ in final_outputs:
        psbt += b"\x00"
    psbt_bytes = bytes(psbt)

    return {
        "action": "lock-inscription",
        "network": net_norm,
        "source_outpoint": f"{ins_txid_clean}:{ins_vout_int}",
        "source_offset": ins_off,
        "dest_vault_address": dest_addr,
        "vault_vout_index": vault_vout_index,
        "vault_output_sats": vault_out_sats,
        "new_vault_offset": computed_new_offset,
        "single_input_self_pay_ready": computed_new_offset == 0 and vault_out_sats >= 780,
        "leading_peel_sats": leading_peel_sats,
        "change_sats": change_sats,
        "fee_sats": miner_fee_sats,
        "max_vsize": max_vsize,
        "fresh_vault_guard": fresh_report,
        "generated_vault_json": generated_vault,
        "rescue_code": rescue_code,
        "unsigned_tx_hex": unsigned_tx_bytes.hex(),
        "psbt_hex": psbt_bytes.hex(),
        "psbt_base64": base64.b64encode(psbt_bytes).decode("ascii"),
        "outputs": [{"vout": i, "address": a, "value": v} for i, (v, _, a) in enumerate(final_outputs)],
    }
