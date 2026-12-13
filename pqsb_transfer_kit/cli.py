"""Command-line interface for pqsb-transfer-kit."""
from __future__ import annotations

import argparse
from decimal import Decimal
import getpass
import json
import os
from pathlib import Path
import secrets
import sys
import tempfile

from .bunker_dual_lock import CollaborativeBunkerLock
from .keyring_bundle import create_encrypted_keyring, decrypt_encrypted_keyring
from .seed_vault import (
    decode_rescue_code,
    derive_vault_from_seed,
    encode_rescue_code,
    export_clean_vault_json,
    get_deterministic_test_vectors,
)
from .transfer_core import (
    TransferKitError,
    bridge_csv_rescue,
    check_mempool_outspend_guard,
    p2p_send_vault,
    rotate_vault,
    unvault_to_classic_wallet,
)
from .vault_lock import lock_inscription_into_vault


def _atomic_write_json(path: Path, doc: dict) -> None:
    target = Path(path).resolve()
    target.parent.mkdir(parents=True, exist_ok=True)
    raw = (json.dumps(doc, indent=2) + "\n").encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.tmp.", dir=str(target.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(raw)
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass
        try:
            os.chmod(tmp_path, 0o600)
        except OSError:
            pass
        os.replace(tmp_path, target)
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


def _read_passphrase(
    args: argparse.Namespace,
    *,
    confirm: bool = False,
    min_chars: int = 6,
    label: str = "Vault rescue passphrase",
) -> str:
    if getattr(args, "passphrase_env", None):
        val = os.environ.get(args.passphrase_env, "")
        if not val:
            raise ValueError(f"Environment variable '{args.passphrase_env}' is empty or unset")
        return val
    if getattr(args, "passphrase_stdin", False):
        return sys.stdin.readline().rstrip("\r\n")
    p1 = getpass.getpass(f"{label} (>= {int(min_chars)} chars): ")
    if confirm:
        p2 = getpass.getpass(f"Confirm {label.lower()}: ")
        if p1 != p2:
            raise ValueError("Passphrases do not match")
    return p1


def _parse_outpoint(outpoint: str) -> tuple[str, int]:
    parts = str(outpoint or "").strip().split(":")
    if len(parts) != 2 or len(parts[0].strip()) != 64:
        raise ValueError("Outpoint must be in '<64-hex-txid>:<vout>' format")
    return parts[0].strip().lower(), int(parts[1].strip())


def _add_common_transfer_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--vault-outpoint", required=True, help="Vault UTXO outpoint '<txid>:<vout>'")
    p.add_argument("--vault-amount", required=True, type=int, help="Current vault UTXO value in satoshis")
    p.add_argument("--vault-json", help="Path to source PQSB vault.json (required when --solve is set)")
    p.add_argument("--vault-address", help="Source 62-char vault address (optional if --vault-json is given)")
    p.add_argument("--fee-rate", default="1.0", help="Target miner fee rate in sat/vB (min 0.15)")
    p.add_argument("--offset", type=int, default=0, help="Ordinals 0-based satoshi offset within the vault UTXO")
    p.add_argument("--topup-sats", type=int, default=0, help="Extra postage sats to add in dual-input mode")
    p.add_argument("--sponsor-outpoint", help="Optional wallet fee-sponsor UTXO '<txid>:<vout>' for dual-input PSBT")
    p.add_argument("--sponsor-amount", type=int, help="Sponsor UTXO value in satoshis")
    p.add_argument("--sponsor-address", help="Sponsor UTXO address (P2TR / P2WPKH)")
    p.add_argument("--change-address", help="Optional explicit change address (defaults to --sponsor-address)")
    p.add_argument("--network", default=None, help="Bitcoin network: main | regtest | signet | test")
    p.add_argument(
        "--lock-type",
        choices=["p2wsh-tags", "p2wsh-pins"],
        default="p2wsh-tags",
        help="PQSB lock layout when --vault-json is omitted (auto-detected when --vault-json is given)",
    )
    p.add_argument("--level", type=int, default=80, help="PQSB security level when --vault-json is omitted")
    p.add_argument("--solve", action="store_true", help="Solve and attach vin[0] PQSB witness")
    p.add_argument("--solver", default=None, help="Path to native PQSB search binary")
    p.add_argument("--max-python-tries", type=int, default=None, help="Optional cap for Python fallback solver")
    p.add_argument("--esplora-url", action="append", default=None, help="Custom Esplora base URL(s) for mempool outspend check")
    p.add_argument("--offline", action="store_true", help="Skip online Esplora check for air-gapped signing")
    p.add_argument(
        "--reservations-dir",
        default=None,
        help="Local directory storing one-time vault intent locks (auto-enabled under ~/.pqsb-transfer-kit/reservations when --solve is set)",
    )
    p.add_argument("--output", help="Optional file path to write JSON output bundle")


def _extract_common_kwargs(args: argparse.Namespace) -> dict:
    v_txid, v_vout = _parse_outpoint(args.vault_outpoint)
    vault_doc = None
    if args.vault_json:
        vault_doc = json.loads(Path(args.vault_json).read_text(encoding="utf-8"))
    s_txid = None
    s_vout = None
    if args.sponsor_outpoint:
        s_txid, s_vout = _parse_outpoint(args.sponsor_outpoint)
    if args.reservations_dir:
        res_dir: Path | None = Path(args.reservations_dir)
    elif args.solve:
        res_dir = Path.home() / ".pqsb-transfer-kit" / "reservations"
    else:
        res_dir = None
    return {
        "vault_doc": vault_doc,
        "vault_txid": v_txid,
        "vault_vout": v_vout,
        "vault_amount": int(args.vault_amount),
        "vault_address": args.vault_address,
        "fee_rate": Decimal(str(args.fee_rate)),
        "inscription_offset": int(args.offset),
        "topup_sats": int(args.topup_sats),
        "sponsor_txid": s_txid,
        "sponsor_vout": s_vout,
        "sponsor_amount": args.sponsor_amount,
        "sponsor_address": args.sponsor_address,
        "change_address": args.change_address,
        "network": args.network,
        "level": int(args.level),
        "lock_type": str(args.lock_type),
        "solve": bool(args.solve),
        "solver_bin": args.solver,
        "max_python_tries": args.max_python_tries,
        "esplora_bases": args.esplora_url,
        "allow_offline": bool(args.offline),
        "reservations_dir": res_dir,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pqsb-transfer",
        description="Open-source PQSB (p2wsh-tags & p2wsh-pins) vault derivation, transfer, lock, keyring, rescue code, and safe unvault CLI.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # 1. rotate
    p_rot = sub.add_parser("rotate", help="Rotate a PQSB vault to a brand-new 62-char quantum vault (with optional top-up)")
    _add_common_transfer_args(p_rot)
    p_rot.add_argument("--to-vault", required=True, help="Destination fresh 62-char P2WSH quantum vault address")

    # 2. p2p-send
    p_p2p = sub.add_parser("p2p-send", help="Send a PQSB vault asset peer-to-peer to another 62-char quantum vault")
    _add_common_transfer_args(p_p2p)
    p_p2p.add_argument("--to-vault", required=True, help="Recipient's 62-char P2WSH quantum vault address")

    # 3. unvault
    p_unv = sub.add_parser(
        "unvault",
        help="Permanently unvault an inscription to a classic Ordinals wallet (e.g. bc1p Taproot) for UniSat/Ord trading",
    )
    _add_common_transfer_args(p_unv)
    p_unv.add_argument("--to-wallet", required=True, help="Destination non-quantum Ordinals wallet address (e.g. bc1p...)")
    p_unv.add_argument(
        "--confirm-permanent-unvault",
        action="store_true",
        help="Explicit acknowledgement that unvaulting permanently strips PURE_QUANTUM lineage",
    )

    # 4. derive
    p_der = sub.add_parser("derive", help="Derive a standard PQSB vault.json (p2wsh-tags or p2wsh-pins) from a 32-byte seed")
    p_der.add_argument("--seed-hex", default=None, help="64-char hex seed (if omitted, generates 32 CSPRNG bytes)")
    p_der.add_argument("--lock-type", choices=["p2wsh-tags", "p2wsh-pins"], default="p2wsh-tags", help="PQSB lock layout (default: p2wsh-tags)")
    p_der.add_argument("--level", type=int, default=80, help="PQSB security level (64..95)")
    p_der.add_argument("--network", default="main", help="Bitcoin network: main | regtest | signet | test")
    p_der.add_argument("--out-vault", required=True, help="Output path for clean standard vault.json (never stores seed)")
    p_der.add_argument("--emit-rescue", action="store_true", help="Also encrypt and print an otcvault1: rescue code")
    p_der.add_argument("--passphrase-env", default=None, help="Read rescue passphrase from environment variable")
    p_der.add_argument("--passphrase-stdin", action="store_true", help="Read rescue passphrase from stdin")

    # 5. rescue-encode
    p_enc = sub.add_parser("rescue-encode", help="Encrypt a 32-byte hex seed into a compact otcvault1: rescue code")
    p_enc.add_argument("--seed-hex", required=True, help="64-char hex seed")
    p_enc.add_argument("--lock-type", choices=["p2wsh-tags", "p2wsh-pins"], default="p2wsh-tags", help="PQSB lock layout (default: p2wsh-tags)")
    p_enc.add_argument("--expected-address", default=None, help="Optional 62-char vault address to auto-match p2wsh-tags vs p2wsh-pins")
    p_enc.add_argument("--level", type=int, default=80, help="PQSB security level")
    p_enc.add_argument("--network", default="main", help="Bitcoin network: main | regtest | signet | test")
    p_enc.add_argument("--passphrase-env", default=None, help="Read passphrase from environment variable")
    p_enc.add_argument("--passphrase-stdin", action="store_true", help="Read passphrase from stdin")

    # 6. rescue-decode
    p_dec = sub.add_parser("rescue-decode", help="Offline-recover a clean standard vault.json from an otcvault1: rescue code")
    p_dec.add_argument("--code", required=True, help="Rescue code string ('otcvault1:...' or '.otcvault1:...')")
    p_dec.add_argument("--out-vault", required=True, help="Output path for recovered standard vault.json")
    p_dec.add_argument("--passphrase-env", default=None, help="Read passphrase from environment variable")
    p_dec.add_argument("--passphrase-stdin", action="store_true", help="Read passphrase from stdin")

    # 7. check-outspend
    p_chk = sub.add_parser("check-outspend", help="Check Esplora mempool/confirmed outspend guard for a vault UTXO")
    p_chk.add_argument("--vault-outpoint", required=True, help="Vault UTXO outpoint '<txid>:<vout>'")
    p_chk.add_argument("--network", default="main", help="Bitcoin network")
    p_chk.add_argument("--esplora-url", action="append", default=None, help="Custom Esplora base URL(s)")

    # 8. test-vectors
    sub.add_parser("test-vectors", help="Print deterministic cross-language test vectors for seed bytes(range(32))")

    # 9. lock-inscription
    p_lck = sub.add_parser(
        "lock-inscription",
        help="Lock an existing classic (bc1p / bc1q) Ordinals inscription into a fresh 62-char PQSB vault with offset=0 normalization",
    )
    p_lck.add_argument("--inscription-outpoint", required=True, help="Classic inscription UTXO '<txid>:<vout>'")
    p_lck.add_argument("--inscription-amount", required=True, type=int, help="Inscription UTXO value in sats")
    p_lck.add_argument("--inscription-address", required=True, help="Source classic wallet address (e.g. bc1p...)")
    p_lck.add_argument("--offset", type=int, default=0, help="0-based satoshi offset of inscription within source UTXO")
    p_lck.add_argument("--fee-outpoint", required=True, help="Distinct wallet fee-paying UTXO '<txid>:<vout>'")
    p_lck.add_argument("--fee-amount", required=True, type=int, help="Fee UTXO value in sats")
    p_lck.add_argument("--fee-address", required=True, help="Fee UTXO wallet address")
    p_lck.add_argument("--dummy-outpoint", default=None, help="Clean >=600-sat dummy UTXO '<txid>:<vout>' when 0 < offset < dust")
    p_lck.add_argument("--dummy-amount", type=int, default=None, help="Dummy UTXO value in sats")
    p_lck.add_argument("--dummy-address", default=None, help="Dummy UTXO address")
    p_lck.add_argument("--to-vault", default=None, help="Destination fresh 62-char vault address (omit with --generate-fresh)")
    p_lck.add_argument("--generate-fresh", action="store_true", help="Generate a brand-new PQSB vault.json automatically (requires --out-vault)")
    p_lck.add_argument("--out-vault", default=None, help="Required path to persist generated vault.json when --generate-fresh is used (or --to-vault is omitted)")
    p_lck.add_argument("--co-located-count", type=int, default=1, help="Number of inscriptions in the source UTXO (>1 is refused to prevent sat-cutting)")
    p_lck.add_argument("--no-normalize-offset", action="store_true", help="Preserve non-zero inscription offset instead of peeling to offset=0")
    p_lck.add_argument("--postage-sats", type=int, default=1000, help="Target vault postage in sats (default 1000 for self-pay readiness)")
    p_lck.add_argument("--fee-rate", default="2.0", help="Miner fee rate in sat/vB")
    p_lck.add_argument("--change-address", default=None, help="Optional change address (defaults to --fee-address)")
    p_lck.add_argument("--network", default="main", help="Bitcoin network: main | regtest | signet | test")
    p_lck.add_argument("--level", type=int, default=80, help="PQSB security level when --generate-fresh is used")
    p_lck.add_argument("--lock-type", choices=["p2wsh-tags", "p2wsh-pins"], default="p2wsh-tags", help="PQSB lock layout when --generate-fresh is used")
    p_lck.add_argument("--esplora-url", action="append", default=None, help="Custom Esplora base URL(s)")
    p_lck.add_argument("--offline", action="store_true", help="Skip online Esplora freshness check")
    p_lck.add_argument("--output", default=None, help="Optional path to save output PSBT bundle JSON")

    # 10. keyring-gen
    p_krg = sub.add_parser("keyring-gen", help="Generate an encrypted multi-vault keyring (.otckeyring.json) + 0-key public address pool")
    p_krg.add_argument("--count", type=int, default=10, help="Number of fresh PQSB vaults in the keyring (1..500)")
    p_krg.add_argument("--mode", choices=["independent_random", "hd_master_seed"], default="independent_random")
    p_krg.add_argument("--lock-type", choices=["p2wsh-tags", "p2wsh-pins"], default="p2wsh-tags", help="PQSB lock layout (default: p2wsh-tags)")
    p_krg.add_argument("--level", type=int, default=80, help="PQSB security level")
    p_krg.add_argument("--network", default="main", help="Bitcoin network")
    p_krg.add_argument("--out-keyring", required=True, help="Output path for encrypted .otckeyring.json")
    p_krg.add_argument("--out-public-pool", default=None, help="Optional output path for 00_PUBLIC_ADDRESS_POOL.json")
    p_krg.add_argument("--passphrase-env", default=None, help="Read passphrase from environment variable")
    p_krg.add_argument("--passphrase-stdin", action="store_true", help="Read passphrase from stdin")

    # 11. keyring-decrypt
    p_krd = sub.add_parser(
        "keyring-decrypt",
        help="Verify and optionally unpack individual vault.json files from an encrypted .otckeyring.json bundle",
    )
    p_krd.add_argument("--keyring", required=True, help="Input path to .otckeyring.json")
    p_krd.add_argument("--out-dir", default=None, help="Optional output directory to write decrypted vault_NNN_*.json files")
    p_krd.add_argument("--address", default=None, help="Optional filter to extract only a single matching vault address")
    p_krd.add_argument("--verify-only", action="store_true", help="Verify passphrase, AAD, and script derivations without writing files")
    p_krd.add_argument("--passphrase-env", default=None, help="Read passphrase from environment variable")
    p_krd.add_argument("--passphrase-stdin", action="store_true", help="Read passphrase from stdin")

    # 12. bunker-inspect (experimental reference prototype)
    p_bnk = sub.add_parser(
        "bunker-inspect",
        help="Inspect experimental SegWit v0 P2WSH Collaborative Dual-Lock Bunker metrics & consensus bounds",
    )
    p_bnk.add_argument("--level", type=int, default=80, choices=[56, 64, 72, 80], help="Bunker prototype level (56 is fast Python demo)")
    p_bnk.add_argument("--network", default="main", help="Bitcoin network")

    # 13. bridge-csv-rescue
    p_csv = sub.add_parser(
        "bridge-csv-rescue",
        help="Offline trustless 144-block CSV self-rescue for a broadcast 2-of-2 + CSV pre-opened bridge output",
    )
    p_csv.add_argument("--vault-json", required=True, help="Path to original PQSB vault.json")
    p_csv.add_argument("--original-vault-outpoint", required=True, help="Original vault outpoint '<txid>:<vout>' before pre-open")
    p_csv.add_argument("--bridge-outpoint", required=True, help="Broadcast bridge UTXO outpoint '<txid>:<vout>'")
    p_csv.add_argument("--bridge-amount", required=True, type=int, help="Bridge output value in sats")
    p_csv.add_argument("--to-address", required=True, help="Destination fresh 62-char quantum vault (or classic wallet with --allow-classic-dest)")
    p_csv.add_argument("--cosign-pubkey", default=None, help="33-byte compressed cosigner pubkey hex")
    p_csv.add_argument("--bridge-script", default=None, help="Optional 113-byte bridge witnessScript hex")
    p_csv.add_argument("--csv-blocks", type=int, default=144, help="CSV relative block locktime (default 144)")
    p_csv.add_argument("--fee-rate", default="1.0", help="Miner fee rate in sat/vB")
    p_csv.add_argument("--offset", type=int, default=0, help="Inscription satoshi offset inside bridge output")
    p_csv.add_argument("--topup-sats", type=int, default=0, help="Optional postage topup sats (with --sponsor-outpoint)")
    p_csv.add_argument("--sponsor-outpoint", default=None, help="Optional fee sponsor UTXO '<txid>:<vout>'")
    p_csv.add_argument("--sponsor-amount", type=int, default=None, help="Sponsor UTXO value in sats")
    p_csv.add_argument("--sponsor-address", default=None, help="Sponsor UTXO address")
    p_csv.add_argument("--change-address", default=None, help="Optional change address")
    p_csv.add_argument("--network", default=None, help="Bitcoin network")
    p_csv.add_argument("--allow-classic-dest", action="store_true", help="Allow rescuing into a non-P2WSH classic wallet address")
    p_csv.add_argument("--esplora-url", action="append", default=None, help="Custom Esplora base URL(s)")
    p_csv.add_argument("--offline", action="store_true", help="Skip online Esplora freshness check")
    p_csv.add_argument("--output", default=None, help="Optional file path to write JSON output")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "test-vectors":
            print(json.dumps(get_deterministic_test_vectors(), indent=2))
            return 0

        if args.command == "bunker-inspect":
            bunker = CollaborativeBunkerLock.from_seeds(
                hot_seed32=bytes(range(32)),
                cosigner_seed32=bytes(range(1, 33)),
                cold_recovery_seed32=bytes(range(2, 34)),
                level=args.level,
                network=args.network,
            )
            print(json.dumps(bunker.metrics(), indent=2))
            return 0

        if args.command == "keyring-gen":
            pw = _read_passphrase(
                args,
                confirm=not (args.passphrase_env or args.passphrase_stdin),
                min_chars=8,
                label="Keyring passphrase",
            )
            bundle = create_encrypted_keyring(
                passphrase=pw,
                count=args.count,
                level=args.level,
                network=args.network,
                derivation_mode=args.mode,
                lock_type=args.lock_type,
            )
            _atomic_write_json(Path(args.out_keyring), bundle["keyring_doc"])
            if args.out_public_pool:
                _atomic_write_json(Path(args.out_public_pool), bundle["public_address_pool"])
            print(
                json.dumps(
                    {
                        "ok": True,
                        "slot_count": args.count,
                        "derivation_mode": args.mode,
                        "network": bundle["keyring_doc"]["network"],
                        "out_keyring": str(Path(args.out_keyring).resolve()),
                        "out_public_pool": str(Path(args.out_public_pool).resolve()) if args.out_public_pool else None,
                    },
                    indent=2,
                )
            )
            return 0

        if args.command == "keyring-decrypt":
            pw = _read_passphrase(args, confirm=False, min_chars=8, label="Keyring passphrase")
            kr_doc = json.loads(Path(args.keyring).read_text(encoding="utf-8"))
            dec = decrypt_encrypted_keyring(kr_doc, pw, materialize_vaults=True)
            vault_entries = dec["vaults"]
            if args.address:
                want_addr = str(args.address).strip().lower()
                vault_entries = [v for v in vault_entries if str(v["address"]).lower() == want_addr]
                if not vault_entries:
                    raise ValueError(f"Address {args.address} not found in decrypted keyring")
            written_files: list[str] = []
            if args.out_dir and not args.verify_only:
                out_dir = Path(args.out_dir)
                out_dir.mkdir(parents=True, exist_ok=True)
                for idx, item in enumerate(vault_entries):
                    fname = Path(str(item.get("file_name") or f"vault_{idx + 1:03d}_{item['address'][-8:]}.json")).name
                    dest_p = out_dir / fname
                    _atomic_write_json(dest_p, item["vault_json"])
                    written_files.append(str(dest_p.resolve()))
            print(
                json.dumps(
                    {
                        "ok": True,
                        "network": dec["network"],
                        "vault_count": dec["vault_count"],
                        "matched_count": len(vault_entries),
                        "addresses": [v["address"] for v in vault_entries],
                        "verify_only": bool(args.verify_only or not args.out_dir),
                        "written_files": written_files,
                    },
                    indent=2,
                )
            )
            return 0

        if args.command == "lock-inscription":
            will_generate_fresh = bool(args.generate_fresh) or not bool(args.to_vault)
            if will_generate_fresh and not args.out_vault:
                raise ValueError(
                    "Refusing to generate a fresh destination vault without saving its secrets: "
                    "pass --out-vault <path> (or provide an existing fresh --to-vault address)."
                )
            ins_txid, ins_vout = _parse_outpoint(args.inscription_outpoint)
            f_txid, f_vout = _parse_outpoint(args.fee_outpoint)
            d_txid, d_vout = _parse_outpoint(args.dummy_outpoint) if args.dummy_outpoint else (None, None)
            res = lock_inscription_into_vault(
                inscription_txid=ins_txid,
                inscription_vout=ins_vout,
                inscription_amount=args.inscription_amount,
                inscription_address=args.inscription_address,
                fee_txid=f_txid,
                fee_vout=f_vout,
                fee_amount=args.fee_amount,
                fee_address=args.fee_address,
                dest_vault_address=args.to_vault,
                generate_fresh_vault=bool(args.generate_fresh),
                inscription_offset=args.offset,
                co_located_inscriptions_count=int(args.co_located_count),
                normalize_offset_to_zero=not bool(args.no_normalize_offset),
                target_vault_postage_sats=args.postage_sats,
                dummy_txid=d_txid,
                dummy_vout=d_vout,
                dummy_amount=args.dummy_amount,
                dummy_address=args.dummy_address,
                change_address=args.change_address,
                fee_rate=Decimal(str(args.fee_rate)),
                level=args.level,
                network=args.network,
                lock_type=args.lock_type,
                esplora_bases=args.esplora_url,
                allow_offline=bool(args.offline),
            )
            if res.get("generated_vault_json"):
                _atomic_write_json(Path(args.out_vault), res["generated_vault_json"])
            out_view = {k: v for k, v in res.items() if k != "generated_vault_json"}
            if args.out_vault and res.get("generated_vault_json"):
                out_view["out_vault"] = str(Path(args.out_vault).resolve())
            if args.output:
                _atomic_write_json(Path(args.output), out_view)
            print(json.dumps(out_view, indent=2, ensure_ascii=False))
            return 0

        if args.command == "check-outspend":
            v_txid, v_vout = _parse_outpoint(args.vault_outpoint)
            rep = check_mempool_outspend_guard(
                v_txid,
                v_vout,
                network=args.network,
                esplora_bases=args.esplora_url,
                allow_offline=False,
            )
            print(json.dumps(rep, indent=2))
            return 0

        if args.command == "derive":
            seed32 = bytes.fromhex(args.seed_hex.strip()) if args.seed_hex else secrets.token_bytes(32)
            vault = derive_vault_from_seed(seed32, level=args.level, network=args.network, lock_type=args.lock_type)
            clean_vault = export_clean_vault_json(vault)
            _atomic_write_json(Path(args.out_vault), clean_vault)
            summary: dict = {
                "address": clean_vault["address"],
                "lock": clean_vault["lock"],
                "network": clean_vault["network"],
                "level": int(args.level),
                "out_vault": str(Path(args.out_vault).resolve()),
            }
            if args.emit_rescue:
                pw = _read_passphrase(args, confirm=not (args.passphrase_env or args.passphrase_stdin))
                summary["rescue_code"] = encode_rescue_code(
                    seed32,
                    pw,
                    level=args.level,
                    network=args.network,
                    lock_type=args.lock_type,
                )
            print(json.dumps(summary, indent=2))
            return 0

        if args.command == "rescue-encode":
            seed32 = bytes.fromhex(args.seed_hex.strip())
            eff_lt = args.lock_type
            if args.expected_address:
                want = str(args.expected_address).strip().lower()
                matched_lt = None
                for cand_lt in ("p2wsh-tags", "p2wsh-pins"):
                    try:
                        cand_v = derive_vault_from_seed(seed32, level=args.level, network=args.network, lock_type=cand_lt)
                        if str(cand_v["address"]).lower() == want:
                            matched_lt = cand_lt
                            break
                    except ValueError:
                        continue
                if matched_lt is None:
                    raise ValueError(f"Seed at level={args.level} network={args.network} does not derive expected address {args.expected_address}")
                eff_lt = matched_lt
            pw = _read_passphrase(args, confirm=not (args.passphrase_env or args.passphrase_stdin))
            code = encode_rescue_code(
                seed32,
                pw,
                level=args.level,
                network=args.network,
                lock_type=eff_lt,
            )
            print(code)
            return 0

        if args.command == "rescue-decode":
            pw = _read_passphrase(args, confirm=False)
            decoded = decode_rescue_code(args.code, pw)
            clean_vault = export_clean_vault_json(decoded)
            _atomic_write_json(Path(args.out_vault), clean_vault)
            print(
                json.dumps(
                    {
                        "recovered": True,
                        "address": clean_vault["address"],
                        "lock": clean_vault["lock"],
                        "network": clean_vault["network"],
                        "level": decoded["level"],
                        "out_vault": str(Path(args.out_vault).resolve()),
                    },
                    indent=2,
                )
            )
            return 0

        if args.command == "bridge-csv-rescue":
            vault_doc = json.loads(Path(args.vault_json).read_text(encoding="utf-8"))
            b_txid, b_vout = _parse_outpoint(args.bridge_outpoint)
            s_txid, s_vout = _parse_outpoint(args.sponsor_outpoint) if args.sponsor_outpoint else (None, None)
            res = bridge_csv_rescue(
                vault_doc=vault_doc,
                original_vault_outpoint=args.original_vault_outpoint,
                bridge_txid=b_txid,
                bridge_vout=b_vout,
                bridge_amount=int(args.bridge_amount),
                dest_address=args.to_address,
                otc_cosign_pubkey_hex=args.cosign_pubkey,
                bridge_script_hex=args.bridge_script,
                csv_blocks=int(args.csv_blocks),
                fee_rate=Decimal(str(args.fee_rate)),
                inscription_offset=int(args.offset),
                topup_sats=int(args.topup_sats),
                sponsor_txid=s_txid,
                sponsor_vout=s_vout,
                sponsor_amount=args.sponsor_amount,
                sponsor_address=args.sponsor_address,
                change_address=args.change_address,
                network=args.network,
                require_quantum_dest=not bool(args.allow_classic_dest),
                esplora_bases=args.esplora_url,
                allow_offline=bool(args.offline),
            )
            if args.output:
                _atomic_write_json(Path(args.output), res)
            print(json.dumps(res, indent=2, ensure_ascii=False))
            return 0

        common_kw = _extract_common_kwargs(args)
        if args.command == "rotate":
            res = rotate_vault(new_vault_address=args.to_vault, **common_kw)
        elif args.command == "p2p-send":
            res = p2p_send_vault(recipient_vault_address=args.to_vault, **common_kw)
        elif args.command == "unvault":
            res = unvault_to_classic_wallet(
                classic_wallet_address=args.to_wallet,
                confirm_permanent_unvault=bool(args.confirm_permanent_unvault),
                **common_kw,
            )
        else:
            raise ValueError(f"Unknown command: {args.command}")

        if args.output:
            _atomic_write_json(Path(args.output), res)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0
    except (TransferKitError, ValueError, FileNotFoundError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
