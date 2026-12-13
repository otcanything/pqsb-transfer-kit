"""Standalone offline unit test suite for pqsb-transfer-kit."""
from __future__ import annotations

import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from pqsb_transfer_kit import (
    BUNKER_POOL_SIZE,
    CollaborativeBunkerLock,
    MempoolDoubleSignBlockedError,
    PinLock,
    RawTx,
    TagLock,
    TransferKitSafetyError,
    TxInput,
    VaultAlreadySpentError,
    bridge_csv_rescue,
    check_mempool_outspend_guard,
    create_encrypted_keyring,
    decode_rescue_code,
    decrypt_encrypted_keyring,
    derive_pin_lock_vault_from_seed,
    derive_tag_lock_vault_from_seed,
    encode_rescue_code,
    export_clean_vault_json,
    get_deterministic_test_vectors,
    lock_inscription_into_vault,
    p2p_send_vault,
    p2wsh_address,
    rotate_vault,
    unvault_to_classic_wallet,
)
from pqsb_transfer_kit import cli
from pqsb_transfer_kit.crypto_primitives import address_to_script, count_script_ops, ec_compress, ec_mul_g


BIP173_P2WPKH = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
BIP350_P2TR = "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"
LEGACY_P2PKH = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"


class TestPqsbTransferKitStandalone(unittest.TestCase):
    def test_01_deterministic_vectors_pins_and_tags(self) -> None:
        vec = get_deterministic_test_vectors()
        seed32 = bytes(range(32))

        v_pins = derive_pin_lock_vault_from_seed(seed32, level=80, network="main")
        self.assertEqual(vec["mainnet_address"], v_pins["address"])
        self.assertEqual(vec["script_byte_length"], 1985)
        self.assertEqual(len(v_pins["scalars"]), 79)

        v_tags = derive_tag_lock_vault_from_seed(seed32, level=80, network="main")
        tvec = vec["p2wsh_tags_vector"]
        self.assertEqual(tvec["mainnet_address"], v_tags["address"])
        self.assertEqual(tvec["script_byte_length"], 2686)
        self.assertEqual(len(v_tags["scalars"]), 113)
        self.assertNotEqual(v_pins["address"], v_tags["address"])

        # Round-trip both v1 (pins) and v2 (tags) rescue codes
        for sub_vec, expected_lt in ((vec, "p2wsh-pins"), (tvec, "p2wsh-tags")):
            rc = sub_vec["fixed_rescue_vector"]["rescue_code"]
            pw = sub_vec["fixed_rescue_vector"]["passphrase"]
            self.assertEqual(len(rc), 123)
            dec = decode_rescue_code(f".{rc}", pw)
            self.assertEqual(dec["lock_type"], expected_lt)
            self.assertEqual(dec["address"], sub_vec["mainnet_address"])
            clean = export_clean_vault_json(dec["vault"])
            self.assertNotIn("seed32", clean)

        # Direct encode_rescue_code round-trip for both lock types
        for lt in ("p2wsh-tags", "p2wsh-pins"):
            code = encode_rescue_code(seed32, "DirectEncode#2026", level=80, network="main", lock_type=lt)
            self.assertEqual(len(code), 123)
            self.assertEqual(decode_rescue_code(code, "DirectEncode#2026")["lock_type"], lt)

    def test_02_lock_inscription_cli_requires_out_vault_when_generating_fresh(self) -> None:
        buf_err = io.StringIO()
        with mock.patch("sys.stderr", buf_err):
            rc = cli.main(
                [
                    "lock-inscription",
                    "--inscription-outpoint",
                    "0" * 63 + "1:0",
                    "--inscription-amount",
                    "1000",
                    "--inscription-address",
                    BIP350_P2TR,
                    "--fee-outpoint",
                    "0" * 63 + "2:0",
                    "--fee-amount",
                    "20000",
                    "--fee-address",
                    BIP173_P2WPKH,
                    "--generate-fresh",
                    "--offline",
                ]
            )
        self.assertEqual(rc, 2)
        self.assertIn("--out-vault", buf_err.getvalue())

    def test_03_lock_inscription_rejects_legacy_p2pkh_and_normalizes_offset_zero(self) -> None:
        with self.assertRaises(TransferKitSafetyError):
            lock_inscription_into_vault(
                inscription_txid="11" * 32,
                inscription_vout=0,
                inscription_amount=1000,
                inscription_address=BIP350_P2TR,
                fee_txid="22" * 32,
                fee_vout=0,
                fee_amount=20000,
                fee_address=LEGACY_P2PKH,
                generate_fresh_vault=True,
                lock_type="p2wsh-tags",
                allow_offline=True,
            )

        res = lock_inscription_into_vault(
            inscription_txid="11" * 32,
            inscription_vout=0,
            inscription_amount=1000,
            inscription_address=BIP350_P2TR,
            inscription_offset=120,
            dummy_txid="33" * 32,
            dummy_vout=0,
            dummy_amount=600,
            dummy_address=BIP173_P2WPKH,
            fee_txid="22" * 32,
            fee_vout=0,
            fee_amount=20000,
            fee_address=BIP173_P2WPKH,
            generate_fresh_vault=True,
            lock_type="p2wsh-tags",
            allow_offline=True,
        )
        self.assertEqual(res["new_vault_offset"], 0)
        self.assertEqual(res["leading_peel_sats"], 720)
        self.assertEqual(res["generated_vault_json"]["lock"], "p2wsh-tags")

    def test_04_multi_mirror_mempool_guard_blocks_if_any_mirror_sees_spend(self) -> None:
        calls: list[str] = []

        def split_view(url: str) -> dict:
            calls.append(url)
            if "blockstream" in url:
                return {"spent": True, "txid": "ab" * 32, "status": {"confirmed": False}}
            return {"spent": False}

        with self.assertRaises(MempoolDoubleSignBlockedError):
            check_mempool_outspend_guard(
                "aa" * 32,
                0,
                network="main",
                http_get_json=split_view,
            )
        self.assertEqual(len(calls), 2)

        def confirmed_view(_url: str) -> dict:
            return {"spent": True, "txid": "cd" * 32, "status": {"confirmed": True}}

        with self.assertRaises(VaultAlreadySpentError):
            check_mempool_outspend_guard("aa" * 32, 0, network="main", http_get_json=confirmed_view)

    def test_05_script_sha256_reservation_matches_with_and_without_vault_json(self) -> None:
        v1 = derive_tag_lock_vault_from_seed(bytes(range(32)), level=80, network="main")
        v2 = derive_tag_lock_vault_from_seed(bytes(range(32, 64)), level=80, network="main")
        v3 = derive_tag_lock_vault_from_seed(bytes(range(64, 96)), level=80, network="main")

        with tempfile.TemporaryDirectory() as td:
            res_dir = Path(td) / "res"
            # Reserve using address only (no vault_doc)
            rot1 = rotate_vault(
                vault_txid="11" * 32,
                vault_vout=0,
                vault_amount=5000,
                vault_address=v1["address"],
                new_vault_address=v2["address"],
                lock_type="p2wsh-tags",
                fee_rate="1.0",
                allow_offline=True,
                reservations_dir=res_dir,
            )
            self.assertEqual(rot1["action"], "rotate")

            # Attempting a conflicting destination WITH vault_doc must collide on the exact same script_sha256 lock!
            with self.assertRaises(TransferKitSafetyError):
                p2p_send_vault(
                    vault_doc=v1,
                    vault_txid="11" * 32,
                    vault_vout=0,
                    vault_amount=5000,
                    recipient_vault_address=v3["address"],
                    fee_rate="1.0",
                    allow_offline=True,
                    reservations_dir=res_dir,
                )

    def test_06_cli_dry_run_does_not_self_lock_and_lock_type_affects_vsize(self) -> None:
        v1 = derive_tag_lock_vault_from_seed(bytes(range(32)), level=80, network="main")
        v2 = derive_tag_lock_vault_from_seed(bytes(range(32, 64)), level=80, network="main")
        with tempfile.TemporaryDirectory() as td:
            out1 = Path(td) / "rot_tags.json"
            out2 = Path(td) / "rot_pins.json"
            buf = io.StringIO()
            with mock.patch("sys.stdout", buf):
                rc1 = cli.main(
                    [
                        "rotate",
                        "--vault-outpoint",
                        "11" * 32 + ":0",
                        "--vault-amount",
                        "5000",
                        "--vault-address",
                        v1["address"],
                        "--to-vault",
                        v2["address"],
                        "--lock-type",
                        "p2wsh-tags",
                        "--fee-rate",
                        "1.0",
                        "--offline",
                        "--output",
                        str(out1),
                    ]
                )
                rc2 = cli.main(
                    [
                        "rotate",
                        "--vault-outpoint",
                        "11" * 32 + ":0",
                        "--vault-amount",
                        "5000",
                        "--vault-address",
                        v1["address"],
                        "--to-vault",
                        v2["address"],
                        "--lock-type",
                        "p2wsh-pins",
                        "--fee-rate",
                        "2.0",
                        "--offline",
                        "--output",
                        str(out2),
                    ]
                )
            self.assertEqual(rc1, 0)
            self.assertEqual(rc2, 0)
            d1 = json.loads(out1.read_text(encoding="utf-8"))
            d2 = json.loads(out2.read_text(encoding="utf-8"))
            self.assertGreater(d1["max_vsize"], d2["max_vsize"])

    def test_07_unvault_rejects_legacy_sponsor_and_requires_confirm(self) -> None:
        v1 = derive_tag_lock_vault_from_seed(bytes(range(32)), level=80, network="main")
        with self.assertRaises(TransferKitSafetyError):
            unvault_to_classic_wallet(
                vault_doc=v1,
                vault_txid="11" * 32,
                vault_vout=0,
                vault_amount=5000,
                classic_wallet_address=BIP350_P2TR,
                confirm_permanent_unvault=False,
                allow_offline=True,
            )
        with self.assertRaises(TransferKitSafetyError):
            unvault_to_classic_wallet(
                vault_doc=v1,
                vault_txid="11" * 32,
                vault_vout=0,
                vault_amount=5000,
                classic_wallet_address=BIP350_P2TR,
                confirm_permanent_unvault=True,
                sponsor_txid="22" * 32,
                sponsor_vout=0,
                sponsor_amount=20000,
                sponsor_address=LEGACY_P2PKH,
                allow_offline=True,
            )

    def test_08_encrypted_keyring_aad_tamper_and_cli_roundtrip(self) -> None:
        bundle = create_encrypted_keyring(
            passphrase="UnitTestKeyring#2026",
            count=3,
            level=80,
            network="main",
            lock_type="p2wsh-tags",
        )
        doc = bundle["keyring_doc"]
        dec = decrypt_encrypted_keyring(doc, "UnitTestKeyring#2026")
        self.assertEqual(dec["vault_count"], 3)
        self.assertEqual([v["lock_type"] for v in dec["vaults"]], ["p2wsh-tags"] * 3)

        # Tampering outer public slot must fail AAD / verification
        tampered = json.loads(json.dumps(doc))
        tampered["public_slots"][0]["address"] = derive_tag_lock_vault_from_seed(b"\x99" * 32)["address"]
        with self.assertRaises(ValueError):
            decrypt_encrypted_keyring(tampered, "UnitTestKeyring#2026")

        with tempfile.TemporaryDirectory() as td:
            kr_p = Path(td) / "k.otckeyring.json"
            pool_p = Path(td) / "pool.json"
            out_dir = Path(td) / "dec"
            with mock.patch.dict(os.environ, {"TEST_KR_PW": "UnitTestKeyring#2026"}), mock.patch("sys.stdout", io.StringIO()):
                self.assertEqual(
                    cli.main(
                        [
                            "keyring-gen",
                            "--count",
                            "2",
                            "--lock-type",
                            "p2wsh-tags",
                            "--out-keyring",
                            str(kr_p),
                            "--out-public-pool",
                            str(pool_p),
                            "--passphrase-env",
                            "TEST_KR_PW",
                        ]
                    ),
                    0,
                )
                self.assertEqual(
                    cli.main(
                        [
                            "keyring-decrypt",
                            "--keyring",
                            str(kr_p),
                            "--out-dir",
                            str(out_dir),
                            "--passphrase-env",
                            "TEST_KR_PW",
                        ]
                    ),
                    0,
                )
            self.assertEqual(len(list(out_dir.glob("*.json"))), 2)

    def test_09_bridge_csv_rescue_validations_and_single_tx(self) -> None:
        v_src = derive_tag_lock_vault_from_seed(bytes(range(32)), level=80, network="main")
        v_dst = derive_tag_lock_vault_from_seed(bytes(range(32, 64)), level=80, network="main")
        cosign_pub = ec_compress(ec_mul_g(0x123456789ABCDEF))

        res = bridge_csv_rescue(
            vault_doc=v_src,
            original_vault_outpoint="aa" * 32 + ":0",
            bridge_txid="bb" * 32,
            bridge_vout=0,
            bridge_amount=3000,
            dest_address=v_dst["address"],
            otc_cosign_pubkey_hex=cosign_pub.hex(),
            fee_rate="2.0",
            allow_offline=True,
        )
        self.assertEqual(res["action"], "bridge-csv-rescue")
        self.assertEqual(res["csv_blocks"], 144)
        self.assertTrue(res["signed_tx_hex"])

        # Negative topup and identical sponsor outpoint must be rejected
        with self.assertRaises(TransferKitSafetyError):
            bridge_csv_rescue(
                vault_doc=v_src,
                original_vault_outpoint="aa" * 32 + ":0",
                bridge_txid="bb" * 32,
                bridge_vout=0,
                bridge_amount=3000,
                dest_address=v_dst["address"],
                otc_cosign_pubkey_hex=cosign_pub.hex(),
                topup_sats=-10,
                allow_offline=True,
            )
        with self.assertRaises(TransferKitSafetyError):
            bridge_csv_rescue(
                vault_doc=v_src,
                original_vault_outpoint="aa" * 32 + ":0",
                bridge_txid="bb" * 32,
                bridge_vout=0,
                bridge_amount=3000,
                dest_address=v_dst["address"],
                otc_cosign_pubkey_hex=cosign_pub.hex(),
                sponsor_txid="bb" * 32,
                sponsor_vout=0,
                sponsor_amount=10000,
                sponsor_address=BIP173_P2WPKH,
                allow_offline=True,
            )

    def test_10_bunker_experimental_prototype_and_level56_cli(self) -> None:
        bunker80 = CollaborativeBunkerLock.from_seeds(
            hot_seed32=bytes([1]) * 32,
            cosigner_seed32=bytes([2]) * 32,
            cold_recovery_seed32=bytes([3]) * 32,
            level=80,
            network="main",
        )
        m = bunker80.metrics()
        self.assertEqual(m["status"], "experimental_reference")
        self.assertEqual(m["pool_size_per_branch"], BUNKER_POOL_SIZE)
        self.assertEqual(m["non_push_opcodes"], 201)
        self.assertEqual(m["script_bytes"], 3392)
        self.assertEqual(count_script_ops(bunker80.script), 201)

        fast_bunker = CollaborativeBunkerLock.from_seeds(
            hot_seed32=bytes([1]) * 32,
            cosigner_seed32=bytes([2]) * 32,
            cold_recovery_seed32=bytes([3]) * 32,
            level=56,
            network="regtest",
        )
        for branch, flag in (("cosigner", b"\x01"), ("cold_recovery", b"")):
            tx = RawTx(version=2, locktime=500_000_000)
            tx.inputs.append(TxInput("d" * 64, 0, sequence=0x80000001))
            tx.outputs.append((1000, address_to_script(BIP173_P2WPKH, "main")))
            sol, _ = fast_bunker.search_python(tx, 2000, branch=branch, max_tries=250_000)
            self.assertIsNotNone(sol)
            wit = fast_bunker.build_witness(tx, 2000, sol, branch=branch)
            self.assertEqual(len(wit), 52)
            self.assertEqual(wit[-2], flag)

        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            rc = cli.main(["bunker-inspect", "--level", "56"])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(buf.getvalue())["status"], "experimental_reference")

    def test_11_fast_pinlock_and_taglock_python_solve_end_to_end(self) -> None:
        v_pins = derive_pin_lock_vault_from_seed(bytes(range(32)), level=80, network="main")
        v_dst = derive_tag_lock_vault_from_seed(bytes(range(32, 64)), level=80, network="main")
        fast_pins = PinLock([int(x, 16) for x in v_pins["scalars"]], int(v_pins["key"], 16), (59,) * 9, 4)
        fast_doc = {
            "lock": "p2wsh-pins",
            "network": "main",
            "limits": [59] * 9,
            "pins": 4,
            "scalars": v_pins["scalars"],
            "key": v_pins["key"],
            "script": fast_pins.script.hex(),
            "address": p2wsh_address(fast_pins.script, "main"),
            "spent_by": None,
        }
        solved = rotate_vault(
            vault_doc=fast_doc,
            vault_txid="55" * 32,
            vault_vout=0,
            vault_amount=2500,
            new_vault_address=v_dst["address"],
            fee_rate="0.25",
            solve=True,
            max_python_tries=100_000,
            allow_offline=True,
        )
        self.assertTrue(solved["vin0_solved"])
        self.assertTrue(solved["signed_tx_hex"])

        # Sanity-check TagLock construction from derived JSON
        tag_lock = TagLock.from_json(v_dst)
        self.assertEqual(tag_lock.level_number(), 80)
        self.assertEqual(len(tag_lock.script), 2686)

    def test_12_offline_mode_makes_zero_network_calls(self) -> None:
        v_src = derive_tag_lock_vault_from_seed(bytes(range(32)), level=80, network="main")
        v_dst = derive_tag_lock_vault_from_seed(bytes(range(32, 64)), level=80, network="main")
        cosign_pub = ec_compress(ec_mul_g(0x123456789ABCDEF))

        with mock.patch("urllib.request.urlopen", side_effect=AssertionError("Unexpected network call in offline mode")) as m_open:
            lock_inscription_into_vault(
                inscription_txid="11" * 32,
                inscription_vout=0,
                inscription_amount=1000,
                inscription_address=BIP350_P2TR,
                fee_txid="22" * 32,
                fee_vout=0,
                fee_amount=20000,
                fee_address=BIP173_P2WPKH,
                dest_vault_address=v_dst["address"],
                allow_offline=True,
            )
            rotate_vault(
                vault_doc=v_src,
                vault_txid="11" * 32,
                vault_vout=0,
                vault_amount=5000,
                new_vault_address=v_dst["address"],
                allow_offline=True,
            )
            bridge_csv_rescue(
                vault_doc=v_src,
                original_vault_outpoint="aa" * 32 + ":0",
                bridge_txid="bb" * 32,
                bridge_vout=0,
                bridge_amount=3000,
                dest_address=v_dst["address"],
                otc_cosign_pubkey_hex=cosign_pub.hex(),
                allow_offline=True,
            )
            self.assertEqual(m_open.call_count, 0)

    def test_13_high_level_pure_python_solve_emits_stderr_notice(self) -> None:
        v_src = derive_tag_lock_vault_from_seed(bytes(range(32)), level=80, network="main")
        v_dst = derive_tag_lock_vault_from_seed(bytes(range(32, 64)), level=80, network="main")
        err_buf = io.StringIO()
        with tempfile.TemporaryDirectory() as tmpdir:
            with (
                mock.patch("pqsb_transfer_kit.transfer_core.discover_native_solver", return_value=None),
                mock.patch.object(TagLock, "search_python", return_value=(None, 2_000_000)) as m_search,
                mock.patch("sys.stderr", err_buf),
            ):
                with self.assertRaises(TransferKitSafetyError):
                    rotate_vault(
                        vault_doc=v_src,
                        vault_txid="11" * 32,
                        vault_vout=0,
                        vault_amount=5000,
                        new_vault_address=v_dst["address"],
                        solve=True,
                        max_python_tries=2_000_000,
                        reservations_dir=Path(tmpdir),
                        allow_offline=True,
                    )
                self.assertEqual(m_search.call_count, 1)
                self.assertIsNotNone(m_search.call_args.kwargs.get("progress_callback"))
        self.assertIn("pure-Python single-core reference solver on Level-80", err_buf.getvalue())


if __name__ == "__main__":
    unittest.main()
