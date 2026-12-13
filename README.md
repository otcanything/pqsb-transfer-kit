# pqsb-transfer-kit

**MIT Open-Source Toolkit for Post-Quantum Safe Bitcoin (`p2wsh-tags` & `p2wsh-pins`) SegWit v0 Vaults**

`pqsb-transfer-kit` is a standalone, minimal-dependency Python library and CLI (`pqsb-transfer`) for managing Espresso PQSB one-time post-quantum Bitcoin SegWit v0 vaults holding Ordinals inscriptions.

It requires only Python `>= 3.10` and `cryptography>=41.0.0`.

---

## Frozen L1 Snapshots & Tamper-Proof Audit Evidence (官方冻结快照与不可篡改链上取证入口)

All pinned Bitcoin L1 collection snapshots and triple-locked third-party marketplace forensic proofs (Bitcoin 80-byte PoW block headers + Merkle proofs, DigiCert RFC 3161 `.tsr` PKI timestamps, and Bitcoin Block `#979,323` OpenTimestamps `.ots`) live directly in [`snapshots/`](snapshots/) and [`audits/index-20261213/`](audits/index-20261213/):

| Artifact / 证据项 | Direct Link / 直达路径 | Summary / 核心内容与校验指纹 |
| :--- | :--- | :--- |
| **Quantum Foxes Snapshot**<br>量子狐狸 10,000 只冻结快照 | [`snapshots/qsi-official-mint.json`](snapshots/qsi-official-mint.json) | `10,000` verified 62-char `v0_p2wsh` vaults (`#979,014`)<br>`SHA-256: 0babca1c3b21bb3a026459b9469474b49f51843bb005eee91911b59cf889a392` |
| **Schrödinger's Cats Snapshot**<br>薛定谔的猫 2,100 只冻结快照 | [`snapshots/schrodinger-cats-v1.json`](snapshots/schrodinger-cats-v1.json) | `2,039` compliant vaults + `40` `NON_VAULT` + `21` reserves<br>`SHA-256: aa2067bafc53565a4b4dc59a3b9d0f182fa697666fcdb8975503043d1f64d5ad` |
| **Forensic Evidence Directory**<br>三重时间锁原始证据目录 (201 文件) | [`audits/index-20261213/`](audits/index-20261213/) | `49` raw SegWit TXs + Merkle proofs + `25` 80B PoW headers + Ord Dropz & UniSat snapshots + `.tsr` + `.ots` |
| **Structured Audit Report (AI-Ready)**<br>结构化缺陷报告 (可直接丢给 AI 核验) | [`audits/index-20261213/AUDIT_FINDINGS_20261213.json`](audits/index-20261213/AUDIT_FINDINGS_20261213.json) | Exact proof of `40` non-vault mints & L1 sales (`#0161` / `#1626`), `#0576` `i0` vs `i1`, `#0023/#1626` broken `OP_1`, and `983 / 2,100` (`46.81%`) rarity overwrite |
| **1-Click Offline Verifier**<br>零依赖纯离线一键验真脚本 | [`audits/index-20261213/VERIFY_EVIDENCE.py`](audits/index-20261213/VERIFY_EVIDENCE.py) | Python 3.10+ stdlib only:<br>`python audits/index-20261213/VERIFY_EVIDENCE.py` |

---

## Features

- **Full `p2wsh-tags` & `p2wsh-pins` Support**: Supports both Espresso PQSB `p2wsh-tags` (levels `64, 72, 77, 79, 80, 85, 87, 88, 93, 95`, ~20× faster unlock search) and legacy `p2wsh-pins` (levels `64, 72, 80, 87, 88, 95`) vaults, witness builders, and deterministic seed derivation.
- **Ordinals-Safe Zero-Burn Locking (`lock-inscription`)**: Locks classic `bc1p` (Taproot) or `bc1q` (P2WPKH) inscriptions into fresh 62-character `v0_p2wsh` quantum vaults with strict FIFO `offset == 0` normalization (automatic dummy-padded peel when `0 < offset < dust`, and co-located multi-inscription refusal).
- **Ordinals-Safe Transfers & Unvaulting (`rotate`, `p2p-send`, `unvault`)**:
  - Single-input self-funded transfers down to `0.15 sat/vB` (`vault_output_sats >= max(546, dust, offset + 546)`).
  - Dual-input fee-sponsored native-SegWit PSBTs (`bc1p` / `bc1q` funding inputs) with optional `--topup-sats` postage thickening.
  - Explicit `--confirm-permanent-unvault` gate when exiting to a classic non-quantum wallet.
- **Mempool Double-Sign Hard Gate (`check-outspend`)**: Queries all configured Esplora mirrors (`/tx/{txid}/outspend/{vout}`) before touching vault secrets. If any mirror sees an unconfirmed spend, re-signing/RBF is hard-blocked and CPFP fee acceleration instructions are emitted.
- **Encrypted Multi-Vault Keyring & Public Pool (`keyring-gen`, `keyring-decrypt`)**: Generates up to 500 independent or HD-derived vaults encrypted with `PBKDF2-HMAC-SHA256` (210,000 iterations) + `AES-256-GCM` with `public_slots_sha256` AAD binding (preventing outer address-pool tampering), plus a zero-secret `00_PUBLIC_ADDRESS_POOL.json`.
- **Compact 123-Character Offline Rescue Codes (`rescue-encode`, `rescue-decode`)**: Encrypts a 32-byte vault seed with `PBKDF2-HMAC-SHA256` (600,000 iterations) + `AES-256-GCM` (`AAD="OTCVAULT1"`) to restore standard `vault.json` files (`p2wsh-tags` v2 or `p2wsh-pins` v1) completely offline without ever embedding `seed32` in exported vault files.
- **Trustless 144-Block CSV Bridge Self-Rescue (`bridge-csv-rescue`)**: Unilaterally recovers a broadcast 2-of-2 + CSV pre-opened bridge P2WSH output into a fresh quantum vault (or classic wallet) after the relative timelock expires, with zero cosigner cooperation.
- **Experimental Dual-Lock Bunker Reference (`bunker-inspect`)**: SegWit v0 P2WSH `ECDSA ∧ (PQ_Cosigner ∨ PQ_Cold_Recovery)` reference prototype (`201` non-push opcodes, `3,392` bytes, `52` witness items).
- **Open Browser Wallet Standard**: MIT community provider specification at [`specs/PQSB_WALLET_CONNECT_V1.md`](specs/PQSB_WALLET_CONNECT_V1.md) (`window.pqsb`).

---

## Installation

```bash
pip install -e .
```

To run the offline test suite:

```bash
pip install -e ".[dev]"
pytest
# or with stdlib unittest only:
python -m unittest discover -s tests -v
```

---

## Lock-Type Defaults (Important)

- **CLI commands** (`derive`, `rescue-encode`, `lock-inscription`, `keyring-gen`, and address-only `rotate`/`p2p-send`/`unvault`) default to **`p2wsh-tags`**. Pass `--lock-type p2wsh-pins` for legacy vaults.
- When `--vault-json` is passed to `rotate`, `p2p-send`, or `unvault`, the lock type (`p2wsh-tags` vs `p2wsh-pins`) and security level are **auto-detected** from the JSON file.
- **Python SDK functions** retain `lock_type="p2wsh-pins"` default for v0.1 backward compatibility; pass `lock_type="p2wsh-tags"` explicitly in Python code for new vaults.

---

## CLI Quick Reference (All 13 Commands)

> All examples below use BIP-173 / BIP-350 standard test addresses (`bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4`, `bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0`) and deterministic public test vectors (`bytes(range(32))`). Add `--offline` when testing with synthetic placeholder outpoints.

### 1. Derive a Fresh Vault & Rescue Code (`derive`, `rescue-encode`, `rescue-decode`)

```bash
# Generate a fresh p2wsh-tags Level-80 vault.json + 123-char rescue code
pqsb-transfer derive --lock-type p2wsh-tags --level 80 --network main \
  --out-vault ./new-vault.json --emit-rescue

# Re-derive the public deterministic p2wsh-tags test vector
pqsb-transfer derive \
  --seed-hex 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f \
  --lock-type p2wsh-tags --level 80 --network main --out-vault ./vector-tags.json

# Encode a 32-byte seed into a 123-char rescue code
pqsb-transfer rescue-encode \
  --seed-hex 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f \
  --lock-type p2wsh-tags --level 80 --network main

# Recover vault.json offline from a rescue code (passphrase prompted securely, or via --passphrase-env / --passphrase-stdin)
pqsb-transfer rescue-decode \
  --code "otcvault1:j8294a:ZGVmZ2hpamtsbW5vcHFyc8jJysvMzc7P0NHS05wPR4FJyTBz4K8z6hvob23NUlNxKsRcKBmaPRiWZuZm2z_YqC5dF0jd2Y0woCHX61qNlg" \
  --out-vault ./recovered-vault.json
```

### 2. Lock a Classic Ordinals Inscription into a Quantum Vault (`lock-inscription`)

When using `--generate-fresh` (or omitting `--to-vault`), `--out-vault` is **required** so fresh vault secrets are always persisted to disk before the PSBT is emitted.

```bash
pqsb-transfer lock-inscription \
  --inscription-outpoint 0000000000000000000000000000000000000000000000000000000000000001:0 \
  --inscription-amount 1000 \
  --inscription-address bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0 \
  --fee-outpoint 0000000000000000000000000000000000000000000000000000000000000002:0 \
  --fee-amount 20000 \
  --fee-address bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4 \
  --generate-fresh --lock-type p2wsh-tags \
  --out-vault ./fresh-dest-vault.json \
  --fee-rate 2.0 --offline \
  --output ./lock-psbt.json
```

> Note: Source, fee, and optional dummy inputs must be native SegWit (`bc1p` P2TR or `bc1q` P2WPKH) for BIP-174 `WITNESS_UTXO` PSBT construction.

### 3. Rotate, P2P Send, or Unvault a PQSB Vault (`rotate`, `p2p-send`, `unvault`)

```bash
# Build an unsigned dual-input rotation PSBT + postage top-up (offline dry-run; does not write a local reservation lock)
pqsb-transfer rotate \
  --vault-outpoint 0000000000000000000000000000000000000000000000000000000000000001:0 \
  --vault-amount 1500 \
  --vault-json ./vector-tags.json \
  --to-vault bc1qvxtxtk45c0xvtrlvcxu8jv8gr8fphll00garcp6z23p8dt24nudq2rawr5 \
  --sponsor-outpoint 0000000000000000000000000000000000000000000000000000000000000002:1 \
  --sponsor-amount 25000 \
  --sponsor-address bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4 \
  --topup-sats 2500 --fee-rate 2.0 --offline \
  --output ./rotate-psbt.json

# Peer-to-peer send to another 62-char quantum vault
pqsb-transfer p2p-send \
  --vault-outpoint 0000000000000000000000000000000000000000000000000000000000000001:0 \
  --vault-amount 5000 \
  --vault-json ./vector-tags.json \
  --to-vault bc1qvxtxtk45c0xvtrlvcxu8jv8gr8fphll00garcp6z23p8dt24nudq2rawr5 \
  --fee-rate 1.0 --offline \
  --output ./p2p-transfer.json

# Permanently unvault to a classic Taproot wallet (requires --confirm-permanent-unvault)
pqsb-transfer unvault \
  --confirm-permanent-unvault \
  --vault-outpoint 0000000000000000000000000000000000000000000000000000000000000001:0 \
  --vault-amount 5000 \
  --vault-json ./vector-tags.json \
  --to-wallet bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0 \
  --fee-rate 1.0 --offline \
  --output ./unvault-tx.json
```

Add `--solve` (and `--solver /path/to/native-search-binary` for Level-80 vaults) to solve and attach the `vin[0]` PQSB witness. When `--solve` is used, a local one-time intent lock is automatically written under `~/.pqsb-transfer-kit/reservations` to prevent accidental double-signing.

### 4. Encrypted Multi-Vault Keyring (`keyring-gen`, `keyring-decrypt`)

```bash
# Generate 10 encrypted p2wsh-tags vaults + zero-secret public receive pool (passphrase >= 8 chars)
pqsb-transfer keyring-gen --count 10 --lock-type p2wsh-tags --level 80 \
  --out-keyring ./my-vaults.otckeyring.json \
  --out-public-pool ./00_PUBLIC_ADDRESS_POOL.json

# Verify passphrase, AAD integrity, and 1-for-1 address derivation without writing secrets
pqsb-transfer keyring-decrypt --keyring ./my-vaults.otckeyring.json --verify-only

# Unpack a single vault by address into a directory
pqsb-transfer keyring-decrypt --keyring ./my-vaults.otckeyring.json \
  --address bc1q... --out-dir ./unpacked-vaults
```

### 5. Mempool Double-Sign Check, 144-Block CSV Self-Rescue, Bunker Metrics & Test Vectors

```bash
# Verify a vault UTXO has no pending or confirmed spend across Esplora mirrors
pqsb-transfer check-outspend --vault-outpoint <txid>:<vout>

# Unilateral 144-block CSV self-rescue draft from a broadcast 2-of-2 + CSV bridge P2WSH output
pqsb-transfer bridge-csv-rescue \
  --vault-json ./original-vault.json \
  --original-vault-outpoint <orig_txid>:<vout> \
  --bridge-outpoint <bridge_txid>:0 \
  --bridge-amount 1500 \
  --to-address <fresh_62char_vault_address> \
  --cosign-pubkey <66_hex_cosigner_pubkey> \
  --fee-rate 2.0 --offline --output ./csv-rescue.json

# Inspect experimental SegWit v0 Dual-Lock Bunker metrics (levels 56, 64, 72, 80)
pqsb-transfer bunker-inspect --level 80

# Print cross-language deterministic test vectors for both p2wsh-pins and p2wsh-tags
pqsb-transfer test-vectors
```

---

## Solver Performance Note (Level-80 Mainnet Vaults)

- All non-solving operations (`derive`, `rescue-encode`, `rescue-decode`, `keyring-gen`, `keyring-decrypt`, `lock-inscription`, `check-outspend`, `bridge-csv-rescue`, `test-vectors`, `bunker-inspect`, and unsigned transaction/PSBT planning) run instantaneously in pure Python.
- Solving a **mainnet Level-80** PQSB vault (`--solve`) requires approximately `2^27.46` (~186M) SHA-256 trials for `p2wsh-tags` or `2^31.79` (~3.75B) trials for legacy `p2wsh-pins`. Pure Python searches at roughly `~350k–400k` tries/sec, which is intended only for low-difficulty test vaults (`level=56` or test limits), **not** mainnet Level-80.
- For mainnet Level-80 solving, pass an external native `QSBJOB3`-compatible CUDA/Metal/SHA-NI binary via `--solver <path>` (or env `PQSB_SOLVER_BIN`), or supply `(solved_vin0_sequence, solved_locktime)` from a browser WebGPU solver into the Python SDK.

---

## Security Notes & Scope Boundaries

1. **One-Time Signature Mempool Guard**: PQSB vaults are one-time hash-based locks. Never use BIP-125 RBF to re-sign the same vault with a different fee or destination. `check_mempool_outspend_guard` queries all configured Esplora endpoints and blocks if **any** mirror observes a spend. For sub-`1 sat/vB` transactions, pass `--esplora-url` pointing to your own Bitcoin Core / Esplora node for authoritative mempool visibility.
2. **Pure-Python Cryptography Timing**: The bundled pure-Python `secp256k1` scalar multiplication and ECDSA routines are **not constant-time**. They are intended for single-user local or air-gapped CLI workflows, not shared multi-tenant signing servers.
3. **Temporary Solver Job Files**: When invoking an external `--solver` binary, the `QSBJOB3` payload contains vault witness scalars. On Linux, temporary job files are placed in `/dev/shm` (`0600`) and zero-wiped before unlink. On Windows, prefer a RAM disk or encrypted volume if invoking an external native solver.
4. **144-Block CSV Bridge Self-Rescue**: A broadcast 2-of-2 + CSV bridge output is protected by classical ECDSA during its active bridge/CSV window before settling into a destination PQSB vault.
5. **Experimental Dual-Lock Bunker (`bunker_dual_lock.py`)**: Provided strictly as an **experimental SegWit v0 reference prototype** demonstrating how two 73-commitment pools fit within Bitcoin's `201`-opcode / `3,600`-byte P2WSH limits. Application-layer post-quantum cosigner authentication (e.g., ML-DSA) is not implemented in this module, and exact combinatorial forgery bounds for `n = 73` should be independently audited before mainnet custody use.

---

## Cross-Language Deterministic Test Vectors (`seed32 = bytes(range(32))`)

Run `pqsb-transfer test-vectors` to verify byte-for-byte parity across Python, JavaScript, or Rust implementations:

| Field | `p2wsh-tags` (Level 80, Default CLI) | `p2wsh-pins` (Level 80, Legacy) |
| :--- | :--- | :--- |
| `seed32` (hex) | `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f` | `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f` |
| Mainnet Address | `bc1qjtf7xkdw6n9ergsaekpkujns6kvz0t4444e8h058nln7hkzj0l2sj8294a` | `bc1qvxtxtk45c0xvtrlvcxu8jv8gr8fphll00garcp6z23p8dt24nudq2rawr5` |
| ECDSA `key` (hex) | `fd0b0b86eb7a7d479ab8e14efcf6862c984eb43a6d724866cb9d28a8b64ab69c` | `4c13c33841b188c2896f83eea642a7eb3017d9b852e9b5c98b9221ea4bdbe6f9` |
| Witness Script Bytes | `2,686` bytes (113 scalars) | `1,985` bytes (79 scalars) |
| Script SHA-256 | `92d3e359aed4cb91a21dcd836e4a70d59827aeb5ad727bbe879fe7ebd8527fd5` | `619665dab4c3ccc58fecc1b87930e819d21bffef7a3a3c0742544276ad559f1a` |

---

## Frozen L1 Collection Snapshots & Offline Forensic Verifier

This repository also publishes the immutable Bitcoin L1 collection snapshots pinned by OTCanything and a standalone, zero-dependency offline verifier for cross-checking third-party marketplace indexes with your own scripts or AI:

- **`snapshots/qsi-official-mint.json`** (`SHA-256: 0babca1c3b21bb3a026459b9469474b49f51843bb005eee91911b59cf889a392`): All `10,000` Quantum Foxes (`QSI/mainnet/family/v1`, SHA-384 Merkle root `bbe76d8adbf0bf9f5cf42261a1284c1a819e3fd61fae5587baf58134430cac8c936d16a57a6327ede58ca892f4c4dd90`, checkpoint height `#979,014`).
- **`snapshots/schrodinger-cats-v1.json`** (`SHA-256: aa2067bafc53565a4b4dc59a3b9d0f182fa697666fcdb8975503043d1f64d5ad`): Full `2,100`-item Schrödinger's Cats catalog and `2,079` Bitcoin L1-verified public mints (`2,039` compliant 62-character `v0_p2wsh` quantum vaults, `40` `NON_VAULT` ordinary-address mints excluded from quantum vault orderbooks, and `#0001–#0021` isolated creator reserves).
- **`audits/index-20261213/`**: Tamper-proof forensic snapshot (Bitcoin L1 80-byte PoW block headers + Merkle proofs, DigiCert RFC 3161 `.tsr` PKI timestamp, and Bitcoin OpenTimestamps `.ots` proofs) reproducing static community-list indexing defects on third-party marketplaces. Run completely offline with Python 3.10+ standard library only:

```bash
python audits/index-20261213/VERIFY_EVIDENCE.py
```

---

## License

Released under the [MIT License](LICENSE).

Maintained by OTCanything — [https://otcanything.com](https://otcanything.com)
