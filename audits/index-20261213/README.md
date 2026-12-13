# Bitcoin L1 Marketplace Index Forensic Snapshot (`2026-12-13`)

- **Captured Web/API Snapshot Timestamp (UTC)**: `2026-12-12T20:28:15Z`
- **`schrodingercats.xyz/status.json` (`2,100` items) SHA-256**: `a43f3936bc612665e470a725dcce41585b7d559c6cf776193b5a781fa88e099f`
- **`market-api.ord-dropz.xyz/.../inscriptions` (`2,100` items) SHA-256**: `73e3524fd85b392ba5dfe8389aafc2024c47ed77e5c067103ceac2196744035e`
- **OTCanything Pinned Foxes Snapshot (`../../snapshots/qsi-official-mint.json`) SHA-256**: `0babca1c3b21bb3a026459b9469474b49f51843bb005eee91911b59cf889a392`
- **OTCanything Pinned Cats Public-Mint Snapshot (`../../snapshots/schrodinger-cats-v1.json`) SHA-256**: `aa2067bafc53565a4b4dc59a3b9d0f182fa697666fcdb8975503043d1f64d5ad`

## Summary of Offline-Verifiable Findings

Third-party Ordinals marketplaces (**Ord Dropz** and **UniSat**) index static community/creator-submitted `inscriptionId` lists without validating raw Bitcoin L1 `v0_p2wsh` post-quantum witness scripts, Ordinals multi-envelope pointers, or `OP_1` content-type tags:

1. **`Cat #0576` Multi-Envelope Index Defect (`i0` vs `i1`)**: `status.json` and Ord Dropz point `Cat #0576` to `ffe72921...94220i0` (duplicate `Cat #0558`, `442 B`, SHA-256 `cfb99322...`) while omitting the real 62-character `v0_p2wsh` `Cat #0576` in the second envelope of that exact transaction (`ffe72921...94220i1`, `Tag 2 pointer = 1500` -> `vout[1]`, `451 B`, SHA-256 `6d98bf75...`). OTCanything's pinned manifest resolves `#0576` to `ffe72921...94220i1`.
2. **Corrupted Missing-`OP_1` Non-Vault Inscriptions Admitted & Traded (`#0023` & `#1626`)**: Both `26062fec...7f46i0` (`42-char v0_p2wpkh`) and `19778de3...f647i0` (`v1_p2tr`) encoded `OP_0` instead of `0x01 0x01` (`Tag 1 content_type`), bleeding raw `image/png` ASCII bytes into the PNG body. Both remain admitted on Ord Dropz, and `Cat #1626` was sold on-chain for `32,000 sats` in block `#979,296` (`txid: 2854f541...9c41`, `vout[1] = 32,000 sats`). OTCanything hard-blocks both as `NON_VAULT` (`sha256_verified=false, market_eligible=false`).
3. **`40` Genesis `NON_VAULT` Inscriptions Admitted & Traded (`Ord Dropz` & `UniSat`)**: Despite `schrodingercats_page_chunk.js` stating `"Ordinary Taproot inscriptions do not qualify"`, `40` public-mint entries (`37` `v1_p2tr` Taproot + `3` `42-char v0_p2wpkh`, `0` `v0_p2wsh`) were admitted into Ord Dropz (`8` actively listed for sale at capture time), and `Cat #0161` (`6947d058...b5c4i0`, genesis `v1_p2tr`) was admitted and sold in UniSat's `schrodinger-cats` collection for `18,880 sats` in block `#979,759` (`txid: d653b655...7109`). All `40` genesis raw transactions + Bitcoin Merkle proofs are included in `blockchain_proofs/`.
4. **Top-Level `rarityTier` Badge Overwrite on Ord Dropz (`983 / 2,100 = 46.81%`)**: `ord_dropz_inscriptions_2100.json` imports the official `schrodingercats.xyz` tier into `traits[0]` (`{"trait_type": "Tier", "value": ...}`), then overwrites the top-level `rarityTier` badge/filter field with a generic `65%/20%/10%/4%/1%` statistical bucket lacking `Quantum Grail`—contradicting its own `traits[0]` field on `983 / 2,100` items (e.g., `#0001` `traits[0]="Quantum Grail"` -> `rarityTier="Legendary"`).

## Independent Cryptographic Non-Repudiation

1. **Bitcoin L1 80-Byte PoW Block Headers & Merkle Inclusion Proofs**: `blockchain_proofs/` (`49` raw SegWit transactions + Merkle branches + `24` 80-byte Bitcoin block headers).
2. **DigiCert RFC 3161 Qualified PKI Timestamp**: `timestamps/EVIDENCE_MANIFEST.json.tsr` (`openssl ts -verify` = `Verification: OK`).
3. **Bitcoin OpenTimestamps (`.ots`)**: `timestamps/EVIDENCE_MANIFEST.json.ots` + full offline-verifiable upgraded proof `dec09_ots_upgraded/dec09_EVIDENCE_MANIFEST.upgraded_block_979323.ots` (`dec09_EVIDENCE_MANIFEST.json` -> Bitcoin mainnet block `#979,323` 80-byte PoW `merkle_root`, verified automatically by `VERIFY_EVIDENCE.py`).

## Run 100% Offline Verification (Zero Third-Party Dependencies)

```bash
python VERIFY_EVIDENCE.py
```
