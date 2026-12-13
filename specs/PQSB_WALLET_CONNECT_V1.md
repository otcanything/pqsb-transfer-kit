# PQSB Wallet Connect Provider Specification (`window.pqsb` · v1.0-draft)

**License:** MIT (Public Community Standard)  
**Target Ecosystem:** Post-Quantum Safe Bitcoin (`p2wsh-tags`, `p2wsh-pins`, and experimental Collaborative Dual-Lock Bunker Vaults) Browser Extensions, Hardware Bridges & Ordinals Marketplaces.

---

## 1. Motivation

Unlike classical Bitcoin Schnorr/ECDSA wallets (`window.unisat`, `window.XverseProviders`), Post-Quantum Safe Bitcoin (`PQSB`) SegWit v0 vaults use **one-time hash-based signatures (`p2wsh-tags` & `p2wsh-pins`)**:
1. **Strict One-Time Address Lifecycle**: Every receive operation MUST allocate a brand-new, unspent 62-character `bc1q...` (`v0_p2wsh`) vault address and permanently retire spent vaults to prevent double-opening exposure.
2. **SIGHASH_ALL PoW Witness Search**: Spending a PQSB vault searches `(vin[0].nSequence, tx.nLockTime)` (~`2^27.46` SHA-256 trials at Level-80 for `p2wsh-tags` / ~`2^31.79` for legacy `p2wsh-pins`) **before** co-inputs (`vin[1]` classical payment UTXO) finalize their `SIGHASH_ALL` signature.
3. **Zero Raw Secret Exposure to DApps**: Marketplaces and transfer tools should never need raw `vault.json` scalars when a PQSB-capable wallet extension is installed.

---

## 2. Global Provider Injection & Discovery

Compliant wallet extensions inject `window.pqsb` (and dispatch `window.dispatchEvent(new Event('pqsb#initialized'))` on load):

```ts
interface PqsbProvider {
  readonly isPqsbWallet: true;
  readonly providerVersion: '1.0';

  /** Connect DApp and query supported lock types, levels, and local WebGPU/CUDA acceleration. */
  connect(options?: { network?: 'main' | 'testnet' | 'signet' | 'regtest' }): Promise<{
    network: string;
    supportedLocks: Array<'p2wsh-tags' | 'p2wsh-pins' | 'bunker-dual-pins'>;
    supportedLevels: number[]; // e.g. [64, 72, 80, 88]
    classicFundingAddress?: string; // Optional companion bc1p / bc1q fee wallet
    hardwareAccel: 'webgpu' | 'native-cuda' | 'wasm-simd';
  }>;

  /**
   * Allocate a guaranteed-fresh, never-used 62-char v0_p2wsh receive vault address
   * for buying, bidding, or rotating an Ordinals inscription (0 private keys returned).
   */
  claimFreshReceiveVault(params: {
    level?: number; // Default 80
    lockType?: 'p2wsh-tags' | 'p2wsh-pins' | 'bunker-dual-pins';
    purpose?: 'buy' | 'bid' | 'rotate' | 'lock-inscription';
    orderRef?: string;
  }): Promise<{
    address: string;       // 62-char bc1q... v0_p2wsh address
    scriptSha256: string;  // Hex SHA-256 of the witnessScript
    slotId: string;        // Wallet-internal non-reusable slot reference
    level: number;
    lockType: 'p2wsh-tags' | 'p2wsh-pins' | 'bunker-dual-pins';
  }>;

  /**
   * List active unspent PQSB vaults managed by the wallet (public metadata only).
   */
  listVaultHoldings(): Promise<Array<{
    address: string;
    outpoint?: string;     // txid:vout if funded
    valueSats?: number;
    level: number;
    lockType: 'p2wsh-tags' | 'p2wsh-pins' | 'bunker-dual-pins';
  }>>;

  /**
   * Two-stage atomic swap / transfer solving without exposing vault scalars to the webpage:
   * - Checks Esplora mempool double-sign guard (`MempoolDoubleSignBlockedError` if pending spend exists);
   * - Displays human-readable outputs, Ordinals sat offset preservation, and net payout to the user;
   * - Solves `(sequence, locktime)` locally inside the wallet extension;
   * - If `holdWitnessForCounterparty` is true (atomic swap where buyer signs `vin[1]` after `locktime` is solved),
   *   returns ONLY `{ sequence, locktime, commitmentId }` first, releasing `wit0Hex` only via `releaseHeldWitness`
   *   after verifying buyer's `wit[1]` signature matches the exact `unsignedTxHex`.
   */
  solveVaultSpend(params: {
    vaultAddress: string;
    vaultOutpoint: string;
    vaultAmountSats: number;
    unsignedTxHex: string;
    inscriptionOffset?: number;
    holdWitnessForCounterparty?: boolean;
  }): Promise<{
    sequence: number;
    locktime: number;
    commitmentId?: string;
    wit0Hex?: string[]; // Present immediately for self-transfers; withheld until releaseHeldWitness for swaps
  }>;

  releaseHeldWitness(params: {
    commitmentId: string;
    counterpartySignedPsbtBase64: string;
  }): Promise<{
    wit0Hex: string[];
  }>;
}
```

---

## 3. Security Invariants for Implementers

1. **Mempool Double-Sign Hard Gate**: Wallets MUST query `/tx/{txid}/outspend/{vout}` (or local node mempool) and refuse to solve a second distinct transaction if an unconfirmed spend already exists.
2. **Stage-2 Witness Hold on Atomic Swaps**: Never release `wit[0]` one-time hash openings to an untrusted relay before verifying that the counterparty's `vin[1]` payment witness is cryptographically valid for the solved `(sequence, locktime)` transaction.
3. **Collaborative Dual-Lock (`bunker-dual-pins`) Auth**: When requesting a third-party cosigner to solve `OP_IF` (`0x01`), wallets MUST authenticate the request using an off-chain post-quantum signature (`ML-DSA-44` / `ML-DSA-65`) rather than classical ECDSA alone.
