"""Experimental Reference Prototype: Collaborative Dual-Lock Post-Quantum Bunker Vault (`ECDSA ∧ (PQ_Cosigner ∨ PQ_Cold_Recovery)`).

STATUS: EXPERIMENTAL REFERENCE PROTOTYPE — NOT AUDITED FOR MAINNET PRODUCTION CUSTODY.

Implements a SegWit v0 P2WSH dual-branch collaborative self-custody reference construction inspired by
Espresso Systems' PQSB paper Section (2):
- Branch `0x01` (`OP_IF` Fast Cosigner Path): 73 non-overlapping DER-opening commitments held by a cosigner
  (application-layer off-chain post-quantum authentication such as ML-DSA is required by callers and is NOT
  implemented inside this Bitcoin Script module).
- Branch `b""` (`OP_ELSE` Cold Recovery Escape Path): 73 independent DER-opening commitments derived from the user's offline
  cold recovery seed, guaranteeing unilateral exit even if the cosigner goes offline or censors.
- Shared 9-position, 4-pin short-distance verifier + `OP_CHECKSIG` ECDSA hot/threshold public key check.

Security Parameter Note:
- Fitting two independent pools inside Bitcoin SegWit v0 consensus limits (`201` non-push opcodes, `3,600` bytes)
  uses `BUNKER_POOL_SIZE = 73` per branch (vs `79` in single-pool `p2wsh-pins` L80) with the same nominal `limits`
  table (`BUNKER_LEVEL_LIMITS`). Re-derive exact combinatorial forgery bounds before production deployment.

Bitcoin Core SegWit v0 P2WSH Consensus & Standard Relay Compliance:
- Non-push opcodes (`count_script_ops`): exactly `201` (`<= 201` `MAX_OPS_PER_SCRIPT` consensus ceiling).
- Witness script size: `3,392` bytes (`<= 3,600` `MAX_STANDARD_P2WSH_SCRIPT_SIZE`).
- Witness stack items on spend: `52` items (`<= 100` `MAX_STANDARD_P2WSH_STACK_ITEMS`).
"""
from __future__ import annotations

import bisect
import hashlib
import math
import struct

from .crypto_primitives import (
    LOCKTIME_COUNT,
    LOCKTIME_START,
    PQSB_KINV,
    PQSB_R,
    RawTx,
    SECP256K1_N,
    SEQ_NO_RELATIVE,
    count_script_ops,
    der_sig,
    ec_compress,
    ec_mul_g,
    ecdsa_sign,
    encode_script_num,
    hash160,
    normalize_network,
    p2wsh_address,
    pqsb_arrangements,
    pqsb_bounds,
    pqsb_items,
    pqsb_near_keys,
    pqsb_picks,
    pqsb_sign_of,
    push_script_data,
    push_script_num,
    separators_after,
)
from .seed_vault import det_below

BUNKER_POOL_SIZE = 73
BUNKER_PINS = 4
BUNKER_LEVEL_LIMITS: dict[int, tuple[int, ...]] = {
    56: (59,) * 9,  # Fast regtest/demo level (~2^15 tries, <0.2s in pure Python)
    64: (58,) + (59,) * 8,
    72: (57,) + (59,) * 8,
    80: (56,) + (59,) * 8,
}


def _derive_cell_scalars(seed32: bytes, domain_prefix: str, limits: tuple[int, ...], n: int) -> list[int]:
    max_limit = max(limits)
    hi_window = (1 << (8 * (max_limit - 28) - 1)) - 1
    lo = hi_window + 1
    hi = ((SECP256K1_N - 1) >> 1) - hi_window
    width = (hi - lo + 1) // n
    spread = width - 2 * hi_window - 1
    if spread < (1 << 200):
        raise ValueError("Cell spread below 2^200 safety threshold")

    cells = list(range(n))
    shuf_st: dict = {"buf": b"", "ctr": 0}
    for i in range(n - 1, 0, -1):
        j = det_below(seed32, f"{domain_prefix}:shuffle", shuf_st, i + 1)
        cells[i], cells[j] = cells[j], cells[i]

    sc_st: dict = {"buf": b"", "ctr": 0}
    return [lo + c * width + det_below(seed32, f"{domain_prefix}:scalars", sc_st, spread) for c in cells]


def build_bunker_dual_pool_script(
    cosigner_coms: list[bytes],
    recovery_coms: list[bytes],
    pub33: bytes,
    limits: tuple[int, ...] = BUNKER_LEVEL_LIMITS[80],
    k: int = BUNKER_PINS,
) -> bytes:
    """Build a SegWit v0 P2WSH witness script enforcing `ECDSA(pub33) ∧ (PQ_Pins(cosigner) ∨ PQ_Pins(recovery))`."""
    n = len(cosigner_coms)
    if n != BUNKER_POOL_SIZE or len(recovery_coms) != BUNKER_POOL_SIZE:
        raise ValueError(f"Dual-pool SegWit v0 bunker requires exactly {BUNKER_POOL_SIZE} commitments per branch")
    if len(pub33) != 33:
        raise ValueError("pub33 must be a 33-byte compressed secp256k1 public key")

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
    # OP_IF (0x63): Cosigner fast pool; OP_ELSE (0x67): User cold recovery pool; OP_ENDIF (0x68)
    s += b"\x63"
    for j in range(n, 0, -1):
        s += push_script_data(cosigner_coms[j - 1])
    s += b"\x67"
    for j in range(n, 0, -1):
        s += push_script_data(recovery_coms[j - 1])
    s += b"\x68"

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

    out = bytes(s + push_script_data(pub33) + b"\xac")
    ops = count_script_ops(out)
    if ops > 201 or len(out) > 3600:
        raise AssertionError(f"Bunker script violated P2WSH consensus limits: ops={ops}, bytes={len(out)}")
    return out


class CollaborativeBunkerLock:
    """Consensus-exact dual-branch PQSB P2WSH bunker lock matching Espresso `p2wsh-pins` DER openings."""

    def __init__(
        self,
        *,
        hot_ecdsa_priv: int | None,
        hot_ecdsa_pub33: bytes,
        cosigner_scalars: list[int] | None,
        cosigner_coms: list[bytes] | None = None,
        recovery_scalars: list[int] | None,
        recovery_coms: list[bytes] | None = None,
        level: int = 80,
        network: str = "main",
    ) -> None:
        if level not in BUNKER_LEVEL_LIMITS:
            raise ValueError(f"Unsupported bunker level {level}; choose from {sorted(BUNKER_LEVEL_LIMITS)}")
        self.level = int(level)
        self.network = normalize_network(network)
        self.D = BUNKER_LEVEL_LIMITS[self.level]
        self.n = BUNKER_POOL_SIZE
        self.h = len(self.D)
        self.k = BUNKER_PINS
        self.cutoff = math.factorial(self.h - self.k)
        self.hot_ecdsa_priv = hot_ecdsa_priv
        self.hot_ecdsa_pub33 = bytes(hot_ecdsa_pub33)

        self.cosigner_scalars = [int(x) for x in cosigner_scalars] if cosigner_scalars is not None else None
        self.cosigner_openings = [der_sig(PQSB_R, x) for x in self.cosigner_scalars] if self.cosigner_scalars else None
        self.cosigner_coms = list(cosigner_coms) if cosigner_coms is not None else [hash160(o) for o in (self.cosigner_openings or [])]
        self.cosigner_tags = [hashlib.sha256(o).digest() for o in self.cosigner_openings] if self.cosigner_openings else None

        self.recovery_scalars = [int(x) for x in recovery_scalars] if recovery_scalars is not None else None
        self.recovery_openings = [der_sig(PQSB_R, x) for x in self.recovery_scalars] if self.recovery_scalars else None
        self.recovery_coms = list(recovery_coms) if recovery_coms is not None else [hash160(o) for o in (self.recovery_openings or [])]
        self.recovery_tags = [hashlib.sha256(o).digest() for o in self.recovery_openings] if self.recovery_openings else None

        self.script = build_bunker_dual_pool_script(
            self.cosigner_coms,
            self.recovery_coms,
            self.hot_ecdsa_pub33,
            limits=self.D,
            k=self.k,
        )
        self.codes = [0] + separators_after(self.script)
        self._tables: dict[str, tuple[list[tuple[int, int, int]], list[int]]] = {}

    @classmethod
    def from_seeds(
        cls,
        *,
        hot_seed32: bytes,
        cosigner_seed32: bytes,
        cold_recovery_seed32: bytes,
        level: int = 80,
        network: str = "main",
    ) -> "CollaborativeBunkerLock":
        for name, sb in (("hot_seed32", hot_seed32), ("cosigner_seed32", cosigner_seed32), ("cold_recovery_seed32", cold_recovery_seed32)):
            if not isinstance(sb, (bytes, bytearray)) or len(sb) != 32:
                raise ValueError(f"{name} must be 32 bytes")
        if cosigner_seed32 == cold_recovery_seed32:
            raise ValueError("cosigner_seed32 and cold_recovery_seed32 MUST be independent")
        if level not in BUNKER_LEVEL_LIMITS:
            raise ValueError(f"Unsupported bunker level {level}; choose from {sorted(BUNKER_LEVEL_LIMITS)}")

        limits = BUNKER_LEVEL_LIMITS[int(level)]
        hot_st: dict = {"buf": b"", "ctr": 0}
        hot_priv = 1 + det_below(bytes(hot_seed32), "BUNKER_V1:hot_ecdsa", hot_st, SECP256K1_N - 1)
        hot_pub33 = ec_compress(ec_mul_g(hot_priv))

        cos_s = _derive_cell_scalars(bytes(cosigner_seed32), "BUNKER_V1:cosigner", limits, BUNKER_POOL_SIZE)
        rec_s = _derive_cell_scalars(bytes(cold_recovery_seed32), "BUNKER_V1:recovery", limits, BUNKER_POOL_SIZE)

        return cls(
            hot_ecdsa_priv=hot_priv,
            hot_ecdsa_pub33=hot_pub33,
            cosigner_scalars=cos_s,
            recovery_scalars=rec_s,
            level=level,
            network=network,
        )

    def address(self) -> str:
        return p2wsh_address(self.script, self.network)

    def metrics(self) -> dict:
        return {
            "status": "experimental_reference",
            "address": self.address(),
            "network": self.network,
            "level": self.level,
            "pool_size_per_branch": self.n,
            "pins": self.k,
            "script_bytes": len(self.script),
            "max_standard_p2wsh_script_bytes": 3600,
            "non_push_opcodes": count_script_ops(self.script),
            "max_consensus_p2wsh_opcodes": 201,
            "witness_stack_items": 52,
            "max_standard_p2wsh_stack_items": 100,
            "script_sha256": hashlib.sha256(self.script).hexdigest(),
        }

    def _branch_data(self, branch: str) -> tuple[str, list[int], list[bytes], list[bytes], bytes]:
        b = str(branch or "cosigner").strip().lower()
        if b == "cosigner":
            if not self.cosigner_scalars or not self.cosigner_openings or not self.cosigner_tags:
                raise ValueError("Cosigner scalars not loaded in this instance")
            return "cosigner", self.cosigner_scalars, self.cosigner_openings, self.cosigner_tags, b"\x01"
        if b in ("cold_recovery", "recovery"):
            if not self.recovery_scalars or not self.recovery_openings or not self.recovery_tags:
                raise ValueError("Cold recovery scalars not loaded in this instance")
            return "cold_recovery", self.recovery_scalars, self.recovery_openings, self.recovery_tags, b""
        raise ValueError("branch must be 'cosigner' or 'cold_recovery'")

    def _table(self, branch: str) -> tuple[list[tuple[int, int, int]], list[int]]:
        key, scalars, _, _, _ = self._branch_data(branch)
        if key not in self._tables:
            tbl = sorted((v, j, e) for j, x in enumerate(scalars) for v, e in ((x, 1), (SECP256K1_N - x, -1)))
            self._tables[key] = (tbl, [v for v, _, _ in tbl])
        return self._tables[key]

    def digests(self, tx: RawTx, amount: int) -> list[int]:
        return [tx.bip143_digest(0, self.script[at:], amount) for at in self.codes]

    def matches(self, z0: int, z1: int, d_len: int, *, branch: str = "cosigner") -> list[tuple[int, int]]:
        _, scalars, _, _, _ = self._branch_data(branch)
        table, keys = self._table(branch)
        d = (z0 - z1) * PQSB_KINV % SECP256K1_N
        i = bisect.bisect_left(keys, (-d) % SECP256K1_N)
        out: list[tuple[int, int]] = []
        for t in (i - 1, i, 0, len(table) - 1):
            if 0 <= t < len(table):
                _, j, e = table[t]
                if pqsb_sign_of(z0, z1, scalars[j], d_len) == e and (j, e) not in out:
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

    def try_tx(self, tx: RawTx, amount: int, *, branch: str = "cosigner") -> list[tuple[int, int]] | None:
        dig: dict[int, int] = {}

        def get_d(idx: int) -> int:
            if idx not in dig:
                dig[idx] = tx.bip143_digest(0, self.script[self.codes[idx] :], amount)
            return dig[idx]

        cand: list[list[tuple[int, int]]] = [[] for _ in range(self.h)]
        for i in sorted(range(self.h), key=lambda x: self.D[x]):
            m = self.matches(get_d(i + 1), get_d(i), self.D[i], branch=branch)
            if not m:
                return None
            cand[i] = m
        return self._assign(cand)

    def search_python(
        self,
        tx: RawTx,
        amount: int,
        *,
        branch: str = "cosigner",
        max_tries: int | None = 250_000,
    ) -> tuple[list[tuple[int, int]] | None, int]:
        tries = 0
        first = min(range(self.h), key=lambda i: self.D[i])
        n_pref, prefixes = pqsb_near_keys(self._table(branch)[1], pqsb_bounds(self.D[first])[1])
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
                    sol = self.try_tx(tx, amount, branch=branch)
                    if sol is not None and all(
                        pqsb_items(self.digests(tx, amount)[idx + 1], self.digests(tx, amount)[idx], self._branch_data(branch)[1][j], e) is not None
                        for idx, (j, e) in enumerate(sol)
                    ):
                        return sol, tries
                if max_tries is not None and tries >= max_tries:
                    return None, tries
        return None, tries

    def build_witness(
        self,
        tx: RawTx,
        amount: int,
        sol: list[tuple[int, int]],
        *,
        branch: str = "cosigner",
        ecdsa_der_sig: bytes | None = None,
    ) -> list[bytes]:
        _, scalars, openings, tags_pool, branch_flag = self._branch_data(branch)
        entries = [j for j, _ in sol]
        got = pqsb_picks(self.n, self.k, entries)
        if not got:
            raise ValueError("PQSB pin constraints cannot be satisfied for bunker solution")
        idx_list, tag_entries = got
        dig = self.digests(tx, amount)

        if ecdsa_der_sig is None:
            if self.hot_ecdsa_priv is None:
                raise ValueError("Either hot_ecdsa_priv or ecdsa_der_sig is required")
            ecdsa_der_sig = der_sig(*ecdsa_sign(self.hot_ecdsa_priv, dig[-1]))

        groups: list[list[bytes]] = []
        for i, (j, e) in enumerate(sol):
            triple = pqsb_items(dig[i + 1], dig[i], scalars[j], e)
            if triple is None:
                raise ValueError("Degenerate zero-key ECDSA item")
            t_sig, a_pub, b_pub = triple
            groups.append(
                ([tags_pool[tag_entries[i]]] if i < self.k else [])
                + [t_sig, a_pub, openings[j], b_pub, encode_script_num(idx_list[i])]
            )
        return [ecdsa_der_sig] + [x for grp in reversed(groups) for x in grp] + [branch_flag, self.script]
