module

public import LeanLh.Refines.Hashing
public import EthLib.Consensus.Proofs.Shuffle

/-!
# The hashes of a round, and the bit of a position

Both functions of the shuffle hash the seed, the round and a bucket number, and read one bit of the
hash for each position. These lemmas put both in EthLib's terms: `Shuffle.pivot`, `Shuffle.bucketBits`
and `Shuffle.bitAt`. Adapted from the Silver proof, file `Shuffling.lean`.
-/

@[expose] public section

namespace LeanLh.Refines.ListShuffle

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus
open lean_entry LeanLh.StateAbs Hashing

/-- The bit of round `r` that decides the swap at a position. -/
abbrev roundBit (seed : Root) (r : Nat) (position : Nat) : Bool :=
  Shuffle.bitAt (Shuffle.bucketBits seed r (position / 256)) position

/-- The byte that holds the bit of a position, in the bits of its bucket. -/
def bucketByte (seed : Root) (r : Nat) (position : Nat) : U8 :=
  toU8 ((Shuffle.bucketBits seed r (position / 256))[position % 256 / 8]'(by omega))

/-- The hash of the seed and the round. -/
def roundHash (seed : Root) (r : Nat) : Root :=
  Cryptography.Hash.Sha256.hash32 (Shuffle.roundInput seed r)

theorem round_input_bytes (seed : B256) (round : U8) :
    (List.map byte (seed.val ++ [round])).toArray = (Shuffle.roundInput (root seed) round.val).data := by
  simp only [Shuffle.roundInput, List.map_append, List.map_cons, List.map_nil, toArray_append, byte_ofNat]
  rfl

theorem sha256_round (seed : B256) (round : U8) :
    Model.sha256 (seed.val ++ [round]) = roundHash (root seed) round.val := by
  rw [Model.sha256, round_input_bytes]
  rfl

theorem sha256_bucket (seed : B256) (round : U8) (bucket : Nat) (last : List U8)
    (h : last.map byte = (ByteOrder.toLE 4 bucket).toList) :
    Model.sha256 (seed.val ++ [round] ++ last) = Shuffle.bucketBits (root seed) round.val bucket := by
  rw [Model.sha256, List.map_append, toArray_append, round_input_bytes, h]
  rfl

/-- The first four of the eight bytes of a `usize`, as both functions write a bucket number. -/
theorem bucket_bytes (h64 : System.Platform.numBits = 64) (bucket : Usize) :
    ((core.num.Usize.to_le_bytes bucket).val.take 4).map byte =
      (ByteOrder.toLE 4 bucket.val).toList := by
  rw [List.map_take, usize_le_bytes h64, toLE_take _ (by decide)]

theorem pivot_eq (seed : Root) (r n : Nat) :
    ByteOrder.ofLE ((roundHash seed r).take 8) % n = Shuffle.pivot seed r n := rfl

/-- The byte of a position, read from the bits of its bucket. -/
theorem bucketByte_getElem (seed : Root) (r position : Nat) :
    (toRoot (Shuffle.bucketBits seed r (position / 256))).val[position % 256 / 8]'(by
      rw [b256_length]; omega) = bucketByte seed r position :=
  toRoot_getElem _ _ (by omega)

/-- The last bit of the shifted byte of a position is EthLib's bit of that position. -/
theorem bucketByte_shr (seed : Root) (r position : Nat) (i : Usize) (hi : i.val = position % 8) :
    ∃ y, bucketByte seed r position >>> i = ok y ∧
      (y.val % 2 = 1 ↔ roundBit seed r position = true) := by
  obtain ⟨y, run, hy⟩ := uscalar_shr (bucketByte seed r position) i (by simp [UScalarTy.numBits]; omega)
  refine ⟨y, run, ?_⟩
  have hk : (position % 8).toUInt8.toNat = position % 8 := by
    simp [Nat.toUInt8]; omega
  rw [hy, hi, roundBit, Shuffle.bitAt, beq_iff_eq, ← UInt8.toNat_inj, UInt8.toNat_and,
    UInt8.toNat_shiftRight, hk, Nat.mod_mod, show (1 : UInt8).toNat = 2 ^ 1 - 1 from rfl,
    Nat.and_two_pow_sub_one_eq_mod]
  rfl

end LeanLh.Refines.ListShuffle
