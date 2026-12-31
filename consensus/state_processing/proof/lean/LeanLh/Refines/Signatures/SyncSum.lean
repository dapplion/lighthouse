module

public import LeanLh.Refines.Signatures.Bls
public import LeanLh.Refines.Signatures.SyncKeys
public import EthLib.Consensus.Transition.SyncAggregate

/-!
# The keys of a sync aggregate

The spec takes the aggregate key of the committee, less the keys of those that did not sign, when more than half
signed. Lighthouse sums the keys of those that signed. Both checks are the same when the aggregate key of the committee
is the sum of its keys.
-/

@[expose] public section

namespace LeanLh.Refines.Signatures

open EthLib EthLib.Base EthLib.Consensus EthLib.Cryptography.Bls
open EthLib.Cryptography.Bls.Signatures

/-! ## Sums of points -/

def KeyValid (key : BLSPubkey) : Prop := ∃ point, G1.keyValidatePoint key.bytes = .ok point

/-- The point of a valid key, and zero for another key. -/
noncomputable def keyPoint (key : BLSPubkey) : G1.curve.toAffine.Point :=
  match G1.keyValidatePoint key.bytes with
  | .ok point => G1.toPoint point
  | .error _ => 0

theorem foldlM_points (keys : List BLSPubkey) (start : Nat) (sum : G1) (valid : G1.Valid sum)
    (each : ∀ key ∈ keys, KeyValid key) :
    ∃ total, (keys.zipIdx start).foldlM addPubkeyPoint sum = .ok total ∧ G1.Valid total ∧
      G1.toPoint total = G1.toPoint sum + (keys.map keyPoint).sum := by
  induction keys generalizing start sum with
  | nil => exact ⟨sum, rfl, valid, by simp⟩
  | cons key rest ih =>
    obtain ⟨point, found⟩ := each key List.mem_cons_self
    obtain ⟨-, inside, -, -⟩ := G1.keyValidatePoint_eq_ok_iff.mp found
    have added : addPubkeyPoint sum (key, start) = .ok (G1.add sum point) := by
      simp only [addPubkeyPoint, found]
      rfl
    obtain ⟨total, run, good, value⟩ := ih (start + 1) (G1.add sum point) (G1.valid_add valid inside)
      fun other member => each other (List.mem_cons_of_mem _ member)
    refine ⟨total, by rw [List.zipIdx_cons, List.foldlM_cons, added]; exact run, good, ?_⟩
    rw [value, G1.toPoint_add valid inside, List.map_cons, List.sum_cons, add_assoc]
    simp only [keyPoint, found]

theorem foldlM_points_valid (keys : List BLSPubkey) (start : Nat) (sum : G1) {total : G1}
    (run : (keys.zipIdx start).foldlM addPubkeyPoint sum = .ok total) : ∀ key ∈ keys, KeyValid key := by
  induction keys generalizing start sum with
  | nil => exact fun _ member => absurd member List.not_mem_nil
  | cons key rest ih =>
    rw [List.zipIdx_cons, List.foldlM_cons] at run
    cases found : G1.keyValidatePoint key.bytes with
    | error e =>
      simp only [addPubkeyPoint, found] at run
      cases run
    | ok point =>
      simp only [addPubkeyPoint, found] at run
      intro other member
      rcases List.mem_cons.mp member with rfl | later
      · exact ⟨point, found⟩
      · exact ih (start + 1) (G1.add sum point) run other later

theorem aggregatePubkeyPoint_eq {keys : List BLSPubkey} (some : keys ≠ []) :
    aggregatePubkeyPoint keys.toArray = (keys.zipIdx 0).foldlM addPubkeyPoint G1.zero := by
  unfold aggregatePubkeyPoint
  rw [ite_eq_right (by simpa using some)]
  rw [← Array.foldlM_toList, Array.toList_zipIdx]

/-- The sum of valid keys. -/
theorem aggregatePubkeyPoint_ok {keys : List BLSPubkey} (some : keys ≠ []) (each : ∀ key ∈ keys, KeyValid key) :
    ∃ total, aggregatePubkeyPoint keys.toArray = .ok total ∧ G1.Valid total ∧ G1.toPoint total = (keys.map keyPoint).sum := by
  obtain ⟨total, run, good, value⟩ := foldlM_points keys 0 G1.zero G1.valid_zero each
  exact ⟨total, (aggregatePubkeyPoint_eq some).trans run, good, by rw [value, G1.toPoint_zero, zero_add]⟩

theorem sum_split {α β : Type} [AddCommMonoid β] (g : α → β) (signed : α → Bool) (xs : List α) :
    (xs.map g).sum = ((xs.filter signed).map g).sum + ((xs.filter (!signed ·)).map g).sum := by
  induction xs with
  | nil => simp
  | cons x xs ih =>
    cases h : signed x with
    | true => simp [h, ih, add_assoc]
    | false => simp [h, ih, add_left_comm]

/-- Two encodings of the same point are the same key. -/
theorem pointToPubkey_congr {p q : G1} (hp : G1.Valid p) (hq : G1.Valid q) (same : G1.toPoint p = G1.toPoint q) :
    pointToPubkey p = pointToPubkey q := by
  unfold pointToPubkey
  rw [G1.compress_congr hp hq same]

/-! ## The committee -/

/-- The keys of the members that signed. -/
def signers (committee : SyncCommittee Preset.mainnet)
    (bits : Serialization.Ssz.Bitvector Preset.mainnet.SYNC_COMMITTEE_SIZE.toNat) : List BLSPubkey :=
  ((committee.pubkeys.toList.zip bits.bits.toList).filter (·.2)).map (·.1)

theorem SyncKeysOk.sum {committee : SyncCommittee Preset.mainnet} (sums : SyncKeysOk committee) :
    (∀ key ∈ committee.pubkeys.toList, KeyValid key) ∧
    ∃ total, aggregatePubkeyPoint committee.pubkeys.toArray = .ok total ∧ G1.Valid total ∧
      G1.toPoint total = (committee.pubkeys.toList.map keyPoint).sum ∧ committee.aggregatePubkey = pointToPubkey total := by
  have some : committee.pubkeys.toList ≠ [] := by
    have : committee.pubkeys.toList.length = 512 := by simp; rfl
    intro none
    rw [none] at this
    cases this
  unfold SyncKeysOk ethAggregatePubkeys at sums
  have point := aggregatePubkeyPoint_eq some
  rw [Vector.toArray_toList] at point
  cases run : aggregatePubkeyPoint committee.pubkeys.toArray with
  | error e => rw [run] at sums; cases sums
  | ok total =>
    rw [run] at sums
    have each := foldlM_points_valid _ _ _ (point.symm.trans run)
    obtain ⟨total', run', good, value⟩ := aggregatePubkeyPoint_ok some each
    rw [Vector.toArray_toList, run] at run'
    cases run'
    exact ⟨each, total, rfl, good, value, (Except.ok.inj sums).symm⟩

/-- The check of the spec is the check with the keys of the members that signed. -/
theorem syncParticipantPubkeys_ok {committee : SyncCommittee Preset.mainnet} (sums : SyncKeysOk committee)
    (bits : Serialization.Ssz.Bitvector Preset.mainnet.SYNC_COMMITTEE_SIZE.toNat) :
    ∃ keys, syncParticipantPubkeys committee bits = .ok keys ∧ (keys = #[] ↔ signers committee bits = []) ∧
      ∀ m s, SignatureChecks.bls.fastAggregateVerify keys m s =
        SignatureChecks.bls.fastAggregateVerify (signers committee bits).toArray m s := by
  obtain ⟨each, total, run, good, value, aggregate⟩ := sums.sum
  let pairs := committee.pubkeys.toList.zip bits.bits.toList
  have lengths : committee.pubkeys.toList.length = 512 ∧ bits.bits.toList.length = 512 := ⟨by simp; rfl, by simp; rfl⟩
  have fst : pairs.map (·.1) = committee.pubkeys.toList := List.map_fst_zip (by omega)
  have snd : pairs.map (·.2) = bits.bits.toList := List.map_snd_zip (by omega)
  have size : pairs.length = 512 := by simp [pairs, lengths]
  have whole : (committee.pubkeys.toArray.zip bits.bits.toArray) = pairs.toArray := by
    apply Array.toList_inj.mp
    rw [Array.toList_zip]
    rfl
  have count : bits.bits.toArray.countP id = (pairs.filter (·.2)).length := by
    rw [← Array.countP_toList, Vector.toList_toArray, ← snd, List.countP_map, List.countP_eq_length_filter]
    rfl
  have members (p : BLSPubkey × Bool → Bool) : ∀ key ∈ (pairs.filter p).map (·.1), KeyValid key := by
    intro key member
    obtain ⟨pair, inside, rfl⟩ := List.mem_map.mp member
    exact each _ (fst ▸ List.mem_map.mpr ⟨pair, (List.mem_filter.mp inside).1, rfl⟩)
  have verifies (keys : List BLSPubkey) {sum : G1} (summed : aggregatePubkeyPoint keys.toArray = .ok sum) (m s) :
      SignatureChecks.bls.fastAggregateVerify keys.toArray m s = verify (pointToPubkey sum) m s := by
    show fastAggregateVerify _ _ _ = _
    unfold fastAggregateVerify
    rw [summed]
  have singly (key : BLSPubkey) (m s) : SignatureChecks.bls.fastAggregateVerify #[key] m s = verify key m s :=
    fastAggregateVerify_single key m s
  have signersEq : signers committee bits = (pairs.filter (·.2)).map (·.1) := rfl
  have mainnet : Preset.mainnet.SYNC_COMMITTEE_SIZE.toNat = 512 := rfl
  unfold syncParticipantPubkeys
  simp only [count, whole, mainnet]
  by_cases all : (pairs.filter (·.2)).length = 512
  · have same : signers committee bits = committee.pubkeys.toList := by
      rw [signersEq, List.filter_eq_self.mpr (List.length_filter_eq_length_iff.mp (all.trans size.symm)), fst]
    refine ⟨#[committee.aggregatePubkey], by rw [ite_eq_left all]; rfl, ?_, fun m s => ?_⟩
    · rw [same]
      refine iff_of_false (by simp) fun none => ?_
      rw [none] at lengths
      exact absurd lengths.1 (by simp)
    · rw [singly, same, verifies _ (by rw [Vector.toArray_toList]; exact run), aggregate]
  · rw [ite_eq_right all]
    by_cases most : 512 / 2 < (pairs.filter (·.2)).length
    · rw [ite_eq_left most]
      have split : (pairs.filter (·.2)).length + (pairs.filter (!·.2)).length = 512 := by
        rw [← size]
        exact (List.length_eq_length_filter_add (l := pairs) (fun pair => pair.2)).symm
      have absent : (pairs.filter (!·.2)).map (·.1) ≠ [] := by
        intro none
        have := congrArg List.length none
        have : (pairs.filter (·.2)).length ≤ 512 := size ▸ List.length_filter_le _ _
        simp only [List.length_map, List.length_nil] at *
        omega
      have present : (pairs.filter (·.2)).map (·.1) ≠ [] := by
        intro none
        have := congrArg List.length none
        simp only [List.length_map, List.length_nil] at *
        omega
      obtain ⟨rest, run1, good1, value1⟩ := aggregatePubkeyPoint_ok absent (members _)
      obtain ⟨sum, run2, good2, value2⟩ := aggregatePubkeyPoint_ok present (members _)
      obtain ⟨t, read, same⟩ := G1.uncompress_compress good
      obtain ⟨a, read1, same1⟩ := G1.uncompress_compress good1
      have goodt := G1.uncompress_valid read
      have gooda := G1.uncompress_valid read1
      refine ⟨#[pointToPubkey (G1.add t (G1.neg a))], ?_, iff_of_false (by simp) present, fun m s => ?_⟩
      · have arrays : (pairs.toArray.filter (!·.2)).map (·.1) = ((pairs.filter (!·.2)).map (·.1)).toArray := by simp
        have absentSum : ethAggregatePubkeys ((pairs.filter (!·.2)).map (·.1)).toArray = .ok (pointToPubkey rest) := by
          simp only [ethAggregatePubkeys, run1]
          rfl
        simp only [arrays, absentSum, aggregate, Bind.bind, Except.bind, Except.mapError, pointToPubkey, read, read1]
        rfl
      · rw [singly, signersEq, verifies _ run2]
        congr 1
        refine pointToPubkey_congr (G1.valid_add goodt (G1.valid_neg gooda)) good2 ?_
        rw [G1.toPoint_add goodt (G1.valid_neg gooda), G1.toPoint_neg gooda, same, same1, value, value1, value2, ← fst,
          List.map_map, sum_split _ (·.2) pairs, List.map_map, List.map_map]
        exact add_neg_cancel_right _ _
    · rw [ite_eq_right most]
      have keys : committee.participantKeys bits = (signers committee bits).toArray := by
        simp [SyncCommittee.participantKeys, whole, signersEq]
      exact ⟨_, congrArg Except.ok keys, by simp, fun _ _ => rfl⟩

end LeanLh.Refines.Signatures
