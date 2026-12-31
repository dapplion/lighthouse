module

public import LeanLh.Refines.Attestations.Context
public import LeanLh.Refines.Selection.PtcRead
public import EthLib.Consensus.Proofs.PayloadTimeliness

/-!
# The indexed payload attestation

`get_indexed_payload_attestation_corr`: the members of the PTC whose bit is set, sorted. A validator can sit twice in the
committee, so the list can have a value twice.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs LeanLh.Spec LeanLh.Refines.Withdrawals
open types.state.beacon_state state_processing.common.get_payload_attesting_indices

variable {spec : types.core.chain_spec.ChainSpec} {config : Config}

namespace Attestations

/-- `sort_unstable` is the sort of the spec, also when a value repeats. -/
theorem sort_repeats_ok (s : Slice U64) :
    ∃ s', core.slice.Slice.sort_unstable core.cmp.OrdU64 s = ok s' ∧ s'.val.length = s.val.length ∧
      s'.val.map u64 = (s.val.map u64).mergeSort (· ≤ ·) := by
  obtain ⟨zs, run, perm, sorted⟩ := sort_eq s.val [] .nil
  rw [List.nil_append] at perm
  have small : zs.length ≤ Usize.max := by rw [perm.length_eq]; exact s.property
  refine ⟨.from zs small, ?_, by simp [perm.length_eq], ?_⟩
  · simp only [core.slice.Slice.sort_unstable, run, bind_ok, Model.slice, small, ↓reduceDIte]
  · have value : (Slice.from zs small).val = zs := by simp
    rw [value]
    have ordered : (zs.map u64).Pairwise (· ≤ ·) := by
      rw [List.pairwise_map]
      exact sorted.imp fun {a b} le => UInt64.le_iff_toNat_le.mpr le
    refine (eq_mergeSort_iff_pairwise.mpr ordered).trans ?_
    refine List.Perm.eq_of_pairwise (le := (· ≤ ·)) (fun a b _ _ ab ba => UInt64.le_antisymm ab ba) (mergeSort_sorted _) (mergeSort_sorted _) ?_
    exact (List.mergeSort_perm _ _).trans ((perm.map u64).trans (List.mergeSort_perm _ _).symm)

/-- One member with its bit. -/
def addMember (acc : List ValidatorIndex) (m : Usize × Bool) : List ValidatorIndex := if m.2 then acc ++ [index m.1] else acc

theorem addMember_fold (ms : List (Usize × Bool)) (acc : List ValidatorIndex) :
    ms.foldl addMember acc = acc ++ ms.filterMap fun m => if m.2 then some (index m.1) else none := by
  induction ms generalizing acc with
  | nil => simp
  | cons m ms ih =>
    obtain ⟨i, bit⟩ := m
    rw [List.foldl_cons, ih]
    cases bit <;> simp [addMember]

theorem cast_index (h64 : System.Platform.numBits = 64) (i : Usize) : u64 (UScalar.cast .U64 i) = index i := by
  apply UInt64.toNat_inj.mp
  rw [u64_toNat, index_toNat h64, Hashing.cast_u64_val h64]

/-- The loop over the members. -/
theorem members_loop (h64 : System.Platform.numBits = 64) (bits : ssz.bitfield.Bitfield ssz.bitfield.Fixed.U512) (members : List Usize)
    (same : bits.bits.length = members.length) (small : members.length ≤ 512)
    (iter : core.iter.adapters.enumerate.Enumerate (alloc.vec.into_iter.IntoIter Usize))
    (items : Yields (core.iter.traits.iterator.IteratorEnumerate (core.iter.traits.iterator.IteratorVecIntoIter Usize))
      (numbered 0 members) iter) :
    ∃ v, get_payload_attesting_indices_loop iter bits (alloc.vec.Vec.new U64) = ok v ∧ v.val.map u64 =
      (members.zip bits.bits).filterMap fun m => if m.2 then some (index m.1) else none := by
  unfold get_payload_attesting_indices_loop
  have pairs : (members.zip bits.bits).map Prod.fst = members := List.map_fst_zip (by omega)
  have pairs' : (members.zip bits.bits).map Prod.snd = bits.bits := List.map_snd_zip (by omega)
  have := loop_foldl (Rel := fun (left : List (Usize × Bool)) s (acc : List ValidatorIndex) =>
      ∃ n, Yields (core.iter.traits.iterator.IteratorEnumerate (core.iter.traits.iterator.IteratorVecIntoIter Usize))
        (numbered n (left.map Prod.fst)) s.1 ∧ bits.bits.drop n = left.map Prod.snd ∧ s.2.val.map u64 = acc ∧
        acc.length ≤ n ∧ n + left.length = members.length)
    (Fin := fun v acc => v.val.map u64 = acc) (f := addMember)
    (body := fun (iter1, attesting_indices1) => get_payload_attesting_indices_loop.body bits iter1 attesting_indices1)
    ?_ ?_ (members.zip bits.bits) (iter, alloc.vec.Vec.new U64) []
    ⟨0, by rw [pairs]; exact items, by rw [pairs']; rfl, by simp, Nat.le_refl _, by rw [List.length_zip]; omega⟩
  · obtain ⟨v, run, value⟩ := this
    exact ⟨v, run, by rw [value, addMember_fold, List.nil_append]⟩
  · rintro ⟨iter, attesting⟩ acc ⟨n, ⟨iter', next⟩, _, value, _⟩
    have next : core.iter.adapters.enumerate.IteratorEnumerate.next _ iter = ok (none, iter') := next
    exact ⟨attesting, by simp only [get_payload_attesting_indices_loop.body, next, lh], value⟩
  · rintro ⟨i, bit⟩ left ⟨iter, attesting⟩ acc ⟨n, ⟨iter', next, rest⟩, drops, value, short, long⟩
    have next : core.iter.adapters.enumerate.IteratorEnumerate.next _ iter = ok (some (usizeOf n, i), iter') := next
    rw [List.length_cons] at long
    have place : (usizeOf n).val = n := usizeOf_val (Nat.lt_of_le_of_lt (by omega : n ≤ 512) (by scalar_tac))
    have here : bits.bits[n]? = some bit := by
      have := congrArg (·[0]?) drops
      simpa using this
    have drops' : bits.bits.drop (n + 1) = left.map Prod.snd := by
      rw [← List.drop_drop, drops]; rfl
    have count : attesting.val.length = acc.length := by rw [← value, List.length_map]
    simp only [get_payload_attesting_indices_loop.body, next, lh, ssz.bitfield.Bitfield.get, place, here]
    cases bit with
    | false =>
      exact ⟨(iter', attesting), by simp only [Bool.false_eq_true, ↓reduceIte], n + 1, rest, drops', value, by simp [addMember]; omega, by omega⟩
    | true =>
      obtain ⟨attesting', push, added⟩ := vec_push_ok attesting (UScalar.cast .U64 i)
        (Nat.lt_of_le_of_lt (by omega : attesting.val.length ≤ 512) (by scalar_tac))
      refine ⟨(iter', attesting'), by simp only [↓reduceIte, lh, push], n + 1, rest, drops', ?_, by simp [addMember]; omega, by omega⟩
      rw [added]
      simp [addMember, value, cast_index h64]

/-- `get_payload_attesting_indices`: at most 512 values, in the order of the spec. -/
theorem get_payload_attesting_indices_corr (setting : Setting spec config) (v : View .gloas) (gloas : .glamsterdam ≤ Live.gloas.fork)
    (a : types.attestation.payload_attestation.PayloadAttestation) (sized : a.aggregation_bits.bits.length = 512) :
    ReadCorr (get_payload_attesting_indices v.state a spec) (getPtc config v.abs gloas (u64 a.data.slot))
      (fun indices committee => indices.val.length ≤ 512 ∧
        indices.val.map u64 = (ptcAttesters committee (payloadAttestation a).aggregationBits).mergeSort (· ≤ ·)) := by
  unfold get_payload_attesting_indices
  rcases get_ptc_corr setting v gloas a.data.slot with ⟨r, _, run, eth, p, rfl, rfl⟩ | ⟨r, e, run, eth, e', rfl⟩
  · rw [eth]
    have full : p.vec.val.length = 512 := p.len_eq
    obtain ⟨attesting, loop, members⟩ := members_loop setting.h64 a.aggregation_bits p.vec.val (by rw [sized, full]) (by omega)
      ⟨p.vec, 0#usize⟩ (enumerate_all_yields _ _ _ (into_iter_yields _ _ rfl) p.vec.property)
    have listed : attesting.val.map u64 = ptcAttesters (ptcOf p) (payloadAttestation a).aggregationBits := by
      have bits : (payloadAttestation a).aggregationBits.bits.toList = a.aggregation_bits.bits := by
        refine List.ext_getElem? fun i => ?_
        by_cases inside : i < 512
        · rw [Vector.getElem?_toList]
          refine (bitsOf_get a.aggregation_bits inside).trans ?_
          rw [List.getD_eq_getElem?_getD, List.getElem?_eq_getElem (by omega)]
          rfl
        · rw [List.getElem?_eq_none (by rw [Vector.length_toList]; exact Nat.le_of_not_lt inside), List.getElem?_eq_none (by omega)]
      have seats : (ptcOf p).toList = p.vec.val.map index := by simp [ptcOf, fixedVec]
      rw [members, ptcAttesters, bits, seats, List.zip_map_left, List.filterMap_map]
      rfl
    have few : attesting.val.length ≤ 512 := by
      have := length_ptcAttesters_le (ptcOf p) (payloadAttestation a).aggregationBits
      rw [← listed, List.length_map] at this
      exact this
    obtain ⟨sorted, sort, count, same⟩ := sort_repeats_ok attesting.slice
    simp only [run, lh, types.attestation.ptc.IntoIterator.into_iter, ssz_types.fixed_vector.IntoIterator.into_iter.U512,
      alloc.vec.IntoIteratorVec.into_iter, core.iter.traits.iterator.Iterator.enumerate.trait_default,
      core.iter.traits.iterator.Iterator.enumerate.default, alloc.vec.Vec.deref_mut]
    refine .inl ⟨.Ok ⟨sorted⟩, _, Committees.bind_eq rfl (Committees.bind_eq loop (Committees.bind_eq sort rfl)), rfl, ⟨sorted⟩, rfl,
      Nat.le_trans (Nat.le_of_eq count) few, by rw [← listed]; exact same⟩

  · rw [eth]
    simp only [run, lh]
    exact .stop ⟨_, rfl⟩

@[lh] theorem payload_data_clone (d : types.attestation.payload_attestation_data.PayloadAttestationData) :
    types.attestation.payload_attestation_data.PayloadAttestationData.Insts.CoreCloneClone.clone d = ok d := by
  simp only [types.attestation.payload_attestation_data.PayloadAttestationData.Insts.CoreCloneClone.clone, lh,
    alloy_primitives.bits.fixed.FixedBytes.Insts.CoreCloneClone.clone, core.clone.impls.CloneBool.clone]

/-- `get_indexed_payload_attestation`. -/
theorem get_indexed_payload_attestation_corr (setting : Setting spec config) (v : View .gloas) (gloas : .glamsterdam ≤ Live.gloas.fork)
    (a : types.attestation.payload_attestation.PayloadAttestation) (sized : a.aggregation_bits.bits.length = 512) :
    ReadCorr (get_indexed_payload_attestation v.state a spec)
      (getIndexedPayloadAttestation config v.abs gloas (payloadAttestation a)) (fun i i' => indexedPayloadAttestation i = i') := by
  have slot : (payloadAttestation a).data.slot = u64 a.data.slot := rfl
  unfold get_indexed_payload_attestation getIndexedPayloadAttestation
  rw [slot]
  rcases get_payload_attesting_indices_corr setting v gloas a sized with
    ⟨r, committee, run, eth, indices, rfl, few, same⟩ | ⟨r, e, run, eth, e', rfl⟩
  · simp only [run, eth, lh, ssz_types.variable_list.VariableList.new.U512, few, ↓reduceDIte]
    refine .both ⟨_, rfl, ?_⟩
    simp only [indexedPayloadAttestation, same]
    rfl
  · simp only [run, eth, lh]
    exact .stop ⟨_, rfl⟩

end Attestations

end LeanLh.Refines
