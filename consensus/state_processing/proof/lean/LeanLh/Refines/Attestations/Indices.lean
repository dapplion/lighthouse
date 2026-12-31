module

public import LeanLh.Refines.Attestations.Lists
public import LeanLh.Spec.AttestationCollect

/-!
# Attestations: the attesters of an attestation

The code walks over the committees that the committee bits name. A committee has the next aggregation bits, one for each
member, and one of them must be set. The attesters are the members with a set bit, in increasing order.
`Spec.walk` is this walk on lists.

The Electra form and the Gloas form of the code only differ in the type of the aggregation bits.
-/

@[expose] public section

namespace LeanLh.Refines.Attestations

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz
open lean_entry LeanLh.StateAbs LeanLh.Refines.Withdrawals LeanLh.Spec
open state_processing.common.get_attesting_indices types.attestation.beacon_committee

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-! ## The committees that the bits name -/

theorem mem_numbered {T : Type} {xs : List T} {p : Usize × T} (small : xs.length ≤ Usize.max) (h : p ∈ numbered 0 xs) :
    ∃ i, p.1.val = i ∧ xs[i]? = some p.2 := by
  simp only [numbered, List.mem_map, List.mem_zipIdx_iff_getElem?] at h
  obtain ⟨⟨x, i⟩, at_, rfl⟩ := h
  refine ⟨i, usizeOf_val ?_, at_⟩
  have := (List.getElem?_eq_some_iff.mp at_).1
  scalar_tac

theorem zipIdx_places : ∀ (L : List Bool) (k : Nat), (L.zipIdx k).filterMap (fun x => if x.1 then some x.2 else none) =
    (List.range' k L.length).filter fun j => L[j - k]?.getD false
  | [], _ => rfl
  | x :: xs, k => by
    rw [List.zipIdx_cons, List.filterMap_cons, List.length_cons, List.range'_succ, List.filter_cons, zipIdx_places xs (k + 1)]
    have rest : ((List.range' (k + 1) xs.length).filter fun j => xs[j - (k + 1)]?.getD false) =
        (List.range' (k + 1) xs.length).filter fun j => (x :: xs)[j - k]?.getD false := by
      apply List.filter_congr
      intro j hj
      rw [List.mem_range'_1] at hj
      rw [show j - k = (j - (k + 1)) + 1 by omega, List.getElem?_cons_succ]
    rw [rest]
    simp only [Nat.sub_self, List.getElem?_cons_zero, Option.getD_some]
    cases x <;> simp

theorem get_committee_indices_ok (h64 : System.Platform.numBits = 64) (bits : ssz.bitfield.Bitfield ssz.bitfield.Fixed.U64)
    (sized : bits.bits.length = 64) :
    ∃ v, attesting_indices_electra.get_committee_indices bits = ok v ∧
      v.val.map (·.val) = committeeIdx (⟨bitsOf bits 64⟩ : Bitvector 64) := by
  have max := Hashing.usize_max h64
  have items := enumerate_all_yields _ bits.bits _ (bits_yield (T := ssz.bitfield.Fixed.U64) bits.bits) (by omega)
  have picked := Operations.filter_map_yields _
    attesting_indices_electra.get_committee_indices.closure.Insts.CoreOpsFunctionFnMutTuplePairUsizeBoolOptionU64 ()
    (fun p => if p.2 then some (UScalar.cast .U64 p.1) else none)
    (by rintro ⟨i, _ | _⟩ <;> simp [attesting_indices_electra.get_committee_indices.closure.Insts.CoreOpsFunctionFnMutTuplePairUsizeBoolOptionU64.call_mut, lh])
    _ _ items
  obtain ⟨v, run, value⟩ := collect_vec_ok _ _ _ picked
    (le_trans (List.length_filterMap_le _ _) (by simp [numbered, sized]; omega))
  refine ⟨v, ?_, ?_⟩
  · simp only [attesting_indices_electra.get_committee_indices, ssz.bitfield.Bitfield.iter, Committees.enumerate_eq,
      core.iter.traits.iterator.Iterator.filter_map, lh]
    exact run
  · rw [value, numbered, List.filterMap_map, List.map_filterMap, committeeIdx]
    have low : ∀ i, i < 64 → i < 2 ^ 64 := fun i h => by omega
    rw [List.filterMap_congr (g := fun x : Bool × Nat => if x.1 then some x.2 else none), zipIdx_places, sized]
    · apply List.filter_congr
      intro j hj
      rw [List.mem_range'_1] at hj
      have inside : j < 64 := by omega
      have same := bitsOf_get bits inside
      simp only [Nat.sub_zero, List.getD_eq_getElem?_getD] at same ⊢
      rw [← Option.some.injEq, ← same]
      simp [inside]
    · rintro ⟨b, i⟩ h
      have inside := (List.getElem?_eq_some_iff.mp (List.mem_zipIdx_iff_getElem?.mp h)).1
      rw [sized] at inside
      cases b with
      | false => rfl
      | true =>
        simp only [Function.comp, ↓reduceIte, Option.map_some, Option.some.injEq]
        rw [Hashing.cast_u64_val h64, usizeOf_val (by rw [h64]; exact low i inside)]

/-! ## The members of one committee -/

/-- The read of the aggregation bits: past the last one no bit is set. -/
abbrev readBit {T : Type} (bits : ssz.bitfield.Bitfield T) (p : Nat) : Bool := bits.bits.getD p false

theorem u64_cast_index (h64 : System.Platform.numBits = 64) (i : Usize) : u64 (UScalar.cast .U64 i) = index i :=
  UInt64.toNat_inj.mp (by rw [index_toNat h64]; exact Hashing.cast_u64_val h64 i)

theorem u64_injective' : Function.Injective u64 := fun _ _ h => u64_injective h

/-- The members of a committee whose bit is set, as a set. -/
theorem committee_attesters_ok {T : Type} (h64 : System.Platform.numBits = 64) (behaviour : ssz.bitfield.BitfieldBehaviour T)
    (committee : Slice Usize) (offset : Usize) (bits : ssz.bitfield.Bitfield T) (sized : bits.bits.length ≤ Usize.max)
    (distinct : (committee.val.map index).Nodup) :
    ∃ set, core.iter.traits.iterator.Iterator.collect.default
        (core.iter.adapters.filter_map.FilterMap.Insts.CoreIterTraitsIteratorIterator
          (core.iter.traits.iterator.IteratorEnumerate (core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIterator Usize))
          (attesting_indices_electra.get_attesting_indices.closure.Insts.CoreOpsFunctionFnMutTuplePairUsizeUsizeOptionU64 behaviour))
        (std.collections.hash.set.HashSetTSGlobal.Insts.CoreIterTraitsCollectFromIterator core.cmp.EqU64
          U64.Insts.CoreHashHash std.hash.random.RandomState.Insts.CoreHashBuildHasherDefaultHasher
          std.hash.random.RandomState.Insts.CoreDefaultDefault)
        ⟨⟨⟨committee, 0⟩, 0#usize⟩, (offset, bits)⟩ = ok set ∧
      set.vals.map u64 = picks (readBit bits) offset.val (committee.val.map index) := by
  have items := enumerate_all_yields _ committee.val _ (Operations.slice_yields committee) committee.property
  have picked := Operations.filter_map_yields _
    (attesting_indices_electra.get_attesting_indices.closure.Insts.CoreOpsFunctionFnMutTuplePairUsizeUsizeOptionU64 behaviour)
    (offset, bits) (fun p => if readBit bits (offset.val + p.1.val) then some (UScalar.cast .U64 p.2) else none)
    (by
      rintro ⟨i, member⟩
      simp only [attesting_indices_electra.get_attesting_indices.closure.Insts.CoreOpsFunctionFnMutTuplePairUsizeUsizeOptionU64,
        attesting_indices_electra.get_attesting_indices.closure.Insts.CoreOpsFunctionFnMutTuplePairUsizeUsizeOptionU64.call_mut, lh]
      by_cases room : offset.val + i.val < 2 ^ System.Platform.numBits
      · simp only [room, ↓reduceIte, ssz.bitfield.Bitfield.get, usizeOf_val room, readBit, List.getD_eq_getElem?_getD]
        cases bits.bits[offset.val + i.val]? with
        | none => simp [core.result.Result.unwrap_or, lh]
        | some b => cases b <;> simp [core.result.Result.unwrap_or, lh]
      · have past : bits.bits.length ≤ offset.val + i.val := by
          have : Usize.max < 2 ^ System.Platform.numBits := by scalar_tac
          omega
        simp [room, readBit, List.getElem?_eq_none past])
    _ _ items
  have value : (List.filterMap (fun p : Usize × Usize =>
      if readBit bits (offset.val + p.1.val) then some (UScalar.cast .U64 p.2) else none) (numbered 0 committee.val)).map u64 =
      picks (readBit bits) offset.val (committee.val.map index) := by
    rw [picks_map, ← zipIdx_picks, numbered, List.filterMap_map, List.map_filterMap, List.map_filterMap]
    apply List.filterMap_congr
    rintro ⟨member, i⟩ h
    have inside := (List.getElem?_eq_some_iff.mp (List.mem_zipIdx_iff_getElem?.mp h)).1
    have small : i < 2 ^ System.Platform.numBits := by have := committee.property; scalar_tac
    simp only [Function.comp, usizeOf_val small]
    split <;> simp [u64_cast_index h64]
  have fresh : (List.filterMap (fun p : Usize × Usize =>
      if readBit bits (offset.val + p.1.val) then some (UScalar.cast .U64 p.2) else none) (numbered 0 committee.val)).Nodup := by
    refine List.Nodup.of_map u64 ?_
    rw [value]
    exact (picks_sublist _ _ _).nodup distinct
  refine ⟨⟨_⟩, ?_, value⟩
  simp only [core.iter.traits.iterator.Iterator.collect.default,
    std.collections.hash.set.HashSetTSGlobal.Insts.CoreIterTraitsCollectFromIterator.from_iter,
    core.iter.traits.collect.IntoIterator.Blanket.into_iter, bind_ok, collect_eq _ _ _ picked]
  rw [insertNew_eq u64_eq_ok _ [] (by simpa using fresh), bind_ok, List.nil_append]

/-! ## The walk over the committees -/

/-- The members of committee `i`, and nobody past the last committee. -/
def membersAt (committees : Slice BeaconCommittee) (i : Nat) : List ValidatorIndex :=
  ((committees.val[i]?).map fun c => c.committee.val.map index).getD []

theorem set_yields {T A : Type} (xs : List T) :
    Yields (std.collections.hash.set.IntoIter.Insts.CoreIterTraitsIteratorIterator T A) xs ⟨xs⟩ := by
  induction xs with
  | nil => exact ⟨⟨[]⟩, rfl⟩
  | cons x xs ih => exact ⟨⟨xs⟩, rfl, ih⟩

section Walk

variable {T : Type} {behaviour : ssz.bitfield.BitfieldBehaviour T} {committees : Slice BeaconCommittee}
  {bits : ssz.bitfield.Bitfield T} {count : U64} {iter iter' : alloc.vec.into_iter.IntoIter U64} {i : U64}
  {acc : alloc.vec.Vec U64} {offset : Usize} {sum : U64}

/-- The code stops the walk with an error. -/
def Stops (r : Result (ControlFlow ((alloc.vec.into_iter.IntoIter U64) × (alloc.vec.Vec U64) × Usize × U64)
    ((alloc.vec.Vec U64) × U64 × (Option (core.result.Result (alloc.vec.Vec U64) types.state.beacon_state.BeaconStateError))))) :
    Prop := ∃ acc sum e, r = ok (.done (acc, sum, some (.Err e)))

theorem indices_body_missing (h64 : System.Platform.numBits = 64)
    (next : alloc.vec.into_iter.IteratorIntoIter.next iter = ok (some i, iter')) (found : committees.val[i.val]? = none) :
    Stops (attesting_indices_electra.get_attesting_indices_loop.body behaviour committees bits count iter acc offset sum) := by
  have read : committees[UScalar.cast .Usize i]? = none := by
    simpa only [Slice.getElem?_Usize_eq, Hashing.cast_usize_val h64] using found
  exact ⟨acc, sum, .NoCommitteeFound i, by
    simp only [attesting_indices_electra.get_attesting_indices_loop.body, next, lh, core.slice.Slice.get,
      core.slice.index.Usize.get, read, core.option.Option.ok_or]⟩

theorem indices_body_some (h64 : System.Platform.numBits = 64) (sized : bits.bits.length ≤ Usize.max)
    (all : count.val = committees.val.length) {committee : BeaconCommittee}
    (next : alloc.vec.into_iter.IteratorIntoIter.next iter = ok (some i, iter')) (found : committees.val[i.val]? = some committee)
    (distinct : (committee.committee.val.map index).Nodup) (at_ : sum.val = offset.val) (short : acc.val.length ≤ offset.val) :
    (2 ^ 64 ≤ offset.val + committee.committee.val.length ∨
        picks (readBit bits) offset.val (committee.committee.val.map index) = []) ∧
      Stops (attesting_indices_electra.get_attesting_indices_loop.body behaviour committees bits count iter acc offset sum) ∨
    ∃ (acc' : alloc.vec.Vec U64) (offset' : Usize) (sum' : U64),
      attesting_indices_electra.get_attesting_indices_loop.body behaviour committees bits count iter acc offset sum =
        ok (.cont (iter', acc', offset', sum')) ∧
      picks (readBit bits) offset.val (committee.committee.val.map index) ≠ [] ∧
      offset'.val = offset.val + committee.committee.val.length ∧ sum'.val = offset'.val ∧
      acc'.val.length ≤ offset'.val ∧
      acc'.val.map u64 = acc.val.map u64 ++ picks (readBit bits) offset.val (committee.committee.val.map index) := by
  have max := Hashing.usize_max h64
  have read : committees[UScalar.cast .Usize i]? = some committee := by
    simpa only [Slice.getElem?_Usize_eq, Hashing.cast_usize_val h64] using found
  have inside : ¬ i ≥ count := by
    have := (List.getElem?_eq_some_iff.mp found).1
    show ¬ count.val ≤ i.val
    omega
  have len : (u64 (UScalar.cast .U64 committee.committee.len)).toNat = committee.committee.val.length := by
    show (UScalar.cast .U64 committee.committee.len).val = _
    rw [Hashing.cast_u64_val h64]
    simp
  obtain ⟨set, collected, members⟩ := committee_attesters_ok h64 behaviour committee.committee offset bits sized distinct
  have few : (picks (readBit bits) offset.val (committee.committee.val.map index)).length ≤ committee.committee.val.length := by
    simpa using picks_length_le (readBit bits) offset.val (committee.committee.val.map index)
  have few' : set.vals.length ≤ committee.committee.val.length := by rw [← members] at few; simpa using few
  simp only [attesting_indices_electra.get_attesting_indices_loop.body, next, lh, core.slice.Slice.get,
    core.slice.index.Usize.get, read, core.option.Option.ok_or, inside, ↓reduceIte, core.slice.Slice.iter,
    Committees.enumerate_eq, core.iter.traits.iterator.Iterator.filter_map, collected,
    std.collections.hash.set.HashSet.is_empty, safe_arith.SafeArith.safe_add_assign]
  by_cases room : offset.val + committee.committee.val.length < 2 ^ 64
  · have room' : (u64 sum).toNat + (u64 (UScalar.cast .U64 committee.committee.len)).toNat < 2 ^ 64 := by
      rw [len]; show sum.val + _ < _; omega
    simp only [addChecked_of_lt room', checked_ok, lh]
    by_cases nobody : picks (readBit bits) offset.val (committee.committee.val.map index) = []
    · refine .inl ⟨.inr nobody, ?_⟩
      have empty : set.vals.isEmpty = true := by
        rw [nobody, List.map_eq_nil_iff] at members; simp [members]
      simp only [empty, ↓reduceIte]
      exact ⟨_, _, _, rfl⟩
    · have some_ : set.vals.isEmpty = false := by
        cases h : set.vals with
        | nil => rw [h] at members; exact absurd members.symm nobody
        | cons => rfl
      have fits : (acc.val ++ set.vals).length ≤ Usize.max := by rw [List.length_append]; omega
      have room'' : offset.val + committee.committee.len.val < 2 ^ System.Platform.numBits := by
        rw [h64]; simpa using room
      simp only [some_, Bool.false_eq_true, ↓reduceIte, alloc.vec.Vec.Insts.CoreIterTraitsCollectExtend.extend,
        std.collections.hash.set.HashSet.Insts.CoreIterTraitsCollectIntoIteratorTIntoIter.into_iter, lh,
        collect_eq _ _ _ (set_yields set.vals), fits, ↓reduceDIte, room'']
      refine .inr ⟨_, _, _, rfl, nobody, ?_, ?_, ?_, ?_⟩
      · rw [usizeOf_val room'']; simp
      · rw [usizeOf_val room'']
        show (u64 (toU64 (u64 sum + u64 (UScalar.cast .U64 committee.committee.len)))).toNat = _
        rw [u64_toU64, UInt64.toNat_add, len, Nat.mod_eq_of_lt (by show sum.val + _ < _; omega)]
        show sum.val + _ = _
        simp [at_]
      · rw [usizeOf_val room'']
        rw [show (alloc.vec.Vec.from (acc.val ++ set.vals) fits).val = acc.val ++ set.vals by simp, List.length_append,
          show committee.committee.len.val = committee.committee.val.length by simp]
        omega
      · simp [members]
  · refine .inl ⟨.inl (by omega), ?_⟩
    have over : ¬ (u64 sum).toNat + (u64 (UScalar.cast .U64 committee.committee.len)).toNat < 2 ^ 64 := by
      rw [len]; show ¬ sum.val + _ < _; omega
    have failed : addChecked (u64 sum) (u64 (UScalar.cast .U64 committee.committee.len)) = .error .overflow := by
      rw [addChecked, ite_eq_right over]
    simp only [failed, checked, lh]
    exact ⟨_, _, _, rfl⟩

/-- The loop of `get_attesting_indices`. It stops with an error when a committee does not exist, has no attester, or when
the sizes do not fit 64 bits. -/
theorem get_attesting_indices_loop_ok (h64 : System.Platform.numBits = 64) (sized : bits.bits.length ≤ Usize.max)
    (all : count.val = committees.val.length) (distinct : ∀ i, (membersAt committees i).Nodup) (rest : List U64)
    (left : iter.val = rest) (at_ : sum.val = offset.val) (short : acc.val.length ≤ offset.val) :
    ∃ acc' sum' out, attesting_indices_electra.get_attesting_indices_loop behaviour iter committees bits acc offset count sum =
        ok (acc', sum', out) ∧
      ((out = none ∧ (∀ i ∈ rest, i.val < committees.val.length) ∧
          ∃ l, walk (readBit bits) (membersAt committees) (rest.map (·.val)) offset.val = some (l, sum'.val) ∧
            acc'.val.map u64 = acc.val.map u64 ++ l) ∨
        ∃ e, out = some (.Err e) ∧ ((∃ i ∈ rest, committees.val.length ≤ i.val) ∨
          ∀ l T, walk (readBit bits) (membersAt committees) (rest.map (·.val)) offset.val = some (l, T) → 2 ^ 64 ≤ T)) := by
  unfold attesting_indices_electra.get_attesting_indices_loop
  induction rest generalizing iter acc offset sum with
  | nil =>
    refine ⟨acc, sum, none, ?_, .inl ⟨rfl, by simp, [], by simp [walk, at_], by simp⟩⟩
    rw [loop.eq_1]
    simp only [attesting_indices_electra.get_attesting_indices_loop.body, into_iter_none left, lh]
  | cons i rest ih =>
    obtain ⟨iter', next, left'⟩ := into_iter_some left
    rw [loop.eq_1]
    cases found : committees.val[i.val]? with
    | none =>
      obtain ⟨acc', sum', e, run⟩ := indices_body_missing (behaviour := behaviour) (bits := bits) (count := count)
        (acc := acc) (offset := offset) (sum := sum) h64 next found
      exact ⟨acc', sum', _, by simp only [run, bind_ok], .inr ⟨e, rfl, .inl ⟨i, List.mem_cons_self,
        List.getElem?_eq_none_iff.mp found⟩⟩⟩
    | some committee =>
      have inside : i.val < committees.val.length := (List.getElem?_eq_some_iff.mp found).1
      have members : membersAt committees i.val = committee.committee.val.map index := by simp [membersAt, found]
      rcases indices_body_some (behaviour := behaviour) h64 sized all next found (by rw [← members]; exact distinct _) at_ short with
        ⟨why, acc', sum', e, run⟩ | ⟨acc', offset', sum', run, somebody, at', sum_at, short', value⟩
      · refine ⟨acc', sum', _, by simp only [run, bind_ok], .inr ⟨e, rfl, .inr fun l T h => ?_⟩⟩
        rw [List.map_cons, walk, members] at h
        rcases why with big | nobody
        · split at h
          · cases h
          · obtain ⟨r, hr, hrl⟩ := Option.map_eq_some_iff.mp h
            have := walk_le _ _ _ _ r.1 r.2 hr
            simp only [Prod.mk.injEq, List.length_map] at hrl this
            omega
        · rw [ite_eq_left nobody] at h
          cases h
      · obtain ⟨acc'', sum'', out, run', cases_⟩ := ih left' sum_at short'
        refine ⟨acc'', sum'', out, by simp only [run, bind_ok]; exact run', ?_⟩
        have step : ∀ l T, walk (readBit bits) (membersAt committees) ((i :: rest).map (·.val)) offset.val = some (l, T) ↔
            ∃ l', walk (readBit bits) (membersAt committees) (rest.map (·.val)) offset'.val = some (l', T) ∧
              l = picks (readBit bits) offset.val (committee.committee.val.map index) ++ l' := by
          intro l T
          rw [List.map_cons, walk, members, ite_eq_right somebody, List.length_map, ← at', Option.map_eq_some_iff]
          constructor
          · rintro ⟨⟨l', T'⟩, h, h'⟩
            simp only [Prod.mk.injEq] at h'
            exact ⟨l', by rw [h, h'.2], h'.1.symm⟩
          · rintro ⟨l', h, rfl⟩
            exact ⟨_, h, rfl⟩
        rcases cases_ with ⟨rfl, inside', l, walked, value'⟩ | ⟨e, rfl, why⟩
        · refine .inl ⟨rfl, ?_, _, (step _ _).mpr ⟨l, walked, rfl⟩, ?_⟩
          · rintro j hj
            rcases List.mem_cons.mp hj with rfl | hj
            · exact inside
            · exact inside' j hj
          · rw [value', value, List.append_assoc]
        · refine .inr ⟨e, rfl, ?_⟩
          rcases why with ⟨j, hj, far⟩ | big
          · exact .inl ⟨j, List.mem_cons_of_mem _ hj, far⟩
          · refine .inr fun l T h => ?_
            obtain ⟨l', h', -⟩ := (step l T).mp h
            exact big l' T h'

end Walk

/-- `get_attesting_indices`: the code gives the attesters of the walk, when the walk uses all the bits.
Both the Electra and the Gloas form call it. -/
theorem get_attesting_indices_ok {T : Type} (h64 : System.Platform.numBits = 64) (behaviour : ssz.bitfield.BitfieldBehaviour T)
    (committees : Slice BeaconCommittee) (bits : ssz.bitfield.Bitfield T)
    (committee_bits : ssz.bitfield.Bitfield ssz.bitfield.Fixed.U64) (sized : bits.bits.length ≤ Usize.max)
    (sized' : committee_bits.bits.length = 64)
    (distinct : ((committeeIdx (⟨bitsOf committee_bits 64⟩ : Bitvector 64)).flatMap (membersAt committees)).Nodup)
    (each : ∀ i, (membersAt committees i).Nodup) :
    (∃ xs l, attesting_indices_electra.get_attesting_indices behaviour committees bits committee_bits = ok (.Ok xs) ∧
      (∀ i ∈ committeeIdx (⟨bitsOf committee_bits 64⟩ : Bitvector 64), i < committees.val.length) ∧
      walk (readBit bits) (membersAt committees) (committeeIdx (⟨bitsOf committee_bits 64⟩ : Bitvector 64)) 0 =
        some (l, bits.bits.length) ∧ xs.val.map u64 = sortedSet l) ∨
    ∃ e, attesting_indices_electra.get_attesting_indices behaviour committees bits committee_bits = ok (.Err e) ∧
      ¬ ((∀ i ∈ committeeIdx (⟨bitsOf committee_bits 64⟩ : Bitvector 64), i < committees.val.length) ∧
        ∃ l, walk (readBit bits) (membersAt committees) (committeeIdx (⟨bitsOf committee_bits 64⟩ : Bitvector 64)) 0 =
          some (l, bits.bits.length)) := by
  have max := Hashing.usize_max h64
  obtain ⟨named, run, places⟩ := get_committee_indices_ok h64 committee_bits sized'
  obtain ⟨it, into, left⟩ : ∃ it : alloc.vec.into_iter.IntoIter U64, alloc.vec.IntoIteratorVec.into_iter named = ok it ∧
    it.val = named.val := ⟨named, rfl, rfl⟩
  have count : (UScalar.cast .U64 committees.len : U64).val = committees.val.length := by
    rw [Hashing.cast_u64_val h64]; simp
  obtain ⟨acc, sum, out, loop_, cases_⟩ := get_attesting_indices_loop_ok (behaviour := behaviour) (bits := bits)
    (acc := .new U64) (offset := 0#usize) (sum := 0#u64) (iter := it) h64 sized count each named.val left rfl (by simp)
  have there : ∀ {p : Nat → Prop}, (∀ i ∈ named.val, p i.val) ↔ ∀ i ∈ committeeIdx (⟨bitsOf committee_bits 64⟩ : Bitvector 64), p i := by
    intro p; rw [← places]; simp
  have zero : (0#usize : Usize).val = 0 := rfl
  rw [places, zero] at cases_
  have bitLen : (Model.bitLen bits).val = bits.bits.length := by
    simp only [Model.bitLen, UScalar.ofNatCore_val_eq, h64]
    exact Nat.mod_eq_of_lt (by omega)
  simp only [attesting_indices_electra.get_attesting_indices, run, lift, bind_ok, into, loop_, uncurry_apply_pair]
  rcases cases_ with ⟨rfl, inside, l, walked, value⟩ | ⟨e, rfl, why⟩
  · have value : acc.val.map u64 = l := by simpa using value
    have fresh : acc.val.Nodup := by
      refine List.Nodup.of_map u64 ?_
      rw [value]
      exact (walk_sublist _ _ _ _ l _ walked).nodup distinct
    have eq : (UScalar.cast .Usize sum != Model.bitLen bits) = decide (sum.val ≠ bits.bits.length) := by
      have iff : UScalar.cast .Usize sum = Model.bitLen bits ↔ sum.val = bits.bits.length := by
        rw [← bitLen, ← Hashing.cast_usize_val h64 sum]
        exact ⟨congrArg _, UScalar.eq_of_val_eq⟩
      by_cases h : sum.val = bits.bits.length
      · simp [iff.mpr h, h]
      · simp [mt iff.mp h, h]
    simp only [ssz.bitfield.Bitfield.len, lh, eq]
    by_cases whole : sum.val = bits.bits.length
    · obtain ⟨sorted, sort, -, same⟩ := sort_unstable_ok acc.slice fresh
      refine .inl ⟨⟨sorted⟩, l, ?_, there.mp inside, by rw [walked, whole], ?_⟩
      · simp only [whole, ne_eq, not_true_eq_false, decide_false, Bool.false_eq_true, ↓reduceIte, alloc.vec.Vec.deref_mut]
        exact Committees.bind_eq sort rfl
      · rw [← value]; exact same
    · refine .inr ⟨.InvalidBitfield, by simp only [whole, ne_eq, not_false_eq_true, decide_true, ↓reduceIte], ?_⟩
      rintro ⟨-, l', walked'⟩
      rw [walked] at walked'
      injection walked' with walked'
      injection walked' with _ h
      exact whole h
  · refine .inr ⟨e, rfl, ?_⟩
    rintro ⟨inside, l, walked⟩
    rcases why with ⟨i, hi, far⟩ | big
    · exact absurd (there.mpr inside i hi) (by omega)
    · have := big l _ walked; omega

end LeanLh.Refines.Attestations
