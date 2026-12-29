module

public import LeanLh.Refines.Attestations.Indices
public import LeanLh.Refines.Committees.StateCaches

/-!
# Attestations: the committees of the slot of a vote

The committees that the code reads from its cache are those of the spec, and no validator is in two of them.
The walk of the code over them then gives what the spec reads: `attestationCommitteesSize`, which each attestation must
pass, and the set of the attesters.
-/

@[expose] public section

namespace LeanLh.Refines.Attestations

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz
open lean_entry LeanLh.StateAbs LeanLh.Spec
open types.attestation.beacon_committee

variable {fork : Base.Fork} {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-! ## The walk on lists -/

/-- The walk reads only the bits before the place where it ends. -/
theorem walk_read_congr {α : Type} {rd rd' : Nat → Bool} {comm : Nat → List α} :
    ∀ (idx : List Nat) (offset : Nat) (l : List α) (T : Nat), walk rd comm idx offset = some (l, T) →
      (∀ p, p < T → rd p = rd' p) → walk rd' comm idx offset = some (l, T)
  | [], _, _, _, h, _ => h
  | ci :: rest, offset, l, T, h, same => by
    unfold walk at h ⊢
    split at h
    · cases h
    · rename_i somebody
      obtain ⟨r, walked, value⟩ := Option.map_eq_some_iff.mp h
      injection value with first second
      subst second
      have far := walk_le _ _ rest _ r.1 r.2 walked
      have members : picks rd' offset (comm ci) = picks rd offset (comm ci) :=
        picks_congr _ _ _ _ fun j low => (same _ (by omega)).symm
      rw [members, ite_eq_right somebody, walk_read_congr rest _ r.1 r.2 walked same]
      exact congrArg some (Prod.ext first rfl)

/-- The walk that uses all the bits is the check of the spec, and it gives the attesters of the spec. -/
theorem walk_checked (slot : UInt64) (bits : Array Bool) (count : UInt64) (active : Array ValidatorIndex)
    (positions : Array UInt64) (comm : Nat → List ValidatorIndex)
    (each : ∀ i, i < count.toNat → beaconCommitteeOf Preset.mainnet slot i.toUInt64 count active positions = .ok (comm i).toArray)
    (idx : List Nat) (small : ∀ i ∈ idx, i < 2 ^ 64) :
    (attestationCommitteesSizeOf Preset.mainnet slot bits count count active positions (idx.map Nat.toUInt64) 0 = .ok bits.size ↔
      (∀ i ∈ idx, i < count.toNat) ∧ ∃ l, walk (fun p => bits.getD p false) comm idx 0 = some (l, bits.size)) ∧
    ∀ l, (∀ i ∈ idx, i < count.toNat) → walk (fun p => bits.getD p false) comm idx 0 = some (l, bits.size) →
      committeesAttestersOf Preset.mainnet slot bits count active positions (idx.map Nat.toUInt64) 0 = .ok l := by
  have read : ∀ p, p < bits.size → silverRead bits p = bits.getD p false := push_read bits
  have forward : ∀ l, (∀ i ∈ idx, i < count.toNat) → walk (fun p => bits.getD p false) comm idx 0 = some (l, bits.size) →
      attestationCommitteesSizeOf Preset.mainnet slot bits count count active positions (idx.map Nat.toUInt64) 0 = .ok bits.size ∧
        committeesAttestersOf Preset.mainnet slot bits count active positions (idx.map Nat.toUInt64) 0 = .ok l := fun l inside walked =>
    walk_sizeOf slot bits count count active positions comm each idx 0 l bits.size inside
      (walk_read_congr idx 0 l bits.size walked fun p low => (read p low).symm) (Nat.le_refl _)
  refine ⟨⟨fun checked => ?_, fun ⟨inside, l, walked⟩ => (forward l inside walked).1⟩, fun l inside walked => (forward l inside walked).2⟩
  have inside : ∀ i ∈ idx, i < count.toNat := by
    intro i named
    by_contra far
    exact sizeOf_big slot bits count count active positions idx 0 _ ⟨i, named, by omega⟩ small checked
  obtain ⟨l, walked, -⟩ := sizeOf_walk slot bits count count active positions comm each idx 0 bits.size inside checked
  exact ⟨inside, l, walk_read_congr idx 0 l bits.size walked read⟩

/-! ## The committees of a slot -/

/-- `committees` are the committees of `slot` in the spec, all from one shuffle, and they share no validator. -/
structure CommitteesOf (t : BeaconState Preset.mainnet fork) (slot : Consensus.Slot) (committees : Slice BeaconCommittee) : Prop where
  shuffle : ∃ active positions,
    attesterShuffle t (computeEpochAtSlot Preset.mainnet slot) = .ok (active, positions) ∧
    ∀ i, i < (getCommitteeCountPerSlot t (computeEpochAtSlot Preset.mainnet slot)).toNat →
      beaconCommitteeOf Preset.mainnet slot i.toUInt64
        (getCommitteeCountPerSlot t (computeEpochAtSlot Preset.mainnet slot)) active positions =
        .ok (membersAt committees i).toArray
  count : committees.val.length = (getCommitteeCountPerSlot t (computeEpochAtSlot Preset.mainnet slot)).toNat
  distinct : ∀ idx : List Nat, idx.Pairwise (· < ·) → (idx.flatMap (membersAt committees)).Nodup

theorem CommitteesOf.each {t : BeaconState Preset.mainnet fork} {slot : Consensus.Slot} {committees : Slice BeaconCommittee}
    (h : CommitteesOf t slot committees) (i : Nat) : (membersAt committees i).Nodup := by
  simpa using h.distinct [i] (by simp)

theorem posComm_lt {n c j i x : Nat} (inside : i < c) (low : j < 32) (h : x ∈ posComm n c j i) : x < n := by
  simp only [posComm, List.mem_range'_1] at h
  have := startOf_le n c j (i + 1) (by omega) low (by omega)
  omega

/-- The cut of the spec, as a list of shuffled positions. -/
theorem cutAt_eq (active : Array ValidatorIndex) (positions : Array UInt64) (c j i : Nat) :
    Committees.cutAt active positions (j * c + i) (c * 32) =
      ((posComm active.size c j i).map (memberAt active positions)).toArray := by
  simp only [Committees.cutAt, posComm, startOf, List.range'_eq_map_range, List.map_map, Nat.add_assoc]
  rfl

theorem committeesOf_intro {t : BeaconState Preset.mainnet fork} {slot : Consensus.Slot} {committees : Slice BeaconCommittee}
    {active : Array ValidatorIndex} {positions : Array UInt64}
    (shuffle : attesterShuffle t (computeEpochAtSlot Preset.mainnet slot) = .ok (active, positions))
    (count : committees.val.length = (getCommitteeCountPerSlot t (computeEpochAtSlot Preset.mainnet slot)).toNat)
    (most : (getCommitteeCountPerSlot t (computeEpochAtSlot Preset.mainnet slot)).toNat ≤ 64)
    (each : ∀ i, i < committees.val.length → getBeaconCommittee t slot i.toUInt64 = .ok (membersAt committees i).toArray) :
    CommitteesOf t slot committees := by
  obtain ⟨whole, few, -⟩ := Committees.attesterShuffle_sizes shuffle
  have low : slot.toNat % 32 < 32 := Nat.mod_lt _ (by decide)
  have cut : ∀ i, i < committees.val.length → beaconCommitteeOf Preset.mainnet slot i.toUInt64
      (getCommitteeCountPerSlot t (computeEpochAtSlot Preset.mainnet slot)) active positions = .ok (membersAt committees i).toArray := by
    intro i inside
    rw [← getBeaconCommittee_of_shuffle shuffle, each i inside]
  have value : ∀ i, i < committees.val.length → membersAt committees i =
      (posComm active.size committees.val.length (slot.toNat % 32) i).map (memberAt active positions) := by
    intro i inside
    have small : (i.toUInt64).toNat = i := by
      rw [Nat.toUInt64_eq, UInt64.toNat_ofNat', Nat.mod_eq_of_lt (by omega)]
    have made := Committees.beaconCommitteeOf_eq (slot := slot) (positions := positions) (i := i.toUInt64)
      (perSlot := getCommitteeCountPerSlot t (computeEpochAtSlot Preset.mainnet slot)) (by rw [small, ← count]; exact inside) most few
    have place : slot.toNat % 32 * (getCommitteeCountPerSlot t (computeEpochAtSlot Preset.mainnet slot)).toNat +
        (i.toUInt64).toNat = slot.toNat % 32 * committees.val.length + i := by rw [small, count]
    have same := ((cut i inside).symm.trans made).trans (congrArg Except.ok ((congrArg₂ (Committees.cutAt active positions)
      place (congrArg (· * 32) count.symm)).trans (cutAt_eq active positions _ _ _)))
    exact congrArg Array.toList (Except.ok.inj same)
  have named : ∀ idx : List Nat, idx.flatMap (membersAt committees) =
      ((idx.filter (· < committees.val.length)).flatMap (posComm active.size committees.val.length (slot.toNat % 32))).map
        (memberAt active positions) := by
    intro idx
    induction idx with
    | nil => rfl
    | cons i idx ih =>
      by_cases inside : i < committees.val.length
      · rw [List.flatMap_cons, ih, value i inside, List.filter_cons_of_pos (by simpa using inside), List.flatMap_cons,
          List.map_append]
      · have nobody : membersAt committees i = [] := by simp [membersAt, List.getElem?_eq_none (Nat.not_lt.mp inside)]
        rw [List.flatMap_cons, ih, nobody, List.nil_append, List.filter_cons_of_neg (by simpa using inside)]
  refine ⟨⟨active, positions, shuffle, fun i inside => cut i (by omega)⟩, count, fun idx sorted => ?_⟩
  · have places := posComm_pairwise active.size committees.val.length (slot.toNat % 32) _ (sorted.filter (· < committees.val.length))
    have inside : ∀ x ∈ (idx.filter (· < committees.val.length)).flatMap
        (posComm active.size committees.val.length (slot.toNat % 32)), x < active.toList.length := by
      intro x h
      obtain ⟨i, named, h⟩ := List.mem_flatMap.mp h
      simpa using posComm_lt (of_decide_eq_true (List.mem_filter.mp named).2) low h
    rw [named]
    exact List.Nodup.map_on (fun x hx y hy h => memberAt_inj t _ active.toList positions (by simpa using shuffle) x y (inside x hx)
      (inside y hy) (by simpa using h)) (places.imp fun h => Nat.ne_of_lt h)

theorem committees_of_slot_ok (setting : Setting spec config) (v : View f) (caches : CachesOk v)
    (slot : types.core.slot_epoch.Slot) (previous : CommitteesBuilt v .Previous) (current : CommitteesBuilt v .Current)
    (near : computeEpochAtSlot Preset.mainnet (u64 slot) = getPreviousEpoch v.abs ∨
      computeEpochAtSlot Preset.mainnet (u64 slot) = getCurrentEpoch v.abs) :
    ∃ committees, types.state.beacon_state.BeaconState.get_beacon_committees_at_slot v.state slot = ok (.Ok committees) ∧
      CommitteesOf v.abs (u64 slot) committees.deref := by
  have built := built_of_attestable previous current near
  have recent : RecentEpoch v.abs (computeEpochAtSlot Preset.mainnet (u64 slot)) := by
    rcases near with h | h <;> rw [h]
    · exact recent_epochOf v.abs .Previous
    · exact recent_epochOf v.abs .Current
  obtain ⟨committees, run, count, each⟩ := get_beacon_committees_at_slot_ok setting v caches slot recent built
  have least := UInt64.le_iff_toNat_le.mp (one_le_getCommitteeCountPerSlot v.abs (computeEpochAtSlot Preset.mainnet (u64 slot)))
  have most : (getCommitteeCountPerSlot v.abs (computeEpochAtSlot Preset.mainnet (u64 slot))).toNat ≤ 64 := by
    have limit : (Preset.mainnet.MAX_COMMITTEES_PER_SLOT : UInt64).toNat = 64 := rfl
    simp only [getCommitteeCountPerSlot, committeeCountOf, Committees.toNat_max, Committees.toNat_min, limit, UInt64.toNat_one]
    omega
  have same : committees.deref.val = committees.val := by simp
  have each' : ∀ i, i < committees.deref.val.length →
      getBeaconCommittee v.abs (u64 slot) i.toUInt64 = .ok (membersAt committees.deref i).toArray := by
    intro i inside
    rw [same] at inside
    obtain ⟨-, place, read⟩ := each i _ (List.getElem?_eq_getElem inside)
    have number : u64 committees.val[i].index = i.toUInt64 := by
      apply UInt64.toNat_inj.mp
      rw [Nat.toUInt64_eq, UInt64.toNat_ofNat', Nat.mod_eq_of_lt (by omega)]
      exact place
    rw [number] at read
    rw [read]
    simp [membersAt, List.getElem?_eq_getElem inside]
  obtain ⟨active, positions, shuffle⟩ : ∃ active positions,
      attesterShuffle v.abs (computeEpochAtSlot Preset.mainnet (u64 slot)) = .ok (active, positions) := by
    have first := each' 0 (by rw [same, count]; exact least)
    rw [getBeaconCommittee, bind_ok_iff] at first
    obtain ⟨⟨active, positions⟩, shuffle, -⟩ := first
    exact ⟨active, positions, shuffle⟩
  exact ⟨committees, run, committeesOf_intro shuffle (by rw [same, count]) most each'⟩

end LeanLh.Refines.Attestations
