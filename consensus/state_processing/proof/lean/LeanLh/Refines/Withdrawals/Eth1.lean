module

public import LeanLh.Refines.Withdrawals.BalanceAfter
public import LeanLh.Refines.Block
public import LeanLh.Refines.Hashing
public import EthLib.Consensus.Transition.Block

/-!
# The vote on the deposit contract

`process_eth1_data` counts the votes before it adds the new one, and the spec adds the new one first.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz
open LeanLh.StateAbs lean_entry
open Withdrawals

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

namespace Withdrawals

theorem of_spec {T : Type} {x : Result T} {p : T → Prop} (h : Std.WP.spec x p) : ∃ y, x = ok y ∧ p y := by
  cases x with
  | ret y => exact ⟨y, rfl, (Std.WP.spec_ok y).mp h⟩
  | vis e k => exact ((Std.WP.spec_vis e k).mp h).elim
  | div => exact (Std.WP.spec_div.mp h).elim

/-- `count` gives the number of the items. -/
theorem count_yields {I T : Type} (inst : core.iter.traits.iterator.Iterator I T) (xs : List T) (it : I)
    (h : Yields inst xs it) (n : Usize) (small : n.val + xs.length < 2 ^ System.Platform.numBits) :
    ∃ m, Model.count inst.next it n = ok m ∧ m.val = n.val + xs.length := by
  induction xs generalizing it n with
  | nil =>
    obtain ⟨it', next⟩ := h
    exact ⟨n, by rw [Model.count, next]; simp only [lh], rfl⟩
  | cons x xs ih =>
    obtain ⟨it', next, rest⟩ := h
    have more : n.val + xs.length + 1 < 2 ^ System.Platform.numBits := by simpa [Nat.add_assoc] using small
    obtain ⟨n', added, is⟩ : ∃ n', n + 1#usize = ok n' ∧ n'.val = n.val + 1 := by
      have spec := Usize.add_bv_spec (x := n) (y := 1#usize)
        (by have := (lt_iff_le_usize_max (n.val + 1)).mp (by omega); simpa using this)
      obtain ⟨n', added, is, _⟩ := of_spec spec
      exact ⟨n', added, by rw [is]; simp⟩
    obtain ⟨m, run, same⟩ := ih it' rest n' (by omega)
    refine ⟨m, ?_, by rw [same, is, List.length_cons]; omega⟩
    rw [Model.count, next]
    simp only [lh, added]
    exact run

theorem votes_yield {T U : Type} (xs : List T) :
    Yields (milhouse.interface_iter.InterfaceIter.Insts.CoreIterTraitsIteratorIterator T U) xs ⟨xs⟩ := by
  induction xs with
  | nil => exact ⟨⟨[]⟩, rfl⟩
  | cons x xs ih => exact ⟨⟨xs⟩, rfl, ih⟩

theorem eth1Data_injective : Function.Injective eth1Data := by
  intro a b same
  obtain ⟨_, _, _⟩ := a
  obtain ⟨_, _, _⟩ := b
  simp only [eth1Data, Eth1Data.mk.injEq] at same
  obtain ⟨r, c, h⟩ := same
  have count := congrArg UInt64.toNat c
  rw [u64_toNat, u64_toNat] at count
  rw [Hashing.root_injective r, Hashing.root_injective h, UScalar.eq_of_val_eq count]

theorem abs_with_eth1 (v : View f) (data) (votes) :
    ({ v with eth1_data := data, eth1_data_votes := votes } : View f).abs =
      { v.abs with eth1Data := fun _ => eth1Data data, eth1DataVotes := fun _ => StateAbs.list eth1Data votes } := by
  cases f <;> rfl

theorem eth1_clone (a : types.execution.eth1_data.Eth1Data) :
    types.execution.eth1_data.Eth1Data.Insts.CoreCloneClone.clone a = ok a := by
  simp only [types.execution.eth1_data.Eth1Data.Insts.CoreCloneClone.clone,
    alloy_primitives.bits.fixed.FixedBytes.Insts.CoreCloneClone.clone, core.clone.impls.CloneU64.clone, lh]

theorem eth1_eq (a b : types.execution.eth1_data.Eth1Data) :
    types.execution.eth1_data.Eth1Data.Insts.CoreCmpPartialEqEth1Data.eq a b = ok (decide (eth1Data a = eth1Data b)) := by
  have parts : eth1Data a = eth1Data b ↔ a.deposit_count = b.deposit_count ∧ a.deposit_root.val = b.deposit_root.val ∧
      a.block_hash.val = b.block_hash.val := by
    rw [eth1Data_injective.eq_iff]
    constructor
    · rintro rfl; exact ⟨rfl, rfl, rfl⟩
    · obtain ⟨_, _, _⟩ := a
      obtain ⟨_, _, _⟩ := b
      rintro ⟨c, r, h⟩
      simp only at c r h
      rw [c, Aeneas.Std.Array.ext _ _ r, Aeneas.Std.Array.ext _ _ h]
  simp only [types.execution.eth1_data.Eth1Data.Insts.CoreCmpPartialEqEth1Data.eq, parts,
    alloy_primitives.bits.fixed.FixedBytes.Insts.CoreCmpPartialEqFixedBytes.eq, lh]
  by_cases c : a.deposit_count = b.deposit_count <;> by_cases r : a.deposit_root.val = b.deposit_root.val <;>
    simp [c, r]

end Withdrawals

theorem process_eth1_data_corr (setting : Setting spec config) (v : View f) (caches : CachesOk v) (body : BodyOf f)
    (before : f.fork < .hegota) :
    ∃ data, types.block.beacon_block_body.BeaconBlockBodyRef.eth1_data body.ref = ok (.Ok data) ∧
      StepCorr (state_processing.per_block_processing.process_eth1_data v.state data)
        (processEth1Data before v.abs body.abs)
        (fun _ w => (∃ data votes, w = { v with eth1_data := data, eth1_data_votes := votes }) ∧ CachesOk w) := by
  obtain ⟨data, read, vote⟩ : ∃ data, types.block.beacon_block_body.BeaconBlockBodyRef.eth1_data body.ref = ok (.Ok data) ∧
      body.abs.eth1Data before = eth1Data data := by
    cases f <;> exact ⟨_, rfl, rfl⟩
  refine ⟨data, read, ?_⟩
  -- The number of votes that the state has for the same data.
  let same : types.execution.eth1_data.Eth1Data → Bool := fun x => decide (eth1Data x = eth1Data data)
  have small : v.eth1_data_votes.vals.length ≤ 2048 := v.eth1_data_votes.len_le
  have fewer : (v.eth1_data_votes.vals.filter same).length ≤ 2048 :=
    Nat.le_trans (List.length_filter_le _ _) small
  have zero : (0#usize).val = 0 := by simp
  have unit : (1#usize).val = 1 := by simp
  have pair : (2#usize).val = 2 := by simp
  have bits : 2 ^ System.Platform.numBits = 2 ^ 64 := by rw [setting.h64]
  obtain ⟨count, counted, countIs⟩ := count_yields _ _ _
    (filter_yields (milhouse.interface_iter.InterfaceIter.Insts.CoreIterTraitsIteratorIterator
        types.execution.eth1_data.Eth1Data (milhouse.update_map.MaxMap (vec_map.VecMap types.execution.eth1_data.Eth1Data)))
      state_processing.per_block_processing.get_new_eth1_data.closure.Insts.CoreOpsFunctionFnMutTupleEth1DataBool
      data same (fun x => by
        simp only [state_processing.per_block_processing.get_new_eth1_data.closure.Insts.CoreOpsFunctionFnMutTupleEth1DataBool.call_mut,
          eth1_eq, lh, same])
      _ _ (votes_yield v.eth1_data_votes.vals)) 0#usize (by rw [bits]; rw [zero]; omega)
  have countIs : count.val = (v.eth1_data_votes.vals.filter same).length := by rw [countIs, zero, Nat.zero_add]
  have specCount : ((v.eth1_data_votes.vals.map eth1Data).toArray.push (eth1Data data)).count (eth1Data data) =
      count.val + 1 := by
    rw [Array.count_push_self, List.count_toArray, countIs, List.count_eq_length_filter, List.filter_map, List.length_map]
    congr 2
  have one : count.val + (1#usize).val < 2 ^ System.Platform.numBits := by
    rw [bits, unit]; omega
  have plus : (usizeOf (count.val + (1#usize).val)).val = count.val + 1 := by rw [usizeOf_val one, unit]
  have two : (usizeOf (count.val + (1#usize).val)).val * (2#usize).val < 2 ^ System.Platform.numBits := by
    rw [plus, bits, pair]; omega
  have twice : (usizeOf ((usizeOf (count.val + (1#usize).val)).val * (2#usize).val)).val = (count.val + 1) * 2 := by
    rw [usizeOf_val two, plus, pair]
  have slots : (Usize.ofNat (2 * 1024 + 0)).val = 2048 := by simp
  have more : usizeOf ((usizeOf (count.val + (1#usize).val)).val * (2#usize).val) > Usize.ofNat (2 * 1024 + 0) ↔
      2048 < (count.val + 1) * 2 := by
    rw [gt_iff_lt, UScalar.lt_equiv, twice, slots]
  simp only [state_processing.per_block_processing.process_eth1_data,
    state_processing.per_block_processing.get_new_eth1_data, processEth1Data, vote, lh, View.abs_eth1_data_votes,
    milhouse.list.List.iter.U2048, core.iter.traits.iterator.Iterator.filter,
    core.iter.adapters.filter.Filter.Insts.CoreIterTraitsIteratorIterator.count]
  change StepCorr (do
    let r ← (do
      let num_votes ← Model.count (core.iter.traits.iterator.Iterator.next
        (core.iter.adapters.filter.Filter.Insts.CoreIterTraitsIteratorIterator _ _)) _ _
      _)
    _) _ _
  simp only [counted, one, two, more, typenum.uint.Unsigned.to_usize.U1024_U0, lh, ↓reduceIte]
  have period : liftAccessor (liftArith (mulChecked Preset.mainnet.EPOCHS_PER_ETH1_VOTING_PERIOD
      Preset.mainnet.SLOTS_PER_EPOCH)) = .ok 2048 := rfl
  have limit : Preset.mainnet.EPOCHS_PER_ETH1_VOTING_PERIOD.toNat * Preset.mainnet.SLOTS_PER_EPOCH.toNat = 2048 := rfl
  have pushed : ((StateAbs.list eth1Data v.eth1_data_votes).data.push (eth1Data data)).size =
      v.eth1_data_votes.vals.length + 1 := by
    simp [StateAbs.list]
  have usize : v.eth1_data_votes.vals.length < Usize.max := by
    have := (lt_iff_le_usize_max 2049).mp (by rw [bits]; decide)
    omega
  have specCount' : ((StateAbs.list eth1Data v.eth1_data_votes).data.push (eth1Data data)).count (eth1Data data) =
      count.val + 1 := specCount
  have slotsIs : (2048 : UInt64).toNat = 2048 := rfl
  simp only [limit, pushed, period, specCount', lh, eth1_clone, milhouse.list.List.push.U2048,
    slotsIs]
  by_cases full : v.eth1_data_votes.vals.length = 2048
  · have over : ¬ v.eth1_data_votes.vals.length + 1 ≤ 2048 := by omega
    have no := push_full (x := data) (xs := v.eth1_data_votes) (.inl (by omega))
    by_cases wins : 2048 < (count.val + 1) * 2 <;> simp only [wins, over, no, lh, ↓reduceIte, ↓reduceDIte,
      BeaconStateError.From_milhouse_error_Error.BeaconStateError.From_milhouse_error_Error.from] <;>
      exact .stop ⟨_, rfl⟩
  · have room : v.eth1_data_votes.vals.length + 1 ≤ 2048 := by omega
    obtain ⟨votes, yes, votesAre⟩ := push_ok (x := data) (xs := v.eth1_data_votes) (by omega) usize
    have votesAbs : ∀ bound, (⟨(StateAbs.list eth1Data v.eth1_data_votes).data.push (eth1Data data), bound⟩ : SszList Eth1Data 2048) =
        StateAbs.list eth1Data votes := by
      intro bound
      simp only [StateAbs.list, votesAre]
      congr 1
      simp
    by_cases wins : 2048 < (count.val + 1) * 2
    · simp only [wins, room, yes, lh, ↓reduceIte, ↓reduceDIte]
      refine .both ⟨(), { v with eth1_data := data, eth1_data_votes := votes }, rfl, ?_, ⟨_, _, rfl⟩, (caches.with_eth1_data data).with_eth1_data_votes votes⟩
      exact (abs_with_eth1 v data votes).trans (congrArg (fun x => { v.abs with
        eth1Data := fun _ => eth1Data data, eth1DataVotes := fun _ => x }) (votesAbs (by rw [pushed]; exact room)).symm)
    · simp only [wins, room, yes, lh, ↓reduceIte, ↓reduceDIte]
      refine .both ⟨(), { v with eth1_data_votes := votes }, rfl, ?_, ⟨_, _, rfl⟩, caches.with_eth1_data_votes votes⟩
      exact (View.abs_with_eth1_data_votes v votes).trans (congrArg (fun x => { v.abs with
        eth1DataVotes := fun _ => x }) (votesAbs (by rw [pushed]; exact room)).symm)

end LeanLh.Refines
