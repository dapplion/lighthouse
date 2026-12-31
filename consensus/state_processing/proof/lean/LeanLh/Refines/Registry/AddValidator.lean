module

public import LeanLh.Spec.Lemmas
public import LeanLh.Refines.Registry.Appended
public import LeanLh.Refines.Registry.PubkeyCache
public import LeanLh.Refines.Registry.Validator
public import LeanLh.Refines.Operations.Basics
public import EthLib.Base.Proofs.Uint64

/-!
# A new validator

Each list of the registry grows by one, at the same place. `add_validator_grows` needs only the key cache and the
lengths of the lists, so it holds also in the epoch, where other caches are old.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz
open LeanLh.StateAbs lean_entry

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

namespace Registry

/-- The four lists beside the validators have their length. -/
structure SameLengths (v : View f) : Prop where
  balances : v.balances.vals.length = v.validators.vals.length
  previous : v.previous_epoch_participation.vals.length = v.validators.vals.length
  current : v.current_epoch_participation.vals.length = v.validators.vals.length
  scores : v.inactivity_scores.vals.length = v.validators.vals.length

/-- `w` is `v` with one more validator, and with its key in the cache if the cache had all the others. -/
structure Grown (v w : View f) (x : types.validator.validator.Validator) (amount : U64) : Prop where
  fields : ∃ validators balances previous current scores pubkey_cache,
    w = { v with
      validators, balances, previous_epoch_participation := previous,
      current_epoch_participation := current, inactivity_scores := scores, pubkey_cache }
  validators : w.validators.vals = v.validators.vals ++ [x]
  balances : w.balances.vals = v.balances.vals ++ [amount]
  previous : w.previous_epoch_participation.vals = v.previous_epoch_participation.vals ++ [⟨0#u8⟩]
  current : w.current_epoch_participation.vals = v.current_epoch_participation.vals ++ [⟨0#u8⟩]
  scores : w.inactivity_scores.vals = v.inactivity_scores.vals ++ [0#u64]
  known : PubkeysOk w.abs w.pubkey_cache
  whole : v.pubkey_cache.len.val = v.validators.vals.length → w.pubkey_cache.len.val = w.validators.vals.length

theorem lengths_of_shaped {v : View f} (h : RegistryShaped v.abs f.altair) : SameLengths v :=
  ⟨by simpa using h.balances, by simpa using h.previous, by simpa using h.current, by simpa using h.scores⟩

theorem setOrAppendList_last {fork switch : Fork} {α : Type} {limit : Nat} {later : Option Nat}
    (list ys : ForkList switch fork α limit later)
    {index : UInt64} (last : index.toNat = list.data.size) (value : α) (grown : ys.data = list.data.push value) :
    setOrAppendList list index value = .ok ys := by
  have fits : withinBound (forkLimit switch fork limit later) (list.data.size + 1) := by
    have := ys.bound; rwa [grown, Array.size_push] at this
  rw [setOrAppendList, ite_eq_left last, appendWithinLimit, dite_eq_left fits]
  exact congrArg _ (Operations.forkList_ext grown.symm)

theorem setOrAppendRooted_last {fork switch : Fork} {α : Type} [SszType α] {limit : Nat} {later : Option Nat}
    (list ys : RootedForkList switch fork α limit later) {index : UInt64} (last : index.toNat = list.data.size) (value : α)
    (grown : ys.data = list.data.push value) : setOrAppendRooted list index value = .ok ys := by
  have fits : withinBound (forkLimit switch fork limit later) (list.data.size + 1) := by
    have := ys.bound; rwa [grown, Array.size_push] at this
  rw [setOrAppendRooted, ite_eq_left last, dite_eq_left fits]
  exact congrArg _ (RootedForkList.ext grown.symm)

theorem default_flags :
    types.attestation.participation_flags.ParticipationFlags.Insts.CoreDefaultDefault.default = ok ⟨0#u8⟩ := rfl

theorem abs_grown (v : View f) (vs bs ps cs ss cache) :
    ({ v with
      validators := vs, balances := bs, previous_epoch_participation := ps, current_epoch_participation := cs,
      inactivity_scores := ss, pubkey_cache := cache } : View f).abs =
    { v.abs with
      validators := .ofForkList (View.vals validator vs), balances := View.vals u64 bs
      previousEpochParticipation := fun _ => View.vals participation ps
      currentEpochParticipation := fun _ => View.vals participation cs
      inactivityScores := fun _ => View.vals u64 ss } := by cases f <;> rfl

theorem add_validator_grows (setting : Setting spec config) (v : View f) (known : PubkeysOk v.abs v.pubkey_cache)
    (lengths : SameLengths v) (key : KeyBytes) (credentials : alloy_primitives.bits.fixed.FixedBytes 32#usize) (amount : U64)
    (fresh : pubkey key ∉ v.abs.validators.data.toList.map (·.pubkey))
    (room : f = .gloas → v.validators.vals.length < 2 ^ 63) :
    StepCorr (types.state.beacon_state.BeaconState.add_validator_to_registry v.state key credentials amount spec)
      (addValidatorToRegistry v.abs (pubkey key) (root credentials) (u64 amount))
      (fun i w => i.val = v.validators.vals.length ∧ ∃ x,
        validator x = validatorOfDeposit Preset.mainnet f.fork (pubkey key) (root credentials) (u64 amount) ∧
        Grown v w x amount) := by
  have h64 := setting.h64
  have big := Operations.usize_max_big h64
  obtain ⟨x, made, value⟩ := from_deposit_ok setting f key credentials amount
  have size : v.abs.validators.data.size = v.validators.vals.length := by simp
  have small : v.validators.vals.length < 2 ^ 64 := usize_max_lt h64 v.validators.len_le_max
  have index : getIndexForNewValidator v.abs = .ok v.validators.vals.length.toUInt64 :=
    getIndexForNewValidator_ok_iff.mpr ⟨by rw [size]; exact small, by rw [size]; exact toNat_toUInt64 small⟩
  have value64 : v.validators.vals.length.toUInt64.toNat = v.validators.vals.length := toNat_toUInt64 small
  by_cases fits : v.validators.vals.length < f.limit 1099511627776
  · have free : v.validators.vals.length < Usize.max := by
      cases f with
      | fulu => simp only [Live.limit] at fits; omega
      | gloas => have := room rfl; omega
    obtain ⟨vs, p1, e1⟩ := push_ok (x := x) fits free
    obtain ⟨bs, p2, e2⟩ := push_ok (xs := v.balances) (x := amount) (by rw [lengths.balances]; exact fits)
      (by rw [lengths.balances]; exact free)
    obtain ⟨ps, p3, e3⟩ := push_ok (xs := v.previous_epoch_participation) (x := ⟨0#u8⟩) (by rw [lengths.previous]; exact fits)
      (by rw [lengths.previous]; exact free)
    obtain ⟨cs, p4, e4⟩ := push_ok (xs := v.current_epoch_participation) (x := ⟨0#u8⟩) (by rw [lengths.current]; exact fits)
      (by rw [lengths.current]; exact free)
    obtain ⟨ss, p5, e5⟩ := push_ok (xs := v.inactivity_scores) (x := 0#u64) (by rw [lengths.scores]; exact fits)
      (by rw [lengths.scores]; exact free)
    have accepted : ∀ cache, addValidatorToRegistry v.abs (pubkey key) (root credentials) (u64 amount) = .ok (View.abs { v with
        validators := vs, balances := bs, previous_epoch_participation := ps, current_epoch_participation := cs,
        inactivity_scores := ss, pubkey_cache := cache }) := by
      intro cache
      refine Eq.trans ?_ (congrArg Except.ok (abs_grown v vs bs ps cs ss cache).symm)
      simp only [addValidatorToRegistry, f.altair, ↓reduceDIte, addValidatorToRegistryAltair, index, liftAccessor,
        liftArith, LeanLh.Spec.getValidatorFromDeposit_eq LeanLh.Spec.increment_ne_zero, Except.mapError, Bind.bind, Except.bind]
      rw [setOrAppendRooted_last v.abs.validators (.ofForkList (View.vals validator vs)) (by simp [value64]) _
          (by rw [← value]; exact (View.vals_data validator vs).trans (by simp [e1])),
        setOrAppendList_last v.abs.balances (View.vals u64 bs) (by simp [value64, lengths.balances]) _
          ((View.vals_data u64 bs).trans (by simp [e2]))]
      dsimp only
      rw [setOrAppendList_last (v.abs.previousEpochParticipation f.altair) (View.vals participation ps)
          (by simp [value64, lengths.previous]) _ ((View.vals_data participation ps).trans (by simp [e3]; rfl)),
        setOrAppendList_last (v.abs.currentEpochParticipation f.altair) (View.vals participation cs)
          (by simp [value64, lengths.current]) _ ((View.vals_data participation cs).trans (by simp [e4]; rfl)),
        setOrAppendList_last (v.abs.inactivityScores f.altair) (View.vals u64 ss) (by simp [value64, lengths.scores]) _
          ((View.vals_data u64 ss).trans (by simp [e5]))]
      rfl
    obtain ⟨cache, run, known', whole⟩ : ∃ cache,
        types.state.beacon_state.BeaconState.add_validator_to_registry v.state key credentials amount spec =
          ok (.Ok v.validators.len, View.state { v with
            validators := vs, balances := bs, previous_epoch_participation := ps, current_epoch_participation := cs,
            inactivity_scores := ss, pubkey_cache := cache }) ∧
        PubkeysOk (View.abs { v with
          validators := vs, balances := bs, previous_epoch_participation := ps, current_epoch_participation := cs,
          inactivity_scores := ss, pubkey_cache := v.pubkey_cache }) cache ∧
        (v.pubkey_cache.len.val = v.validators.vals.length → cache.len.val = vs.vals.length) := by
      have old : ∀ j < v.validators.vals.length, (View.abs { v with
          validators := vs, balances := bs, previous_epoch_participation := ps, current_epoch_participation := cs,
          inactivity_scores := ss, pubkey_cache := v.pubkey_cache }).validators.data[j]? = v.abs.validators.data[j]? := by
        intro j inside
        simp only [View.abs_validators_data, List.getElem?_toArray, List.getElem?_map, e1, List.getElem?_append_left inside]
      by_cases at_ : v.pubkey_cache.len = v.validators.len
      · have length : v.pubkey_cache.len.val = v.validators.vals.length := by rw [at_]; simp
        obtain ⟨cache, insert, longer, good⟩ := insert_ok (t' := View.abs { v with
            validators := vs, balances := bs, previous_epoch_participation := ps, current_epoch_participation := cs,
            inactivity_scores := ss, pubkey_cache := v.pubkey_cache }) known key v.validators.len (by rw [at_])
          (by rw [length]; exact free) (fun j inside => by rw [old j (by omega)]) (by
            simp only [View.abs_validators_data, List.getElem?_toArray, length, e1, List.map_append]
            simp [value, validatorOfDeposit, validatorOfRounded]) fun j _ same => fresh (by
              rw [Option.map_eq_some_iff] at same
              obtain ⟨y, there, named⟩ := same
              exact List.mem_map.mpr ⟨y, Array.mem_toList_iff.mpr (Array.mem_of_getElem? there), named⟩)
        refine ⟨cache, ?_, good, fun _ => by rw [longer, length, e1]; simp⟩
        simp only [types.state.beacon_state.BeaconState.add_validator_to_registry, lh, made, p1, p2, p3, p4, p5,
          default_flags, types.state.pubkey_cache.PubkeyCache.impl.len, at_, insert, ↓reduceIte]
        cases f <;> rfl
      · have short := known.1
        rw [size] at short
        have length : v.pubkey_cache.len.val ≠ v.validators.vals.length := fun same =>
          at_ (UScalar.eq_of_val_eq (by rw [same]; simp))
        refine ⟨v.pubkey_cache, ?_, ⟨by simp [e1]; omega, fun k n => ?_⟩, fun same => absurd same length⟩
        · simp only [types.state.beacon_state.BeaconState.add_validator_to_registry, lh, made, p1, p2, p3, p4, p5,
            default_flags, types.state.pubkey_cache.PubkeyCache.impl.len, at_, ↓reduceIte]
          cases f <;> rfl
        · rw [known.2 k n]
          refine and_congr_right fun inside => ?_
          rw [old n.val (by omega)]
    refine .inl ⟨_, _, run, accepted cache, _, _, rfl, rfl, by simp, x, value,
      ⟨_, _, _, _, _, _, rfl⟩, e1, e2, e3, e4, e5, ?_, whole⟩
    cases f <;> exact known'
  · have limited : f = .fulu := by
      cases f with
      | fulu => rfl
      | gloas => have := room rfl; simp only [Live.limit] at fits; omega
    subst limited
    have rejected : addValidatorToRegistry v.abs (pubkey key) (root credentials) (u64 amount) =
        .error (.accessor (.listFull Preset.mainnet.VALIDATOR_REGISTRY_LIMIT.toNat)) := by
      have limit : Preset.mainnet.VALIDATOR_REGISTRY_LIMIT.toNat = 1099511627776 := by decide
      have full : ¬ withinBound (forkLimit .glamsterdam Live.fulu.fork Preset.mainnet.VALIDATOR_REGISTRY_LIMIT.toNat none)
          (v.abs.validators.data.size + 1) := by
        intro h; have := le_of_forkLimit h (by decide); rw [size, limit] at this; simp only [Live.limit] at fits; omega
      simp only [addValidatorToRegistry, Live.altair, ↓reduceDIte, addValidatorToRegistryAltair, index, liftAccessor,
        liftArith, LeanLh.Spec.getValidatorFromDeposit_eq LeanLh.Spec.increment_ne_zero, Except.mapError, Bind.bind, Except.bind]
      rw [setOrAppendRooted, ite_eq_left (by simp [value64]), dite_eq_right full,
        dite_eq_left (show Fork.altair ≤ Live.fulu.fork by decide)]
      rfl
    rw [rejected]
    simp only [types.state.beacon_state.BeaconState.add_validator_to_registry, lh, made,
      push_full (x := x) (.inl (Nat.not_lt.mp fits)), BeaconStateError.From_milhouse_error_Error.BeaconStateError.From_milhouse_error_Error.from]
    exact .inr ⟨_, _, rfl, rfl, _, rfl⟩

theorem appended_of_grown (setting : Setting spec config) {v w : View f} {x : types.validator.validator.Validator}
    {amount : U64} {key : KeyBytes} {credentials : alloy_primitives.bits.fixed.FixedBytes 32#usize} (grown : Grown v w x amount)
    (value : validator x = validatorOfDeposit Preset.mainnet f.fork (pubkey key) (root credentials) (u64 amount)) :
    Appended v.abs w.abs (validator x) where
  validators := by simp [grown.validators]
  slot := by obtain ⟨_, _, _, _, _, _, shape⟩ := grown.fields; rw [shape]; cases f <;> rfl
  mixes := by obtain ⟨_, _, _, _, _, _, shape⟩ := grown.fields; rw [shape]; cases f <;> rfl
  activation := by rw [value]; rfl
  exit := by rw [value]; rfl
  slashed := by rw [value]; rfl

/-- The caches after the new validator are right again. -/
theorem ready_of_grown {v w : View f} {x : types.validator.validator.Validator} {amount : U64} (ready : RegistryReady v)
    (grown : Grown v w x amount) (added : Appended v.abs w.abs (validator x))
    (fresh : (validator x).pubkey ∉ v.abs.validators.data.toList.map (·.pubkey)) : RegistryReady w := by
  have caches := ready.caches
  have previous : (w.abs.previousEpochParticipation f.altair).data.toList =
      (v.abs.previousEpochParticipation f.altair).data.toList ++ [0] := by simp [grown.previous]; rfl
  have current : (w.abs.currentEpochParticipation f.altair).data.toList =
      (v.abs.currentEpochParticipation f.altair).data.toList ++ [0] := by simp [grown.current]; rfl
  have shaped : RegistryShaped w.abs f.altair := added.shaped ready.shaped fresh (by simp [grown.balances]) previous current
    (by simp [grown.scores])
  have progressive := added.progressive caches.progressive ready.shaped.previous ready.shaped.current previous current
  have known := grown.known
  obtain ⟨vs, bs, ps, cs, ss, cache, shape⟩ := grown.fields
  subst shape
  exact ⟨⟨added.total caches.total, fun c at_ => added.committees (caches.committees c at_), progressive, known,
    added.exits caches.exits, added.slashings caches.slashed (by cases f <;> rfl), added.epochCache caches.epoch⟩,
    total_congr ready.total rfl rfl, shaped⟩

end Registry

open Registry

/-- The new validator is at the old length of each list. `fresh`: the caller looked for the key and did not
find it. From Gloas the registry has no limit in the spec, and Lighthouse stops at `usize::MAX`. -/
theorem add_validator_to_registry_corr (setting : Setting spec config) (v : View f) (ready : RegistryReady v)
    (key : bls.generic_public_key_bytes.GenericPublicKeyBytes blst.min_pk.PublicKey)
    (credentials : alloy_primitives.bits.fixed.FixedBytes 32#usize) (amount : U64)
    (fresh : pubkey key ∉ v.abs.validators.data.toList.map (·.pubkey))
    (room : f = .gloas → v.validators.vals.length < 2 ^ 63) :
    StepCorr (types.state.beacon_state.BeaconState.add_validator_to_registry v.state key credentials amount spec)
      (addValidatorToRegistry v.abs (pubkey key) (root credentials) (u64 amount))
      (fun i w => i.val = v.validators.vals.length ∧
        (∃ validators balances previous current scores pubkey_cache,
          w = { v with
            validators, balances, previous_epoch_participation := previous,
            current_epoch_participation := current, inactivity_scores := scores, pubkey_cache }) ∧
        RegistryReady w) := by
  rcases add_validator_grows setting v ready.caches.pubkeys (lengths_of_shaped ready.shaped) key credentials amount fresh
    room with ⟨_, _, run, accepted, i, w, same, abs, place, x, value, grown⟩ | stopped
  · exact .inl ⟨_, _, run, accepted, i, w, same, abs, place, grown.fields,
      ready_of_grown ready grown (appended_of_grown setting grown value) (by rw [value]; exact fresh)⟩
  · exact .inr stopped

end LeanLh.Refines
