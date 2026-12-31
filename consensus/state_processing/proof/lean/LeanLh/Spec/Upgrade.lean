module

public import LeanLh.Spec.Lemmas
public import EthLib.Base.Proofs.Bytes
public import EthLib.Base.Proofs.Uint64
public import EthLib.Consensus.Proofs.Accessors
public import EthLib.Consensus.Proofs.Shuffle
public import EthLib.Consensus.Proofs.ShufflePermutation
public import EthLib.Consensus.Proofs.Transition.EpochDecomposition
public import EthLib.Consensus.Proofs.Transition.EpochJustification
public import EthLib.Consensus.Proofs.Transition.EpochPending
public import EthLib.Consensus.Proofs.Transition.EpochUpdates
public import EthLib.Consensus.Proofs.Transition.ForkBoundary
public import EthLib.Consensus.Proofs.Transition.Invariants
public import EthLib.Consensus.Proofs.Transition.RegistryLifecycle
public import EthLib.Consensus.Proofs.Transition.StateTransition
public import EthLib.Consensus.Proofs.Transition.Totality.RegistryLoadBlock
public import EthLib.Consensus.Proofs.Transition.Upgrade
public import EthLib.Consensus.Proposers
public import EthLib.Consensus.Transition.StateTransition
public import EthLib.Cryptography.Bls.Signatures

/-!
# The upgrade to Gloas

`UpgradeNeeds` is what the upgrade needs of the Fulu state.
`window_ptc_eq` gives an entry of the first window of payload committees.

Source: `Refines/Upgrade.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Base.Uint64 EthLib.Serialization.Ssz

theorem isPendingValidator_nil (config : Config) (checks : SignatureChecks) (pk : EthLib.Cryptography.Bls.BLSPubkey) :
    isPendingValidator config checks [] pk = .ok false := by
  simp only [isPendingValidator, List.anyM_nil]
  rfl

theorem isPendingValidator_cons_self (config : Config) (checks : SignatureChecks) (d : PendingDeposit)
    (ds : List PendingDeposit) :
    isPendingValidator config checks (d :: ds) d.pubkey =
      (isValidDepositSignature config checks d.pubkey d.withdrawalCredentials d.amount d.signature >>= fun b =>
        if b then .ok true else isPendingValidator config checks ds d.pubkey) := by
  simp only [isPendingValidator, List.anyM_cons, ↓reduceIte]
  rfl

theorem isPendingValidator_cons_ne (config : Config) (checks : SignatureChecks) (d : PendingDeposit)
    (ds : List PendingDeposit) (pk : EthLib.Cryptography.Bls.BLSPubkey) (h : ¬ d.pubkey = pk) :
    isPendingValidator config checks (d :: ds) pk = isPendingValidator config checks ds pk := by
  simp only [isPendingValidator, List.anyM_cons, h, ↓reduceIte, pure_bind, Bool.false_eq_true]

theorem not_far_le_epoch {fork : Fork} (s : BeaconState Preset.mainnet fork) :
    ¬ FAR_FUTURE_EPOCH ≤ getCurrentEpoch s := by
  rw [UInt64.le_iff_toNat_le, getCurrentEpoch_toNat]
  have h1 := UInt64.toNat_lt s.slot
  have h2 : FAR_FUTURE_EPOCH.toNat = 2 ^ 64 - 1 := rfl
  have h3 : Preset.mainnet.SLOTS_PER_EPOCH.toNat = 32 := rfl
  rw [h2, h3]
  omega

/-- The state with `kept` as its pending deposits, as EthLib's onboarding leaves it. -/
def withQueue (s : BeaconState Preset.mainnet .glamsterdam) (kept : Array PendingDeposit) :
    BeaconState Preset.mainnet .glamsterdam :=
  { s with pendingDeposits := fun _ => ⟨kept, withinBound_forkLimit_none fun before => absurd before (by decide)⟩ }

theorem mapM_range'_const {ε β : Type} (g : Nat → Except ε β) (c : β) (a : Nat) :
    ∀ n, (∀ i, i < n → g (a + i) = .ok c) → (List.range' a n).mapM g = .ok (List.replicate n c) := by
  intro n
  induction n generalizing a with
  | zero => intro _; rfl
  | succ n ih =>
    intro h
    rw [List.range'_succ, List.mapM_cons, show g a = .ok c by simpa using h 0 (by omega),
      ih (a + 1) (fun i hi => by rw [show a + 1 + i = a + (i + 1) by omega]; exact h (i + 1) (by omega))]
    rfl

theorem mapM_range'_eq {ε β : Type} (f g : Nat → Except ε β) (a b : Nat) :
    ∀ n, (∀ i, i < n → f (a + i) = g (b + i)) → (List.range' a n).mapM f = (List.range' b n).mapM g := by
  intro n
  induction n generalizing a b with
  | zero => intro _; rfl
  | succ n ih =>
    intro h
    rw [List.range'_succ, List.range'_succ, List.mapM_cons, List.mapM_cons,
      show f a = g b by simpa using h 0 (by omega),
      ih (a + 1) (b + 1) (fun i hi => by
        rw [show a + 1 + i = a + (i + 1) by omega, show b + 1 + i = b + (i + 1) by omega]
        exact h (i + 1) (by omega))]

theorem window_slot_next (cur : UInt64) (offset : Nat) (ho : offset < 32) (h : cur.toNat + 1 < 2 ^ 64) :
    ptcWindowSlot Preset.mainnet cur (offset + 32) = ptcWindowSlot Preset.mainnet (cur + 1) offset := by
  have hspe : Preset.mainnet.SLOTS_PER_EPOCH.toNat = 32 := by decide
  have h1 : addChecked cur ((offset + 32) / Preset.mainnet.SLOTS_PER_EPOCH.toNat).toUInt64 = .ok (cur + 1) := by
    rw [hspe, show (offset + 32) / 32 = 1 by omega]
    exact addChecked_of_lt (by simpa using h)
  have h0 : addChecked (cur + 1) (offset / Preset.mainnet.SLOTS_PER_EPOCH.toNat).toUInt64 = .ok (cur + 1) := by
    rw [hspe, Nat.div_eq_of_lt ho, addChecked_of_lt (by simp [UInt64.toNat_add]; omega),
      show Nat.toUInt64 0 = 0 by decide, UInt64.add_zero]
  have hmod : (offset + 32) % Preset.mainnet.SLOTS_PER_EPOCH.toNat =
      offset % Preset.mainnet.SLOTS_PER_EPOCH.toNat := by
    rw [hspe]
    omega
  unfold ptcWindowSlot
  simp only [h1, h0, hmod, except_ok_bind]

theorem window_ptc_eq {fork : Fork} (s : BeaconState Preset.mainnet fork) (ep : UInt64) (offset : Nat)
    (ho : offset < 32) (seed : Bytes32) (active shuffled : Array UInt64)
    (hseed : getSeed s ep DOMAIN_PTC_ATTESTER = .ok seed) (hshuf : attesterShuffle s ep = .ok (active, shuffled)) :
    (do computePtc s (← ptcWindowSlot Preset.mainnet ep offset)) =
      (do
        let slot ← ptcWindowSlot Preset.mainnet ep offset
        computePtcOf s slot seed (getCommitteeCountPerSlot s ep) active shuffled) := by
  cases hw : ptcWindowSlot Preset.mainnet ep offset with
  | error e => simp only [Bind.bind, Except.bind]
  | ok slot =>
    have hep := computeEpochAtSlot_ptcWindowSlot_eq_add (by decide) hw
    rw [show offset / Preset.mainnet.SLOTS_PER_EPOCH.toNat = 0 by
      rw [show Preset.mainnet.SLOTS_PER_EPOCH.toNat = 32 by decide]; omega] at hep
    have hep' : computeEpochAtSlot Preset.mainnet slot = ep := by
      rw [hep, show Nat.toUInt64 0 = 0 by decide, UInt64.add_zero]
    simp only [except_ok_bind]
    unfold computePtc
    simp only [hep', hseed, hshuf, except_ok_bind]

/-- What the epoch cache reads of a state: the registry, the slot and the participation flags. -/
structure CacheKept {fork fork' : Fork} (s : BeaconState Preset.mainnet fork) (s' : BeaconState Preset.mainnet fork') :
    Prop where
  validators : s'.validators.data = s.validators.data
  slot : s'.slot = s.slot
  previous : ∀ a a', (s'.previousEpochParticipation a).data = (s.previousEpochParticipation a').data
  current : ∀ a a', (s'.currentEpochParticipation a).data = (s.currentEpochParticipation a').data

/-- What the upgrade needs of the Fulu state.
Silver's registry and queue indices are 32-bit, its key lookups assume distinct keys,
and it draws each PTC from at least 32 active validators, where EthLib throws. -/
structure UpgradeNeeds (pre : BeaconState Preset.mainnet .fusaka) : Prop where
  distinct : (pre.validators.data.toList.map (·.pubkey)).Nodup
  count : pre.validators.data.size < 2 ^ 32
  queue : (pre.pendingDeposits (by decide)).data.size + 1 < 2 ^ 32
  ptc : ∀ e active, (e = getCurrentEpoch pre ∨ e = getCurrentEpoch pre + 1) →
    getActiveValidatorIndicesChecked pre e = .ok active → 32 ≤ active.length

end LeanLh.Spec
