module

public import LeanLh.Spec.AttestationBlock
public import LeanLh.Spec.EpochBridge
public import LeanLh.Spec.Lemmas
public import EthLib.Base.Proofs.ByteOrder
public import EthLib.Base.Proofs.Bytes
public import EthLib.Base.Proofs.Uint64
public import EthLib.Consensus.Proofs.Accessors
public import EthLib.Consensus.Proofs.Builders
public import EthLib.Consensus.Proofs.Containers.Bid
public import EthLib.Consensus.Proofs.Containers.Builder
public import EthLib.Consensus.Proofs.Containers.Misc
public import EthLib.Consensus.Proofs.Containers.State
public import EthLib.Consensus.Proofs.ForkSchedule
public import EthLib.Consensus.Proofs.Participation
public import EthLib.Consensus.Proofs.PayloadTimeliness
public import EthLib.Consensus.Proofs.Shuffle
public import EthLib.Consensus.Proofs.ShufflePermutation
public import EthLib.Consensus.Proofs.Signing
public import EthLib.Consensus.Proofs.Transition.ActiveKept
public import EthLib.Consensus.Proofs.Transition.AttesterSlashingEpoch
public import EthLib.Consensus.Proofs.Transition.BalanceNotRaisedBlock
public import EthLib.Consensus.Proofs.Transition.Block
public import EthLib.Consensus.Proofs.Transition.BlockLedger
public import EthLib.Consensus.Proofs.Transition.BuilderDebtWithdrawals
public import EthLib.Consensus.Proofs.Transition.BuilderPayments
public import EthLib.Consensus.Proofs.Transition.BuilderRequests
public import EthLib.Consensus.Proofs.Transition.EffectiveKept
public import EthLib.Consensus.Proofs.Transition.EpochDecomposition
public import EthLib.Consensus.Proofs.Transition.EpochJustification
public import EthLib.Consensus.Proofs.Transition.EpochParticipation
public import EthLib.Consensus.Proofs.Transition.EpochPending
public import EthLib.Consensus.Proofs.Transition.EpochReads
public import EthLib.Consensus.Proofs.Transition.EpochUpdates
public import EthLib.Consensus.Proofs.Transition.FfgStake
public import EthLib.Consensus.Proofs.Transition.ForkBoundary
public import EthLib.Consensus.Proofs.Transition.InactivityLeakVoter
public import EthLib.Consensus.Proofs.Transition.Invariants
public import EthLib.Consensus.Proofs.Transition.Operations
public import EthLib.Consensus.Proofs.Transition.PartialWithdrawalQueue
public import EthLib.Consensus.Proofs.Transition.ParticipationFrames
public import EthLib.Consensus.Proofs.Transition.PayloadInputs
public import EthLib.Consensus.Proofs.Transition.ProposerLookahead
public import EthLib.Consensus.Proofs.Transition.RegistryLifecycle
public import EthLib.Consensus.Proofs.Transition.Requests
public import EthLib.Consensus.Proofs.Transition.RewardDeltas
public import EthLib.Consensus.Proofs.Transition.StateTransition
public import EthLib.Consensus.Proofs.Transition.SyncAggregate
public import EthLib.Consensus.Proofs.Transition.Totality.Bound
public import EthLib.Consensus.Proofs.Transition.Totality.ChainBlock
public import EthLib.Consensus.Proofs.Transition.Totality.Inactivity
public import EthLib.Consensus.Proofs.Transition.Totality.Justification
public import EthLib.Consensus.Proofs.Transition.Totality.PotentialSteps
public import EthLib.Consensus.Proofs.Transition.Totality.RegistryLoadBlock
public import EthLib.Consensus.Proofs.Transition.Totality.Rewards
public import EthLib.Consensus.Proofs.Transition.Totality.Shape
public import EthLib.Consensus.Proofs.Transition.Totality.SlashValidator
public import EthLib.Consensus.Proofs.Transition.Totality.SupplyBlock
public import EthLib.Consensus.Proofs.Transition.Upgrade
public import EthLib.Consensus.Proofs.Transition.Withdrawals
public import EthLib.Consensus.Proposers
public import EthLib.Consensus.Transition.BuilderRequests
public import EthLib.Consensus.Transition.ParentPayload
public import EthLib.Consensus.Transition.StateTransition
public import EthLib.Cryptography.Bls.Signatures
public import EthLib.Serialization.Proofs.Ssz.Merkle.Hasher
public import EthLib.Serialization.Proofs.Ssz.Merkle.Tree
public import EthLib.Serialization.Proofs.Ssz.Typed.Rooted

/-!
# A payload attestation under checks that accept each signature

`PtcWindowInside` says that each member of each payload committee is in the registry.
`getPtc_previous_slot` reads the committee of the slot before the state.

Source: `Refines/PayloadAttestationValid.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz

variable {fork : Fork}

theorem ptcAttesters_mem {committee : PayloadTimelinessCommittee Preset.mainnet}
    {bits : PayloadTimelinessCommitteeBits Preset.mainnet} {x : ValidatorIndex}
    (h : x ∈ ptcAttesters committee bits) : x ∈ committee.toList := by
  unfold ptcAttesters at h
  obtain ⟨⟨member, bit⟩, hmem, hsome⟩ := List.mem_filterMap.1 h
  cases bit
  · simp at hsome
  · simp only [↓reduceIte, Option.some.injEq] at hsome
    subst hsome
    exact (List.of_mem_zip hmem).1

theorem ptcAttesters_ne_nil (committee : PayloadTimelinessCommittee Preset.mainnet)
    (bits : PayloadTimelinessCommitteeBits Preset.mainnet)
    (h : ¬ ∀ i, i < 512 → bits.bits.toArray[i]?.getD false = false) : ptcAttesters committee bits ≠ [] := by
  intro hnil
  apply h
  intro i hi
  have hp : Preset.mainnet.PTC_SIZE.toNat = 512 := rfl
  have hsize : bits.bits.toArray.size = 512 := by simp; rfl
  have hcsize : committee.toList.length = 512 := by simp; rfl
  rw [Array.getElem?_eq_getElem (by omega), Option.getD_some]
  cases hb : bits.bits.toArray[i]'(by omega) with
  | false => rfl
  | true =>
    exfalso
    have hmem : (committee.toList[i]'(by omega), true) ∈ committee.toList.zip bits.bits.toList := by
      refine List.mem_iff_getElem.2 ⟨i, by simp; omega, ?_⟩
      simp only [List.getElem_zip, Prod.mk.injEq, true_and]
      simpa using hb
    have : committee.toList[i]'(by omega) ∈ ptcAttesters committee bits := by
      unfold ptcAttesters
      exact List.mem_filterMap.2 ⟨_, hmem, by simp⟩
    rw [hnil] at this
    cases this

theorem payload_attestation_valid (config : Config) (s : BeaconState Preset.mainnet fork)
    (gloas : .glamsterdam ≤ fork) (att : PayloadAttestation Preset.mainnet)
    (committee : PayloadTimelinessCommittee Preset.mainnet)
    (hptc : getPtc config s gloas att.data.slot = .ok committee)
    (hmembers : ∀ i ∈ committee.toList, i.toNat < s.validators.data.size)
    (hbits : ¬ ∀ i, i < 512 → att.aggregationBits.bits.toArray[i]?.getD false = false) :
    ∃ indexed, getIndexedPayloadAttestation config s gloas att = .ok indexed ∧
      isValidIndexedPayloadAttestation config .acceptAll s indexed = .ok true := by
  have hne := ptcAttesters_ne_nil committee att.aggregationBits hbits
  let sorted := (ptcAttesters committee att.aggregationBits).mergeSort (· ≤ ·)
  have hsne : sorted ≠ [] := by
    intro h
    apply hne
    have := congrArg List.length h
    simp only [sorted, List.length_mergeSort, List.length_nil] at this
    exact List.eq_nil_of_length_eq_zero this
  have hidem : sorted = sorted.mergeSort (· ≤ ·) := by
    refine (List.mergeSort_of_pairwise ?_).symm
    exact List.pairwise_mergeSort (fun a b c hab hbc => by
      simp only [decide_eq_true_eq] at hab hbc ⊢
      exact UInt64.le_trans hab hbc) (fun a b => by
      simp only [Bool.or_eq_true, decide_eq_true_eq]
      exact UInt64.le_total a b) _
  have hkeys : ∀ index ∈ sorted, ∃ pk, (Except.mapError TransitionError.accessor (getValidator s index) >>=
      fun v => pure v.pubkey : Except TransitionError _) = .ok pk := by
    intro index hin
    have hmem : index ∈ committee.toList := ptcAttesters_mem ((List.mem_mergeSort).1 hin)
    have hlt := hmembers index hmem
    obtain ⟨v, hv⟩ : ∃ v, getValidator s index = .ok v :=
      ⟨_, getValidator_eq_ok_iff.2 (Array.getElem?_eq_getElem hlt)⟩
    exact ⟨v.pubkey, by simp only [hv, mapError_ok, except_ok_bind]; rfl⟩
  obtain ⟨pks, hpks⟩ := mapM_exists_ok hkeys
  obtain ⟨d, hd⟩ := getDomain_total config s DOMAIN_PTC_ATTESTER
    (some (computeEpochAtSlot Preset.mainnet att.data.slot))
  obtain ⟨r, hr⟩ := computeSigningRoot_total att.data (SszType.sized_of_countsBounded (by decide) att.data) d
  refine ⟨_, by simp only [getIndexedPayloadAttestation, hptc, except_ok_bind]; rfl, ?_⟩
  unfold isValidIndexedPayloadAttestation
  have hcond : ¬ (sorted = [] ∨ sorted ≠ sorted.mergeSort (· ≤ ·)) := by
    rintro (h | h)
    · exact hsne h
    · exact h hidem
  simp only [sorted, hcond, ↓reduceIte, Array.mapM_eq_mapM_toList, hpks, liftAccessor, hd, liftSsz,
    hr, mapError_ok, except_ok_bind, SignatureChecks.acceptAll]
  rfl

theorem getPtc_congr (config : Config) {s t : BeaconState Preset.mainnet fork} (gloas : .glamsterdam ≤ fork)
    (hslot : t.slot = s.slot) (hw : t.ptcWindow gloas = s.ptcWindow gloas) (slot : Consensus.Slot) :
    getPtc config t gloas slot = getPtc config s gloas slot := by
  unfold getPtc ptcWindowPosition getCurrentEpoch
  rw [hslot, hw]

/-- Each member of each committee of the window is a validator of the registry. -/
def PtcWindowInside (s : BeaconState Preset.mainnet fork) (gloas : .glamsterdam ≤ fork) : Prop :=
  ∀ committee ∈ (s.ptcWindow gloas).elements, ∀ i ∈ committee.toList, i.toNat < s.validators.data.size

/-- The window gives the committee of the slot before the state, with validators as members.

The slot must be from the Gloas fork epoch on. -/
theorem getPtc_previous_slot (config : Config) {s : BeaconState Preset.mainnet fork} (gloas : .glamsterdam ≤ fork)
    (inside : PtcWindowInside s gloas) {slot : Consensus.Slot} (previous : slot.toNat + 1 = s.slot.toNat)
    (forkLe : config.GLOAS_FORK_EPOCH ≤ computeEpochAtSlot Preset.mainnet slot) :
    ∃ committee, getPtc config s gloas slot = .ok committee ∧
      ∀ i ∈ committee.toList, i.toNat < s.validators.data.size := by
  have epochOf : (computeEpochAtSlot Preset.mainnet slot).toNat = slot.toNat / 32 := by
    simp [computeEpochAtSlot, UInt64.toNat_div]
    rfl
  have current : (getCurrentEpoch s).toNat = s.slot.toNat / 32 := getCurrentEpoch_toNat s
  have bound := s.slot.toNat_lt
  have lookahead : Preset.mainnet.MIN_SEED_LOOKAHEAD.toNat = 1 := by decide
  obtain ⟨position, positionOk, positionLt⟩ := ptcWindowPosition_ok_of (config := config) (state := s) (slot := slot)
    (by decide) (by rw [current]; omega) (by decide) forkLe (by rw [current, epochOf]; omega)
    (by rw [current, epochOf]; omega)
  refine ⟨(s.ptcWindow gloas).elements[position.toNat], ?_, inside _ (Vector.getElem_mem _)⟩
  simp only [getPtc, positionOk, bind, Except.bind, Vector.getElem?_eq_getElem positionLt]
  rfl

/-- The committee hypothesis of a Gloas block, from the window before the block.

The previous slot must be in Gloas only when the block carries a payload attestation.
So the first Gloas block is covered when it carries none. -/
theorem payload_committees_from_window (config : Config) {s : BeaconState Preset.mainnet fork}
    (gloas : .glamsterdam ≤ fork) (inside : PtcWindowInside s gloas)
    (atts : List (PayloadAttestation Preset.mainnet))
    (forkLe : atts ≠ [] → ∀ slot : Consensus.Slot, slot.toNat + 1 = s.slot.toNat →
      config.GLOAS_FORK_EPOCH ≤ computeEpochAtSlot Preset.mainnet slot) :
    ∀ att ∈ atts, att.data.slot.toNat + 1 = s.slot.toNat →
      ∃ committee, getPtc config s gloas att.data.slot = .ok committee ∧
        ∀ i ∈ committee.toList, i.toNat < s.validators.data.size :=
  fun _ member previous =>
    getPtc_previous_slot config gloas inside previous (forkLe (List.ne_nil_of_mem member) _ previous)

end LeanLh.Spec
