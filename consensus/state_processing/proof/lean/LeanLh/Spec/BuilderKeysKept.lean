module

public import LeanLh.Spec.AttestationBlock
public import LeanLh.Spec.EpochBridge
public import LeanLh.Spec.EpochTargetBefore
public import LeanLh.Spec.Lemmas
public import LeanLh.Spec.PtcWindowKept
public import LeanLh.Spec.TargetKept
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
public import EthLib.Consensus.Proofs.Transition.BalanceNotRaised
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
public import EthLib.Consensus.Proofs.Transition.EpochRewards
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
public import EthLib.Consensus.Proofs.Transition.SlashingsHistory
public import EthLib.Consensus.Proofs.Transition.StateTransition
public import EthLib.Consensus.Proofs.Transition.SyncAggregate
public import EthLib.Consensus.Proofs.Transition.Totality.Bound
public import EthLib.Consensus.Proofs.Transition.Totality.ChainBlock
public import EthLib.Consensus.Proofs.Transition.Totality.EpochBounds
public import EthLib.Consensus.Proofs.Transition.Totality.Inactivity
public import EthLib.Consensus.Proofs.Transition.Totality.Justification
public import EthLib.Consensus.Proofs.Transition.Totality.PendingDeposits
public import EthLib.Consensus.Proofs.Transition.Totality.PotentialSteps
public import EthLib.Consensus.Proofs.Transition.Totality.RegistryLoad
public import EthLib.Consensus.Proofs.Transition.Totality.RegistryLoadBlock
public import EthLib.Consensus.Proofs.Transition.Totality.RegistryLoadChain
public import EthLib.Consensus.Proofs.Transition.Totality.Rewards
public import EthLib.Consensus.Proofs.Transition.Totality.Shape
public import EthLib.Consensus.Proofs.Transition.Totality.SlashValidator
public import EthLib.Consensus.Proofs.Transition.Totality.Supply
public import EthLib.Consensus.Proofs.Transition.Totality.SupplyBlock
public import EthLib.Consensus.Proofs.Transition.Upgrade
public import EthLib.Consensus.Proofs.Transition.ValidatorCaps
public import EthLib.Consensus.Proofs.Transition.Withdrawals
public import EthLib.Consensus.Proofs.Transition.WithdrawalsPass
public import EthLib.Consensus.Proposers
public import EthLib.Consensus.Transition.BuilderRequests
public import EthLib.Consensus.Transition.ForkBoundary
public import EthLib.Consensus.Transition.ParentPayload
public import EthLib.Consensus.Transition.StateTransition
public import EthLib.Cryptography.Bls.Signatures
public import EthLib.Serialization.Proofs.Ssz.Merkle.Hasher
public import EthLib.Serialization.Proofs.Ssz.Merkle.Tree
public import EthLib.Serialization.Proofs.Ssz.Typed.Rooted

/-!
# The payload of the parent keeps the keys of the older builders

A builder deposit can reuse the index of a builder, and the new builder then has a deposit epoch of now.

Source: `Refines/BuilderKeysKept.lean` of the Silver proof.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz

variable {fork : Fork} {config : Config} {checks : SignatureChecks} {gloas : .glamsterdam ≤ fork}

/-- A step that keeps the key of each builder whose deposit is older than the current epoch.

A builder deposit can reuse an index, and the new builder then has the current epoch as its deposit epoch. -/
def BuilderKeysKept (gloas : .glamsterdam ≤ fork) (s t : BeaconState Preset.mainnet fork) : Prop :=
  t.slot = s.slot ∧ ∀ (i : Nat) (b : Builder), (t.builders gloas).data[i]? = some b →
    b.depositEpoch < getCurrentEpoch s →
    ∃ b0 : Builder, (s.builders gloas).data[i]? = some b0 ∧ b0.pubkey = b.pubkey ∧ b0.depositEpoch = b.depositEpoch

theorem BuilderKeysKept.refl (s : BeaconState Preset.mainnet fork) : BuilderKeysKept gloas s s :=
  ⟨rfl, fun _ b found _ => ⟨b, found, rfl, rfl⟩⟩

theorem BuilderKeysKept.trans {a b c : BeaconState Preset.mainnet fork} (one : BuilderKeysKept gloas a b)
    (two : BuilderKeysKept gloas b c) : BuilderKeysKept gloas a c := by
  refine ⟨two.1.trans one.1, fun i builder found older => ?_⟩
  have epoch : getCurrentEpoch b = getCurrentEpoch a := by
    unfold getCurrentEpoch
    rw [one.1]
  obtain ⟨middle, foundMiddle, key, deposit⟩ := two.2 i builder found (epoch ▸ older)
  obtain ⟨first, foundFirst, key0, deposit0⟩ := one.2 i middle foundMiddle (deposit ▸ older)
  exact ⟨first, foundFirst, key0.trans key, deposit0.trans deposit⟩

theorem BuilderKeysKept.of_frame {s t : BeaconState Preset.mainnet fork} (frame : BuilderFrame s t) :
    BuilderKeysKept gloas s t :=
  ⟨frame.slot, fun _ b found _ => ⟨b, by rw [← frame.builders]; exact found, rfl, rfl⟩⟩

/-- A write keeps the keys when it keeps the key and the deposit epoch, or writes a builder of the current epoch. -/
theorem builderKeysKept_putBuilder {s : BeaconState Preset.mainnet fork} {index : Nat}
    (inside : index < (s.builders gloas).data.size) {builder : Builder}
    (same : (builder.pubkey = ((s.builders gloas).data[index]).pubkey ∧
        builder.depositEpoch = ((s.builders gloas).data[index]).depositEpoch) ∨
      ¬ builder.depositEpoch < getCurrentEpoch s) :
    BuilderKeysKept gloas s (s.putBuilder gloas index inside builder) := by
  refine ⟨rfl, fun i b found older => ?_⟩
  have written : ((s.builders gloas).data.set index builder inside)[i]? = some b := found
  rw [Array.getElem?_set] at written
  by_cases here : index = i
  · subst here
    simp only [↓reduceIte] at written
    cases Option.some.inj written
    rcases same with ⟨key, deposit⟩ | newer
    · exact ⟨_, Array.getElem?_eq_getElem inside, key.symm, deposit.symm⟩
    · exact absurd older newer
  · simp only [here, ↓reduceIte] at written
    exact ⟨b, written, rfl, rfl⟩

theorem builderKeysKept_depositRequest {s t : BeaconState Preset.mainnet fork} {request : BuilderDepositRequest}
    (computed : processBuilderDepositRequest config checks s gloas request = .ok t) : BuilderKeysKept gloas s t := by
  by_cases credential : isBuilderWithdrawalCredential request.withdrawalCredentials = true
  · cases found : findBuilderByPubkey s gloas request.pubkey with
    | some index =>
      simp only [processBuilderDepositRequest, credential, found, Bool.true_eq_false, ↓reduceIte] at computed
      obtain ⟨_, _, computed⟩ := bind_ok_iff.mp computed
      split at computed
      all_goals
        obtain ⟨withdrawableEpoch, -, rest⟩ := bind_ok_iff.mp computed
        obtain ⟨balance, -, kept⟩ := bind_ok_iff.mp rest
        cases Except.ok.inj kept
        exact builderKeysKept_putBuilder index.isLt (.inl ⟨rfl, rfl⟩)
    | none =>
      simp only [processBuilderDepositRequest, credential, found, Bool.true_eq_false, ↓reduceIte] at computed
      obtain ⟨valid, -, rest⟩ := bind_ok_iff.mp computed
      split at rest
      · simp only [addBuilderToRegistry, bind_ok_iff, pure, Except.pure] at rest
        obtain ⟨_, _, rest⟩ := rest
        split at rest
        · cases Except.ok.inj rest
          exact builderKeysKept_putBuilder _ (.inr (UInt64.lt_irrefl _))
        · cases Except.ok.inj rest
          rename_i outside
          refine ⟨rfl, fun i b found older => ?_⟩
          have pushed : ((s.builders gloas).data.push _)[i]? = some b := found
          rw [Array.getElem?_push] at pushed
          by_cases last : i = (s.builders gloas).data.size
          · simp only [last, ↓reduceIte] at pushed
            cases Option.some.inj pushed
            exact absurd older (UInt64.lt_irrefl _)
          · simp only [last, ↓reduceIte] at pushed
            exact ⟨b, pushed, rfl, rfl⟩
      · cases Except.ok.inj rest
        exact BuilderKeysKept.refl _
  · have same := processBuilderDepositRequest_of_not_builder (config := config) (checks := checks) (state := s)
      (gloas := gloas) (request := request) (by simpa using credential)
    rw [same] at computed
    cases Except.ok.inj computed
    exact BuilderKeysKept.refl _

theorem builderKeysKept_exitRequest {s t : BeaconState Preset.mainnet fork} {request : BuilderExitRequest}
    (computed : processBuilderExitRequest config s gloas request = .ok t) : BuilderKeysKept gloas s t := by
  rcases processBuilderExitRequest_cases computed with rfl | ⟨_, _, _, _, _, exited⟩
  · exact BuilderKeysKept.refl _
  · obtain ⟨inside, _, rfl⟩ := initiateBuilderExit_eq_ok_iff.mp exited
    exact builderKeysKept_putBuilder inside (.inl ⟨rfl, rfl⟩)

/-- The payload of the parent keeps the key of each builder whose deposit is older than the current epoch.

A bid passes only for a builder whose deposit epoch is finalized.
So the key that Silver reads before the payload of the parent is the key that EthLib reads after it. -/
theorem builderKeysKept_parentPayload {s t : BeaconState Preset.mainnet fork}
    {body : BeaconBlockBody Preset.mainnet fork}
    (computed : processParentExecutionPayload config checks s gloas body = .ok t) : BuilderKeysKept gloas s t := by
  rcases processParentExecutionPayload_ok computed with ⟨-, -, rfl⟩ |
    ⟨-, settled, _, _, consolidated, builderDeposited, exited, _, settledOk, depositsOk, withdrawalsOk,
      consolidationsOk, buildersOk, exitsOk, -, rfl⟩
  · exact BuilderKeysKept.refl _
  have paid : BuilderKeysKept gloas s settled := by
    rw [settleParentPayment_eq settledOk]
    exact ⟨rfl, fun _ b found _ => ⟨b, found, rfl, rfl⟩⟩
  have requests : BuilderKeysKept gloas settled consolidated :=
    .of_frame (builderFrame_validatorRequests depositsOk withdrawalsOk consolidationsOk)
  have deposited := foldlM_ok_rel (BuilderKeysKept gloas) BuilderKeysKept.refl (fun one two => one.trans two)
    (fun _ _ _ ok => builderKeysKept_depositRequest ok) buildersOk
  have left := foldlM_ok_rel (BuilderKeysKept gloas) BuilderKeysKept.refl (fun one two => one.trans two)
    (fun _ _ _ ok => builderKeysKept_exitRequest ok) exitsOk
  have whole := paid.trans (requests.trans (deposited.trans left))
  exact ⟨whole.1, whole.2⟩

end LeanLh.Spec
