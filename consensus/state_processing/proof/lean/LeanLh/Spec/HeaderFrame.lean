module

public import LeanLh.Spec.QueuesFit
public import EthLib.Consensus.Transition.ParentPayload

/-!
# The requests of a payload do not read the latest block header

EthLib runs the payload of the parent before the header of a block.
Silver runs the header first, and passes the slot of the parent on.

Each theorem here states that a step commutes with a change of the latest block header.

Source: `Refines/HeaderFrame.lean` of the Silver proof.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz

variable {fork : Fork}

def withHeader (h : BeaconBlockHeader) (s : BeaconState Preset.mainnet fork) : BeaconState Preset.mainnet fork :=
  { s with latestBlockHeader := h }

theorem map_bind_except {ε α β γ : Type} (x : Except ε α) (k : α → Except ε β) (f : β → γ) :
    Except.map f (x >>= k) = x >>= fun a => Except.map f (k a) := by
  cases x <;> rfl

theorem bind_map_except {ε α α' β : Type} (x : Except ε α) (g : α → α') (k : α' → Except ε β) :
    Except.map g x >>= k = x >>= fun a => k (g a) := by
  cases x <;> rfl

theorem map_pure_except {ε α β : Type} (f : α → β) (a : α) :
    Except.map f (pure a : Except ε α) = pure (f a) := rfl

theorem map_ite_except {ε α β : Type} (f : α → β) (c : Prop) [Decidable c] (x y : Except ε α) :
    Except.map f (if c then x else y) = if c then Except.map f x else Except.map f y := by
  split <;> rfl

theorem map_dite_except {ε α β : Type} (f : α → β) (c : Prop) [Decidable c] (x : c → Except ε α)
    (y : ¬ c → Except ε α) :
    Except.map f (if hc : c then x hc else y hc) = if hc : c then Except.map f (x hc) else Except.map f (y hc) := by
  split <;> rfl

theorem liftAccessor_map {α β : Type} (f : α → β) (x : Except AccessorError α) :
    liftAccessor (Except.map f x) = Except.map f (liftAccessor x) := by
  cases x <;> rfl

macro "header_frame" "[" ls:Lean.Parser.Tactic.simpLemma,* "]" : tactic =>
  `(tactic| (simp only [map_bind_except, map_pure_except, map_ite_except, map_dite_except, bind_map_except,
    liftAccessor_map, $ls,*] <;> rfl))

theorem computeExitEpochAndUpdateChurn_withHeader (config : Config) (h : BeaconBlockHeader)
    (s : BeaconState Preset.mainnet fork) (electra : .pectra ≤ fork) (b : Gwei) :
    computeExitEpochAndUpdateChurn config (withHeader h s) electra b =
      (computeExitEpochAndUpdateChurn config s electra b).map (fun p => (withHeader h p.1, p.2)) := by
  unfold computeExitEpochAndUpdateChurn
  header_frame []

theorem computeConsolidationEpochAndUpdateChurn_withHeader (config : Config) (h : BeaconBlockHeader)
    (s : BeaconState Preset.mainnet fork) (electra : .pectra ≤ fork) (b : Gwei) :
    computeConsolidationEpochAndUpdateChurn config (withHeader h s) electra b =
      (computeConsolidationEpochAndUpdateChurn config s electra b).map (fun p => (withHeader h p.1, p.2)) := by
  unfold computeConsolidationEpochAndUpdateChurn
  header_frame []

theorem exitQueue_withHeader (config : Config) (h : BeaconBlockHeader) (s : BeaconState Preset.mainnet fork)
    (b : Gwei) :
    exitEpochAndUpdateChurnAtFork config (withHeader h s) b = (exitEpochAndUpdateChurnAtFork config s b).map (fun p => (withHeader h p.1, p.2)) := by
  unfold exitEpochAndUpdateChurnAtFork
  split
  · exact computeExitEpochAndUpdateChurn_withHeader config h s _ b
  · header_frame []

theorem setValidator_withHeader (h : BeaconBlockHeader) (s : BeaconState Preset.mainnet fork) (i : ValidatorIndex)
    (v : Validator) : (withHeader h s).setValidator i v = (s.setValidator i v).map (withHeader h) := by
  unfold BeaconState.setValidator
  header_frame []

theorem setBalance_withHeader (h : BeaconBlockHeader) (s : BeaconState Preset.mainnet fork) (i : ValidatorIndex)
    (b : Gwei) : (withHeader h s).setBalance i b = (s.setBalance i b).map (withHeader h) := by
  unfold BeaconState.setBalance
  header_frame []

theorem initiateValidatorExit_withHeader (config : Config) (h : BeaconBlockHeader)
    (s : BeaconState Preset.mainnet fork) (i : ValidatorIndex) :
    initiateValidatorExit config (withHeader h s) i = (initiateValidatorExit config s i).map (withHeader h) := by
  unfold initiateValidatorExit
  header_frame [exitQueue_withHeader, setValidator_withHeader]

theorem addPendingDeposit_withHeader (h : BeaconBlockHeader) (s : BeaconState Preset.mainnet fork)
    (electra : .pectra ≤ fork) (d : PendingDeposit) :
    addPendingDeposit (withHeader h s) electra d = (addPendingDeposit s electra d).map (withHeader h) := by
  unfold addPendingDeposit
  header_frame []

theorem processDepositRequest_withHeader (h : BeaconBlockHeader) (s : BeaconState Preset.mainnet fork)
    (electra : .pectra ≤ fork) (r : DepositRequest) :
    processDepositRequest (withHeader h s) electra r = (processDepositRequest s electra r).map (withHeader h) := by
  have hrec : recordDepositRequestsStart (withHeader h s) r.index = withHeader h (recordDepositRequestsStart s r.index) := by
    unfold recordDepositRequestsStart
    simp only [apply_dite (withHeader h), apply_ite (withHeader h)]
    rfl
  unfold processDepositRequest
  simp only [hrec]
  header_frame [addPendingDeposit_withHeader]

theorem requestPartialWithdrawal_withHeader (config : Config) (h : BeaconBlockHeader)
    (s : BeaconState Preset.mainnet fork) (electra : .pectra ≤ fork) (i : ValidatorIndex) (v : Validator)
    (amount owed : Gwei) :
    requestPartialWithdrawal config (withHeader h s) electra i v amount owed =
      (requestPartialWithdrawal config s electra i v amount owed).map (withHeader h) := by
  unfold requestPartialWithdrawal
  header_frame [computeExitEpochAndUpdateChurn_withHeader]

theorem queueExcessActiveBalance_withHeader (h : BeaconBlockHeader) (s : BeaconState Preset.mainnet fork)
    (electra : .pectra ≤ fork) (i : ValidatorIndex) :
    queueExcessActiveBalance (withHeader h s) electra i = (queueExcessActiveBalance s electra i).map (withHeader h) := by
  unfold queueExcessActiveBalance
  header_frame [setBalance_withHeader]

theorem switchToCompoundingValidator_withHeader (h : BeaconBlockHeader) (s : BeaconState Preset.mainnet fork)
    (electra : .pectra ≤ fork) (i : ValidatorIndex) :
    switchToCompoundingValidator (withHeader h s) electra i =
      (switchToCompoundingValidator s electra i).map (withHeader h) := by
  unfold switchToCompoundingValidator
  header_frame [setValidator_withHeader, queueExcessActiveBalance_withHeader]

theorem queueConsolidation_withHeader (config : Config) (h : BeaconBlockHeader) (s : BeaconState Preset.mainnet fork)
    (electra : .pectra ≤ fork) (si : ValidatorIndex) (source : Validator) (ti : ValidatorIndex) :
    queueConsolidation config (withHeader h s) electra si source ti =
      (queueConsolidation config s electra si source ti).map (withHeader h) := by
  unfold queueConsolidation
  header_frame [computeConsolidationEpochAndUpdateChurn_withHeader, setValidator_withHeader]

theorem initiateBuilderExit_withHeader (config : Config) (h : BeaconBlockHeader) (s : BeaconState Preset.mainnet fork)
    (gloas : .glamsterdam ≤ fork) (i : BuilderIndex) :
    initiateBuilderExit config (withHeader h s) gloas i = (initiateBuilderExit config s gloas i).map (withHeader h) := by
  unfold initiateBuilderExit BeaconState.setBuilder
  header_frame []

theorem settleBuilderPayment_withHeader (h : BeaconBlockHeader) (s : BeaconState Preset.mainnet fork)
    (gloas : .glamsterdam ≤ fork) (i : UInt64) :
    settleBuilderPayment (withHeader h s) gloas i = (settleBuilderPayment s gloas i).map (withHeader h) := by
  unfold settleBuilderPayment
  header_frame []

theorem addBuilderToRegistry_withHeader (h : BeaconBlockHeader) (s : BeaconState Preset.mainnet fork)
    (gloas : .glamsterdam ≤ fork) (pk : Cryptography.Bls.BLSPubkey) (version : UInt8) (address : ExecutionAddress) (amount : Gwei)
    (slot : Consensus.Slot) :
    addBuilderToRegistry (withHeader h s) gloas pk version address amount slot =
      (addBuilderToRegistry s gloas pk version address amount slot).map (withHeader h) := by
  unfold addBuilderToRegistry
  header_frame []

theorem processWithdrawalRequest_withHeader (config : Config) (h : BeaconBlockHeader)
    (s : BeaconState Preset.mainnet fork) (electra : .pectra ≤ fork) (r : WithdrawalRequest) :
    processWithdrawalRequest config (withHeader h s) electra r =
      (processWithdrawalRequest config s electra r).map (withHeader h) := by
  obtain ⟨o, ho⟩ : ∃ o, findValidatorByPubkey s r.validatorPubkey = o := ⟨_, rfl⟩
  have ho' : findValidatorByPubkey (withHeader h s) r.validatorPubkey = o := ho
  unfold processWithdrawalRequest
  cases o <;> simp only [ho, ho']
  · header_frame []
  · header_frame [initiateValidatorExit_withHeader, requestPartialWithdrawal_withHeader]

theorem processBuilderExitRequest_withHeader (config : Config) (h : BeaconBlockHeader)
    (s : BeaconState Preset.mainnet fork) (gloas : .glamsterdam ≤ fork) (r : BuilderExitRequest) :
    processBuilderExitRequest config (withHeader h s) gloas r =
      (processBuilderExitRequest config s gloas r).map (withHeader h) := by
  obtain ⟨o, ho⟩ : ∃ o, findBuilderByPubkey s gloas r.pubkey = o := ⟨_, rfl⟩
  have ho' : findBuilderByPubkey (withHeader h s) gloas r.pubkey = o := ho
  unfold processBuilderExitRequest
  cases o <;> simp only [ho, ho']
  · header_frame []
  · header_frame [initiateBuilderExit_withHeader]

theorem processBuilderDepositRequest_withHeader (config : Config) (checks : SignatureChecks) (h : BeaconBlockHeader)
    (s : BeaconState Preset.mainnet fork) (gloas : .glamsterdam ≤ fork) (r : BuilderDepositRequest) :
    processBuilderDepositRequest config checks (withHeader h s) gloas r =
      (processBuilderDepositRequest config checks s gloas r).map (withHeader h) := by
  obtain ⟨o, ho⟩ : ∃ o, findBuilderByPubkey s gloas r.pubkey = o := ⟨_, rfl⟩
  have ho' : findBuilderByPubkey (withHeader h s) gloas r.pubkey = o := ho
  unfold processBuilderDepositRequest
  cases o <;> simp only [ho, ho']
  · header_frame [addBuilderToRegistry_withHeader]
  · header_frame []

theorem processConsolidationRequest_withHeader (config : Config) (h : BeaconBlockHeader)
    (s : BeaconState Preset.mainnet fork) (electra : .pectra ≤ fork) (r : ConsolidationRequest) :
    processConsolidationRequest config (withHeader h s) electra r =
      (processConsolidationRequest config s electra r).map (withHeader h) := by
  obtain ⟨o, ho⟩ : ∃ o, findValidatorByPubkey s r.sourcePubkey = o := ⟨_, rfl⟩
  have ho' : findValidatorByPubkey (withHeader h s) r.sourcePubkey = o := ho
  obtain ⟨p, hp⟩ : ∃ p, findValidatorByPubkey s r.targetPubkey = p := ⟨_, rfl⟩
  have hp' : findValidatorByPubkey (withHeader h s) r.targetPubkey = p := hp
  unfold processConsolidationRequest
  by_cases hsame : (r.sourcePubkey == r.targetPubkey) = true
  · simp only [hsame, ↓reduceIte]
    cases o <;> simp only [ho, ho']
    · header_frame []
    · header_frame [switchToCompoundingValidator_withHeader]
  · simp only [hsame, ↓reduceIte, Bool.false_eq_true]
    cases o <;> cases p <;> simp only [ho, ho', hp, hp']
    all_goals header_frame [queueConsolidation_withHeader]

theorem foldlM_withHeader {α : Type} (f : BeaconState Preset.mainnet fork → α → Except TransitionError (BeaconState Preset.mainnet fork))
    (h : BeaconBlockHeader) (hf : ∀ s a, f (withHeader h s) a = (f s a).map (withHeader h)) (l : List α)
    (s : BeaconState Preset.mainnet fork) :
    l.foldlM f (withHeader h s) = (l.foldlM f s).map (withHeader h) := by
  induction l generalizing s with
  | nil => rfl
  | cons a l ih =>
    simp only [List.foldlM_cons, hf, bind_map_except, map_bind_except, ih]

theorem processParentRequests_withHeader (config : Config) (checks : SignatureChecks) (h : BeaconBlockHeader)
    (s : BeaconState Preset.mainnet fork) (gloas : .glamsterdam ≤ fork)
    (requests : ExecutionRequests Preset.mainnet fork) :
    processParentRequests config checks (withHeader h s) gloas requests =
      (processParentRequests config checks s gloas requests).map (withHeader h) := by
  have electra : .pectra ≤ fork := Nat.le_trans (by decide) gloas
  have h1 := foldlM_withHeader (fun x1 x2 => processDepositRequest x1 electra x2) h
    (fun s a => processDepositRequest_withHeader h s _ a) requests.deposits.data.toList
  have h2 := foldlM_withHeader (fun x1 x2 => processWithdrawalRequest config x1 electra x2) h
    (fun s a => processWithdrawalRequest_withHeader config h s _ a) requests.withdrawals.data.toList
  have h3 := foldlM_withHeader (fun x1 x2 => processConsolidationRequest config x1 electra x2) h
    (fun s a => processConsolidationRequest_withHeader config h s _ a) requests.consolidations.data.toList
  have h4 := foldlM_withHeader (fun x1 x2 => processBuilderDepositRequest config checks x1 gloas x2) h
    (fun s a => processBuilderDepositRequest_withHeader config checks h s gloas a)
    (requests.builderDeposits gloas).data.toList
  have h5 := foldlM_withHeader (fun x1 x2 => processBuilderExitRequest config x1 gloas x2) h
    (fun s a => processBuilderExitRequest_withHeader config h s gloas a) (requests.builderExits gloas).data.toList
  unfold processParentRequests
  simp only [← Array.foldlM_toList, h1, h2, h3, h4, h5, bind_map_except, map_bind_except]

/-- `settleParentPayment`, with the slot of the parent given. -/
def settleParentPaymentAt (state : BeaconState Preset.mainnet fork) (gloas : .glamsterdam ≤ fork)
    (parentSlot : Consensus.Slot) : Except TransitionError (BeaconState Preset.mainnet fork) :=
  match slotPaymentPosition state parentSlot with
  | some position => liftAccessor (settleBuilderPayment state gloas position)
  | none =>
    let parentBid := state.latestExecutionPayloadBid gloas
    if 0 < parentBid.value then
      let withdrawal : BuilderPendingWithdrawal :=
        ⟨parentBid.feeRecipient, parentBid.value, parentBid.builderIndex⟩
      let withdrawals := (state.builderPendingWithdrawals gloas).data.push withdrawal
      .ok { state with builderPendingWithdrawals := fun _ => ⟨withdrawals⟩ }
    else .ok state

theorem settleParentPaymentAt_self (s : BeaconState Preset.mainnet fork) (gloas : .glamsterdam ≤ fork) :
    settleParentPaymentAt s gloas s.latestBlockHeader.slot = settleParentPayment s gloas := rfl

theorem settleParentPaymentAt_withHeader (h : BeaconBlockHeader) (s : BeaconState Preset.mainnet fork)
    (gloas : .glamsterdam ≤ fork) (parentSlot : Consensus.Slot) :
    settleParentPaymentAt (withHeader h s) gloas parentSlot =
      (settleParentPaymentAt s gloas parentSlot).map (withHeader h) := by
  obtain ⟨o, ho⟩ : ∃ o, slotPaymentPosition s parentSlot = o := ⟨_, rfl⟩
  have ho' : slotPaymentPosition (withHeader h s) parentSlot = o := ho
  unfold settleParentPaymentAt
  cases o <;> simp only [ho, ho']
  · header_frame []
  · header_frame [settleBuilderPayment_withHeader]

/-- `applyParentExecutionPayload`, with the slot of the parent given. -/
def applyParentExecutionPayloadAt (config : Config) (checks : SignatureChecks)
    (state : BeaconState Preset.mainnet fork) (gloas : .glamsterdam ≤ fork)
    (requests : ExecutionRequests Preset.mainnet fork) (parentSlot : Consensus.Slot) :
    Except TransitionError (BeaconState Preset.mainnet fork) := do
  let parentBid := state.latestExecutionPayloadBid gloas
  checkCount requests.withdrawals.data.size Preset.mainnet.MAX_WITHDRAWAL_REQUESTS_PER_PAYLOAD
  checkCount requests.consolidations.data.size Preset.mainnet.MAX_CONSOLIDATION_REQUESTS_PER_PAYLOAD
  checkCount (requests.builderDeposits gloas).data.size Preset.mainnet.MAX_BUILDER_DEPOSIT_REQUESTS_PER_PAYLOAD
  checkCount (requests.builderExits gloas).data.size Preset.mainnet.MAX_BUILDER_EXIT_REQUESTS_PER_PAYLOAD
  let state ← settleParentPaymentAt state gloas parentSlot
  let state ← processParentRequests config checks state gloas requests
  let bits ← liftAccessor (writeCircular (state.executionPayloadAvailability gloas).bits parentSlot true)
  return { state with
    executionPayloadAvailability := fun _ => ⟨bits⟩
    latestBlockHash := fun _ => parentBid.blockHash }

theorem applyParentExecutionPayloadAt_self (config : Config) (checks : SignatureChecks)
    (s : BeaconState Preset.mainnet fork) (gloas : .glamsterdam ≤ fork)
    (requests : ExecutionRequests Preset.mainnet fork) :
    applyParentExecutionPayloadAt config checks s gloas requests s.latestBlockHeader.slot =
      applyParentExecutionPayload config checks s gloas requests := rfl

theorem applyParentExecutionPayloadAt_withHeader (config : Config) (checks : SignatureChecks) (h : BeaconBlockHeader)
    (s : BeaconState Preset.mainnet fork) (gloas : .glamsterdam ≤ fork)
    (requests : ExecutionRequests Preset.mainnet fork) (parentSlot : Consensus.Slot) :
    applyParentExecutionPayloadAt config checks (withHeader h s) gloas requests parentSlot =
      (applyParentExecutionPayloadAt config checks s gloas requests parentSlot).map (withHeader h) := by
  unfold applyParentExecutionPayloadAt
  header_frame [settleParentPaymentAt_withHeader, processParentRequests_withHeader]

/-- `processParentExecutionPayload`, with the slot of the parent given. -/
def processParentExecutionPayloadAt (config : Config) (checks : SignatureChecks)
    (state : BeaconState Preset.mainnet fork) (gloas : .glamsterdam ≤ fork)
    (body : BeaconBlockBody Preset.mainnet fork) (parentSlot : Consensus.Slot) :
    Except TransitionError (BeaconState Preset.mainnet fork) := do
  let bid := (body.signedExecutionPayloadBid gloas).message
  let parentBid := state.latestExecutionPayloadBid gloas
  let requests := body.parentExecutionRequests gloas
  if bid.parentBlockHash ≠ parentBid.blockHash then
    ensure (requests.isEmpty gloas) (.parentRequestsNotEmpty (requests.count gloas))
    return state
  let root ← liftSsz (SszType.hashTreeRoot requests)
  ensure (root = parentBid.executionRequestsRoot) (.wrongParentRequestsRoot root parentBid.executionRequestsRoot)
  applyParentExecutionPayloadAt config checks state gloas requests parentSlot

theorem processParentExecutionPayloadAt_self (config : Config) (checks : SignatureChecks)
    (s : BeaconState Preset.mainnet fork) (gloas : .glamsterdam ≤ fork) (body : BeaconBlockBody Preset.mainnet fork) :
    processParentExecutionPayloadAt config checks s gloas body s.latestBlockHeader.slot =
      processParentExecutionPayload config checks s gloas body := rfl

theorem processParentExecutionPayloadAt_withHeader (config : Config) (checks : SignatureChecks)
    (h : BeaconBlockHeader) (s : BeaconState Preset.mainnet fork) (gloas : .glamsterdam ≤ fork)
    (body : BeaconBlockBody Preset.mainnet fork) (parentSlot : Consensus.Slot) :
    processParentExecutionPayloadAt config checks (withHeader h s) gloas body parentSlot =
      (processParentExecutionPayloadAt config checks s gloas body parentSlot).map (withHeader h) := by
  unfold processParentExecutionPayloadAt
  header_frame [applyParentExecutionPayloadAt_withHeader]

/-- A run with the slot of the parent given is a run of EthLib from a state with a header at that slot.

So each fact that EthLib proves of `processParentExecutionPayload` holds of the run. -/
theorem processParentExecutionPayloadAt_ok {config : Config} {checks : SignatureChecks}
    {s t : BeaconState Preset.mainnet fork} {gloas : .glamsterdam ≤ fork} {body : BeaconBlockBody Preset.mainnet fork}
    {parentSlot : Consensus.Slot}
    (ok : processParentExecutionPayloadAt config checks s gloas body parentSlot = .ok t) (h : BeaconBlockHeader)
    (hslot : h.slot = parentSlot) :
    processParentExecutionPayload config checks (withHeader h s) gloas body = .ok (withHeader h t) ∧
      t.latestBlockHeader = s.latestBlockHeader := by
  constructor
  · rw [← processParentExecutionPayloadAt_self]
    show processParentExecutionPayloadAt config checks (withHeader h s) gloas body h.slot = _
    rw [processParentExecutionPayloadAt_withHeader, hslot, ok]
    rfl
  · have hself := processParentExecutionPayloadAt_withHeader config checks s.latestBlockHeader s gloas body parentSlot
    have hs : withHeader s.latestBlockHeader s = s := rfl
    rw [hs, ok] at hself
    have ht : t = withHeader s.latestBlockHeader t := by simpa [Except.map] using hself
    rw [ht]
    rfl

end LeanLh.Spec
