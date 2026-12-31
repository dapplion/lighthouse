module

public import LeanLh.Spec.EpochBridge
public import LeanLh.Spec.Lemmas
public import LeanLh.Spec.Registry
public import LeanLh.Spec.VoluntaryExits
public import EthLib.Base.Proofs.ByteOrder
public import EthLib.Base.Proofs.Uint64
public import EthLib.Consensus.Proofs.Containers.Misc
public import EthLib.Consensus.Proofs.Signing
public import EthLib.Consensus.Proofs.Transition.ActiveKept
public import EthLib.Consensus.Proofs.Transition.EffectiveKept
public import EthLib.Consensus.Proofs.Transition.EpochDecomposition
public import EthLib.Consensus.Proofs.Transition.EpochJustification
public import EthLib.Consensus.Proofs.Transition.EpochPending
public import EthLib.Consensus.Proofs.Transition.InactivityLeakVoter
public import EthLib.Consensus.Proofs.Transition.Operations
public import EthLib.Consensus.Proofs.Transition.RegistryLifecycle
public import EthLib.Consensus.Proofs.Transition.Requests
public import EthLib.Consensus.Proofs.Transition.Totality.Inactivity
public import EthLib.Consensus.Proposers
public import EthLib.Consensus.Transition.StateTransition

/-!
# Requests of the execution layer

`RequestStep` is what each request keeps of the state: the slot, activity in the current epoch and the keys.
The `*Bytes` definitions are SSZ encodings, used by `EncodersSerialize`.

Source: `Refines/ExecutionRequests.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz
open EthLib.Base.Uint64

/-- The SSZ encoding of a deposit request: the key, the credentials, the amount in 8 little-endian bytes, the
signature, then the index in 8 little-endian bytes. -/
def depositRequestBytes (d : DepositRequest) : List UInt8 :=
  d.pubkey.bytes.toList ++ d.withdrawalCredentials.toList ++ (ByteOrder.toLE 8 d.amount.toNat).toList ++
    d.signature.toList ++ (ByteOrder.toLE 8 d.index.toNat).toList

section Step

variable {fork : Fork}

/-- What a request keeps of the state, as a later request of the same block reads it. -/
structure RequestStep (s st : BeaconState Preset.mainnet fork) : Prop where
  slot : st.slot = s.slot
  size : st.validators.data.size = s.validators.data.size
  active : ActiveKept (getCurrentEpoch s) s st
  effective : ∀ i, effectiveAt ⟨fork, st⟩ i = effectiveAt ⟨fork, s⟩ i
  keys : validatorKeys st = validatorKeys s

theorem RequestStep.refl (s : BeaconState Preset.mainnet fork) : RequestStep s s :=
  ⟨rfl, rfl, ActiveKept.refl _ _, fun _ => rfl, rfl⟩

theorem RequestStep.epoch_eq {s st : BeaconState Preset.mainnet fork} (h : RequestStep s st) :
    getCurrentEpoch st = getCurrentEpoch s := by
  unfold getCurrentEpoch
  rw [h.slot]

theorem RequestStep.trans {s st st' : BeaconState Preset.mainnet fork} (h1 : RequestStep s st)
    (h2 : RequestStep st st') : RequestStep s st' where
  slot := h2.slot.trans h1.slot
  size := h2.size.trans h1.size
  active := h1.active.trans (h1.epoch_eq ▸ h2.active)
  effective i := (h2.effective i).trans (h1.effective i)
  keys := h2.keys.trans h1.keys

theorem keys_initiate {config : Config} {st st' : BeaconState Preset.mainnet fork} {idx : ValidatorIndex}
    (h : initiateValidatorExit config st idx = .ok st') : validatorKeys st' = validatorKeys st := by
  obtain ⟨v, found, ⟨_, rfl⟩ | ⟨_, queued, ee, we, queue, _, set⟩⟩ := initiateValidatorExit_ok h
  · rfl
  · obtain ⟨left, earliest, rfl⟩ := exitEpochAndUpdateChurnAtFork_eq queue
    have keys := validatorKeys_setValidator set found rfl
    exact keys

theorem requestStep_initiate {config : Config} {st st' : BeaconState Preset.mainnet fork} {idx : ValidatorIndex}
    (h : initiateValidatorExit config st idx = .ok st') : RequestStep st st' :=
  let e := exitStep_initiate h
  ⟨e.slot, e.size, e.active, e.effective, keys_initiate h⟩

end Step

theorem requestStep_pendingDeposits {fork : Fork} (t : BeaconState Preset.mainnet fork)
    (x : .pectra ≤ fork → PendingDeposits Preset.mainnet fork) : RequestStep t { t with pendingDeposits := x } :=
  ⟨rfl, rfl, fun _ _ _ => rfl, fun _ => rfl, rfl⟩

theorem recordDepositRequestsStart_fulu {fork : Fork} (s : BeaconState Preset.mainnet fork) (fulu : .fusaka ≤ fork)
    (i : UInt64) : recordDepositRequestsStart s i = s := by
  unfold recordDepositRequestsStart
  exact dite_eq_right fun h => Nat.lt_irrefl _ (Nat.lt_of_lt_of_le h.2 fulu)

theorem processDepositRequest_fulu {fork : Fork} (s : BeaconState Preset.mainnet fork) (electra : .pectra ≤ fork)
    (fulu : .fusaka ≤ fork) (req : DepositRequest)
    (hfit : fork < .glamsterdam →
      (s.pendingDeposits electra).data.size + 1 ≤ Preset.mainnet.PENDING_DEPOSITS_LIMIT.toNat) :
    processDepositRequest s electra req = .ok { s with pendingDeposits := fun _ =>
      ⟨(s.pendingDeposits electra).data.push ⟨req.pubkey, req.withdrawalCredentials, req.amount, req.signature,
        s.slot⟩, withinBound_forkLimit_none fun before => by simpa using hfit before⟩ } := by
  show liftAccessor (addPendingDeposit (recordDepositRequestsStart s req.index) electra _) = _
  rw [recordDepositRequestsStart_fulu s fulu]
  unfold liftAccessor addPendingDeposit appendWithinLimit
  rw [dite_eq_left (withinBound_forkLimit_none hfit)]
  rfl

/-- The SSZ encoding of a withdrawal request: the source address, the key, then the amount in 8 little-endian
bytes. -/
def withdrawalRequestBytes (r : WithdrawalRequest) : List UInt8 :=
  r.sourceAddress.toList ++ r.validatorPubkey.bytes.toList ++ (ByteOrder.toLE 8 r.amount.toNat).toList

/-- Aeneas copies the code after an early return into both branches of a test before it. -/
theorem ite_dup {α : Type} (a b : Prop) [Decidable a] [Decidable b] (x y : α) :
    (if a then (if b then x else y) else x) = if a ∧ ¬ b then y else x := by
  by_cases ha : a <;> by_cases hb : b <;> simp [ha, hb]

theorem append_fits {fork switch : Fork} {α : Type} {limit : Nat} (list : ForkList switch fork α limit none)
    (fits : fork < switch → list.data.size + 1 ≤ limit) (item : α) :
    appendWithinLimit list item = .ok
      ⟨list.data.push item, withinBound_forkLimit_none fun before => by simpa using fits before⟩ :=
  dite_eq_left_of_eq_true (eq_true (withinBound_forkLimit_none fits))

/-- The SSZ encoding of a consolidation request: the source address, then the source and target keys. -/
def consolidationRequestBytes (r : ConsolidationRequest) : List UInt8 :=
  r.sourceAddress.toList ++ r.sourcePubkey.bytes.toList ++ r.targetPubkey.bytes.toList

theorem keys_put {fork : Fork} (st : BeaconState Preset.mainnet fork) (k : Nat) (h : k < st.validators.data.size)
    (w : Validator) (hw : w.pubkey = st.validators.data[k].pubkey) :
    validatorKeys (st.putValidator k h w) = validatorKeys st := by
  unfold validatorKeys
  show (st.validators.data.set k w h).toList.map _ = _
  rw [Array.toList_set, List.map_set, hw]
  apply List.ext_getElem (by simp)
  intro j h1 h2
  simp only [List.getElem_set, List.getElem_map, Array.getElem_toList]
  split <;> simp_all

theorem requestStep_put {fork : Fork} (st : BeaconState Preset.mainnet fork) (k : Nat)
    (h : k < st.validators.data.size) (w : Validator) (hkey : w.pubkey = st.validators.data[k].pubkey)
    (heff : w.effectiveBalance = st.validators.data[k].effectiveBalance)
    (hact : ∀ epoch ≤ getCurrentEpoch st, isActiveValidator w epoch = isActiveValidator st.validators.data[k] epoch) :
    RequestStep st (st.putValidator k h w) :=
  ⟨rfl, putValidator_size _ _ _ _, activeKept_put _ _ _ _ _ hact, effectiveAt_put _ _ _ _ heff, keys_put _ _ _ _ hkey⟩

theorem getValidator_put {fork : Fork} (st : BeaconState Preset.mainnet fork) (index : ValidatorIndex)
    (h : index.toNat < st.validators.data.size) (w : Validator) :
    getValidator (st.putValidator index.toNat h w) index = .ok w := by
  unfold getValidator
  rw [putValidator_getElem?, ite_eq_left rfl]

/-- The SSZ encoding of a block's execution requests.
The byte offset of each list comes first, in 4 little-endian bytes, then the three lists. -/
def executionRequestsBytes (ds : List DepositRequest) (ws : List WithdrawalRequest)
    (cs : List ConsolidationRequest) : List UInt8 :=
  let d := (ds.map depositRequestBytes).flatten
  let w := (ws.map withdrawalRequestBytes).flatten
  let c := (cs.map consolidationRequestBytes).flatten
  (ByteOrder.toLE 4 12).toList ++ (ByteOrder.toLE 4 (12 + d.length)).toList ++
    (ByteOrder.toLE 4 (12 + d.length + w.length)).toList ++ d ++ w ++ c

theorem flatten_map_length {α : Type} (g : α → List UInt8) (n : Nat) (hg : ∀ x, (g x).length = n) (L : List α) :
    (L.map g).flatten.length = n * L.length := by
  rw [List.length_flatten, List.map_map]
  simp [Function.comp_def, hg, Nat.mul_comm]

theorem take_drop_mid {α : Type} (p m q : List α) (k n : Nat) (hk : k = p.length) (hn : n = m.length) :
    ((p ++ m ++ q).drop k).take n = m := by
  subst hk hn
  simp

section Frame

variable {fork : Fork}

theorem pendingDeposits_initiate {config : Config} {st st' : BeaconState Preset.mainnet fork} {idx : ValidatorIndex}
    (h : initiateValidatorExit config st idx = .ok st') : st'.pendingDeposits = st.pendingDeposits := by
  obtain ⟨_, _, ⟨_, rfl⟩ | ⟨_, _, _, _, queue, _, set⟩⟩ := initiateValidatorExit_ok h
  · rfl
  · obtain ⟨_, _, rfl⟩ := exitEpochAndUpdateChurnAtFork_eq queue
    obtain ⟨_, rfl⟩ := setValidator_ok set
    rfl

theorem pendingDeposits_withdrawalRequest {config : Config} {st st' : BeaconState Preset.mainnet fork}
    {electra : .pectra ≤ fork} {request : WithdrawalRequest}
    (h : processWithdrawalRequest config st electra request = .ok st') : st'.pendingDeposits = st.pendingDeposits := by
  rcases withdrawalRequest_cases h with rfl | ⟨_, _, _, exited⟩ | ⟨_, _, _, _, withdrawn⟩
  · rfl
  · exact pendingDeposits_initiate exited
  · simp only [requestPartialWithdrawal, bind_ok_iff, liftAccessor_ok, pure, Except.pure] at withdrawn
    obtain ⟨_, _, _, _, withdrawn⟩ := withdrawn
    split at withdrawn
    · simp only [bind_ok_iff, liftAccessor_ok, Except.ok.injEq] at withdrawn
      obtain ⟨⟨_, _⟩, churned, _, _, _, _, rfl⟩ := withdrawn
      obtain ⟨_, ⟨⟩⟩ := computeExitEpochAndUpdateChurn_steps churned
      rfl
    · cases withdrawn
      rfl

theorem pendingDeposits_withdrawalRequests {config : Config} {electra : .pectra ≤ fork}
    {reqs : List WithdrawalRequest} {st st' : BeaconState Preset.mainnet fork}
    (h : reqs.foldlM (fun t r => processWithdrawalRequest config t electra r) st = .ok st') :
    st'.pendingDeposits = st.pendingDeposits :=
  foldlM_ok_invariant (fun t => t.pendingDeposits = st.pendingDeposits)
    (fun _ _ _ hb ok => (pendingDeposits_withdrawalRequest ok).trans hb) rfl h

end Frame

end LeanLh.Spec
