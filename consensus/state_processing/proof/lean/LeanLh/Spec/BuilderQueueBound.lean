module

public import LeanLh.Spec.SlotsWalk
public import EthLib.Consensus.Proofs.Transition.BuilderDebtSlots
import EthLib.Consensus.Proofs.Transition.BuilderPayments
import EthLib.Consensus.Proofs.Transition.PaymentReleaseWithdrawals
import EthLib.Consensus.Proofs.Transition.PayloadInputs
import EthLib.Consensus.Proofs.Transition.Upgrade
import EthLib.Consensus.Proofs.Transition.BuilderDebtBid
import EthLib.Consensus.Proofs.Transition.BuilderDebtOperations
import EthLib.Consensus.Proofs.Transition.SyncAggregate
import LeanLh.Spec.GloasProcessWithdrawals
import LeanLh.Spec.ParentPayloadFrame

/-!
# The queue of builder withdrawals grows by at most two entries for each slot

An epoch adds at most one entry for each of its 32 slots, and a block at most one. The upgrade to Gloas starts
with an empty queue. So the slot bounds the length of the queue, and the queue has room for one more entry for each
slot below `2 ^ 62`.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus

variable {fork : Fork} {config : Config} {checks : SignatureChecks}

/-- From Gloas, the queue has at most 32 entries for each epoch before the state, and one for each slot up to the
latest block. It says nothing before Gloas. -/
def BuilderQueueBound (s : BeaconState Preset.mainnet fork) : Prop :=
  ∀ gloas : .glamsterdam ≤ fork, (s.builderPendingWithdrawals gloas).data.size ≤
    32 * (s.slot.toNat / 32) + s.latestBlockHeader.slot.toNat

/-- The queue has room for one more entry. -/
theorem BuilderQueueBound.room {s : BeaconState Preset.mainnet fork} (held : BuilderQueueBound s)
    (gloas : .glamsterdam ≤ fork) (header : s.latestBlockHeader.slot ≤ s.slot) (small : s.slot.toNat < 2 ^ 62) :
    (s.builderPendingWithdrawals gloas).data.size + 1 < 2 ^ 64 := by
  have bound := held gloas
  have := UInt64.le_iff_toNat_le.mp header
  omega

/-- One slot, with its epoch transition, keeps the bound. -/
theorem builderQueueBound_advanceSlot {s t : BeaconState Preset.mainnet fork}
    (ok : advanceSlot config checks s = .ok t) (held : BuilderQueueBound s) : BuilderQueueBound t := by
  intro gloas
  have bound := held gloas
  obtain ⟨next, cached, moved, -, first, ⟨-, rfl⟩ | ⟨start, pending, paid, -, before, paidOk, tail⟩⟩ :=
    advanceSlot_builderSplit (gloas := gloas) ok
  · show (cached.builderPendingWithdrawals gloas).data.size ≤
      32 * (next.toNat / 32) + cached.latestBlockHeader.slot.toNat
    rw [first.withdrawals, first.headerSlot]
    omega
  · obtain ⟨quorum, -, queue, -⟩ := processBuilderPendingPayments_spec paidOk
    have released : (releasedPayments (pending.builderPendingPayments gloas).elements.toList
        Preset.mainnet.SLOTS_PER_EPOCH.toNat quorum).length ≤ 32 := by
      unfold releasedPayments
      rw [List.length_map]
      refine Nat.le_trans (List.length_filter_le _ _) ?_
      rw [List.length_take]
      exact Nat.min_le_left _ _
    have lengths := congrArg List.length queue
    simp only [List.length_append, Array.length_toList] at lengths
    have header : paid.latestBlockHeader = pending.latestBlockHeader := by
      unfold processBuilderPendingPayments at paidOk
      obtain ⟨_, -, rest⟩ := bind_ok_iff.mp paidOk
      cases rest
      rfl
    have slotEq : t.slot = next := tail.slot
    have headerEq : t.latestBlockHeader.slot = paid.latestBlockHeader.slot := tail.headerSlot
    have queueEq : t.builderPendingWithdrawals = paid.builderPendingWithdrawals := tail.withdrawals
    have boundary : next.toNat % 32 = 0 := by
      have := congrArg UInt64.toNat start
      rwa [UInt64.toNat_mod] at this
    rw [queueEq, slotEq, headerEq, header, before.headerSlot, first.headerSlot, lengths, before.withdrawals,
      first.withdrawals]
    omega

/-- The upgrade to Gloas starts with an empty queue, and the upgrade to Heze keeps the queue. -/
theorem builderQueueBound_upgradeNext {pre : ForkedBeaconState Preset.mainnet}
    {post : {post : ForkedBeaconState Preset.mainnet // pre.fork < post.fork}} (fulu : .fusaka ≤ pre.fork)
    (ok : upgradeNext config checks pre = .ok post) (held : BuilderQueueBound pre.state) :
    BuilderQueueBound post.val.state := by
  obtain ⟨preFork, preState⟩ := pre
  dsimp only at fulu
  cases preFork <;>
    simp only [upgradeNext, bind_ok_iff, pure, Except.pure, Except.ok.injEq, throw, throwThe, MonadExceptOf.throw,
      reduceCtorEq] at ok
  all_goals try exact absurd fulu (by decide)
  · obtain ⟨_, upgraded, rfl⟩ := ok
    intro _
    have empty := (upgradeToGloas_builderFields upgraded).2.1
    show ((_ : BeaconState Preset.mainnet .glamsterdam).builderPendingWithdrawals (by decide)).data.size ≤ _
    rw [empty]
    exact Nat.zero_le _
  · obtain ⟨_, upgraded, rfl⟩ := ok
    obtain rfl := upgradeToHeze_ok_iff.mp upgraded
    intro _
    exact held (Nat.le_refl _)

/-- The slots before a block keep the bound, across epochs and upgrades. -/
theorem builderQueueBound_processSlotsAcross {s t : ForkedBeaconState Preset.mainnet} {slot : Slot}
    (fulu : .fusaka ≤ s.fork) (ok : processSlotsAcross config checks s slot = .ok t)
    (held : BuilderQueueBound s.state) : BuilderQueueBound t.state :=
  (processSlotsAcross_walk (property := fun st => BuilderQueueBound st.state)
    (fun _ step held => builderQueueBound_advanceSlot step held)
    (fun fulu _ step held => builderQueueBound_upgradeNext fulu step held) fulu ok held).2

/-- The payload of the parent adds at most the payment of the parent to the queue. -/
theorem builderQueue_parentPayload {s t : BeaconState Preset.mainnet fork} {gloas : .glamsterdam ≤ fork}
    {body : BeaconBlockBody Preset.mainnet fork}
    (ok : processParentExecutionPayload config checks s gloas body = .ok t) :
    (t.builderPendingWithdrawals gloas).data.size ≤ (s.builderPendingWithdrawals gloas).data.size + 1 := by
  rcases processParentExecutionPayload_ok ok with ⟨-, -, rfl⟩ |
    ⟨-, settled, _, _, _, _, exited, _, settledOk, depositsOk, withdrawalsOk, consolidationsOk, buildersOk, exitsOk, -,
      rfl⟩
  · exact Nat.le_succ _
  · have frame := builderFrame_validatorRequests depositsOk withdrawalsOk consolidationsOk
    have kept := (builderRequests_paymentFields buildersOk exitsOk).2.2.1.trans frame.withdrawals
    show (exited.builderPendingWithdrawals gloas).data.size ≤ _
    rw [kept]
    exact settleParentPayment_builderWithdrawals settledOk

/-- The withdrawals of a block add nothing to the queue. -/
theorem builderQueue_processWithdrawals {s t : BeaconState Preset.mainnet fork} (gloas : .glamsterdam ≤ fork)
    {capella : .shapella ≤ fork} {payload : Until .glamsterdam fork (ExecutionPayload Preset.mainnet fork)}
    (ok : processWithdrawals s capella payload = .ok t) :
    (t.builderPendingWithdrawals gloas).data.size ≤ (s.builderPendingWithdrawals gloas).data.size := by
  refine processWithdrawals_of (fun a b => (b.builderPendingWithdrawals gloas).data.size ≤
    (a.builderPendingWithdrawals gloas).data.size) (Nat.le_refl _) (fun {expected} _ applied => ?_) ok
  rw [applyExpectedWithdrawals_gloas s capella (Nat.le_trans (by decide) gloas) gloas] at applied
  simp only [bind_ok_iff] at applied
  obtain ⟨paid, paidOk, indexed, indexedOk, swept, sweptOk, lastOk⟩ := applied
  have first : paid.builderPendingWithdrawals = s.builderPendingWithdrawals :=
    foldlM_ok_invariant (fun u => u.builderPendingWithdrawals = s.builderPendingWithdrawals)
      (fun _ _ _ before step => by rw [applyWithdrawal_eq step]; exact before) rfl paidOk
  have second : indexed.builderPendingWithdrawals = paid.builderPendingWithdrawals := by
    unfold updateNextWithdrawalIndex at indexedOk
    split at indexedOk
    · obtain ⟨_, -, rest⟩ := bind_ok_iff.mp indexedOk
      cases rest
      rfl
    · cases indexedOk
      rfl
  have third : (swept.builderPendingWithdrawals gloas).data =
      (indexed.builderPendingWithdrawals gloas).data.extract expected.processedBuilderWithdrawalsCount.toNat
        (indexed.builderPendingWithdrawals gloas).data.size := by
    unfold updateNextWithdrawalBuilderIndex at sweptOk
    dsimp only at sweptOk
    split at sweptOk
    · cases sweptOk
      rfl
    · obtain ⟨_, -, rest⟩ := bind_ok_iff.mp sweptOk
      cases rest
      rfl
  have fourth : t.builderPendingWithdrawals = swept.builderPendingWithdrawals := by
    unfold updateNextWithdrawalValidatorIndex at lastOk
    obtain ⟨_, -, rest⟩ := bind_ok_iff.mp lastOk
    dsimp only at rest
    split at rest
    · cases rest
    · cases rest
      rfl
  rw [fourth, third, second, first, Array.size_extract]
  omega

/-- The operations of a block keep the queue. -/
theorem builderQueue_processOperations {s t : BeaconState Preset.mainnet fork} (gloas : .glamsterdam ≤ fork)
    {body : BeaconBlockBody Preset.mainnet fork} {parentSlot : Slot}
    (ok : processOperations config checks s body parentSlot = .ok t) :
    t.builderPendingWithdrawals gloas = s.builderPendingWithdrawals gloas :=
  (PaymentCancel.processOperations (gloas := gloas) ok).withdrawals

/-- The sync aggregate of a block keeps the queue. -/
theorem builderQueue_processSyncAggregate {s t : BeaconState Preset.mainnet fork} {altair : .altair ≤ fork}
    {aggregate : SyncAggregate Preset.mainnet}
    (ok : processSyncAggregate config checks s altair aggregate = .ok t) :
    t.builderPendingWithdrawals = s.builderPendingWithdrawals := by
  obtain ⟨run, rfl⟩ := processSyncAggregate_ok ok
  have folded := run.nextOk
  rw [← Array.foldlM_toList] at folded
  refine foldlM_ok_invariant (fun u => u.builderPendingWithdrawals = s.builderPendingWithdrawals)
    (fun u member u' before step => ?_) rfl folded
  cases signed : member.2
  · exact (builderFrame_decreaseBalance ((applySyncReward_ok_iff_of_unsigned signed).mp step)).withdrawals.trans before
  · obtain ⟨raise, rfl⟩ := applySyncReward_ok_of_signed signed step
    exact ((builderFrame_increaseBalance raise.raisedOk).trans
      (builderFrame_increaseBalance raise.paidOk)).withdrawals.trans before

/-- A block adds at most one entry to the queue. -/
theorem builderQueue_processBlock {s t : BeaconState Preset.mainnet fork} (gloas : .glamsterdam ≤ fork)
    {engine : ExecutionEngine Preset.mainnet fork} {block : BeaconBlock Preset.mainnet fork}
    (ok : processBlock config checks engine s block = .ok t) :
    (t.builderPendingWithdrawals gloas).data.size ≤ (s.builderPendingWithdrawals gloas).data.size + 1 := by
  obtain ⟨parented, headed, withdrawn, bidded, revealed, voted, operated, _, parentOk, headedOk, withdrawnOk, biddedOk,
    revealedOk, votedOk, skipped, operatedOk, syncedOk⟩ := processBlock_gloas_ok gloas ok
  have one := builderQueue_parentPayload parentOk
  have two : headed.builderPendingWithdrawals = parented.builderPendingWithdrawals := by
    obtain ⟨_, -, rfl⟩ := processBlockHeader_eq headedOk
    rfl
  have three := builderQueue_processWithdrawals gloas withdrawnOk
  have four : bidded.builderPendingWithdrawals = withdrawn.builderPendingWithdrawals := by
    obtain ⟨_, rfl⟩ := processExecutionPayloadBid_eq biddedOk
    rfl
  have five : revealed.builderPendingWithdrawals = bidded.builderPendingWithdrawals := by
    obtain ⟨_, rfl⟩ := processRandao_eq revealedOk
    rfl
  have six : voted.builderPendingWithdrawals = revealed.builderPendingWithdrawals := by
    by_cases before : fork < .hegota
    · obtain ⟨-, -, rest⟩ := processEth1Data_eq (votedOk before)
      exact congrArg (fun u => u.builderPendingWithdrawals) rest
    · rw [skipped (Nat.le_of_not_lt before)]
  rw [builderQueue_processSyncAggregate syncedOk, builderQueue_processOperations gloas operatedOk, six, five, four]
  rw [two] at three
  omega

/-- A block keeps the bound: its header is later than the one before. -/
theorem builderQueueBound_processBlock {s t : BeaconState Preset.mainnet fork}
    {engine : ExecutionEngine Preset.mainnet fork} {block : BeaconBlock Preset.mainnet fork}
    (ok : processBlock config checks engine s block = .ok t) (held : BuilderQueueBound s) : BuilderQueueBound t := by
  intro gloas
  have bound := held gloas
  have added := builderQueue_processBlock gloas ok
  have slot : t.slot = s.slot := (frame_processBlock ok).slot
  obtain ⟨_, -, header⟩ := latestBlockHeader_processBlock ok
  obtain ⟨parented, headed, _, _, _, parentOk, headedOk, -⟩ := processBlock_steps gloas ok
  have newer := UInt64.lt_iff_toNat_lt.mp (processBlockHeader_checks headedOk).2.1
  have parent : parented.latestBlockHeader = s.latestBlockHeader :=
    (payloadInputs_processParentExecutionPayload parentOk).latestBlockHeader
  rw [parent] at newer
  rw [slot, header]
  dsimp only
  omega

end LeanLh.Spec
