module

public import LeanLh.Spec.SlotsWalk
public import EthLib.Consensus.Proofs.Transition.PaymentReleaseInvariants
import EthLib.Consensus.Proofs.Transition.BuilderDebtSlots
import EthLib.Consensus.Proofs.Transition.Upgrade

/-!
# From Gloas, the latest bid has the slot of the latest block

Each block writes its slot to both. The slots keep both, and the upgrade to Gloas takes the slot of the bid from
the latest header.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus

variable {fork : Fork} {config : Config} {checks : SignatureChecks}

/-- From Gloas, the latest bid has the slot of the latest header. It says nothing before Gloas. -/
def BidAtHeader (s : BeaconState Preset.mainnet fork) : Prop :=
  ∀ gloas : .glamsterdam ≤ fork, (s.latestExecutionPayloadBid gloas).slot = s.latestBlockHeader.slot

/-- One slot, with its epoch transition, keeps the property. -/
theorem bidAtHeader_advanceSlot {s t : BeaconState Preset.mainnet fork}
    (ok : advanceSlot config checks s = .ok t) (held : BidAtHeader s) : BidAtHeader t := by
  intro gloas
  obtain ⟨next, cached, -, -, first, ⟨-, rfl⟩ | ⟨-, pending, paid, -, before, paidOk, tail⟩⟩ :=
    advanceSlot_builderSplit (gloas := gloas) ok
  · show (cached.latestExecutionPayloadBid gloas).slot = cached.latestBlockHeader.slot
    rw [first.bid, first.headerSlot]
    exact held gloas
  · have same : paid.latestExecutionPayloadBid = pending.latestExecutionPayloadBid ∧
        paid.latestBlockHeader = pending.latestBlockHeader := by
      unfold processBuilderPendingPayments at paidOk
      obtain ⟨_, -, rest⟩ := bind_ok_iff.mp paidOk
      cases rest
      exact ⟨rfl, rfl⟩
    have bid : t.latestExecutionPayloadBid = paid.latestExecutionPayloadBid := tail.bid
    have header : t.latestBlockHeader.slot = paid.latestBlockHeader.slot := tail.headerSlot
    rw [bid, header, same.1, same.2, before.bid, before.headerSlot, first.bid, first.headerSlot]
    exact held gloas

/-- The upgrade to Gloas establishes the property, and the upgrade to Heze keeps it. -/
theorem bidAtHeader_upgradeNext {pre : ForkedBeaconState Preset.mainnet}
    {post : {post : ForkedBeaconState Preset.mainnet // pre.fork < post.fork}} (fulu : .fusaka ≤ pre.fork)
    (ok : upgradeNext config checks pre = .ok post) (held : BidAtHeader pre.state) : BidAtHeader post.val.state := by
  obtain ⟨preFork, preState⟩ := pre
  dsimp only at fulu
  cases preFork <;>
    simp only [upgradeNext, bind_ok_iff, pure, Except.pure, Except.ok.injEq, throw, throwThe, MonadExceptOf.throw,
      reduceCtorEq] at ok
  all_goals try exact absurd fulu (by decide)
  · obtain ⟨_, upgraded, rfl⟩ := ok
    unfold upgradeToGloas at upgraded
    obtain ⟨root, -, rest⟩ := bind_ok_iff.mp upgraded
    obtain ⟨window, -, onboarded⟩ := bind_ok_iff.mp rest
    obtain ⟨⟨builders, pending, rfl⟩, -⟩ := onboardBuildersFromPendingDeposits_spec onboarded
    intro _
    rfl
  · obtain ⟨_, upgraded, rfl⟩ := ok
    obtain rfl := upgradeToHeze_ok_iff.mp upgraded
    intro _
    exact held (Nat.le_refl _)

/-- The slots before a block keep the property, across epochs and upgrades. -/
theorem bidAtHeader_processSlotsAcross {s t : ForkedBeaconState Preset.mainnet} {slot : Slot}
    (fulu : .fusaka ≤ s.fork) (ok : processSlotsAcross config checks s slot = .ok t)
    (held : BidAtHeader s.state) : BidAtHeader t.state :=
  (processSlotsAcross_walk (property := fun st => BidAtHeader st.state) (fun _ step held => bidAtHeader_advanceSlot step held)
    (fun fulu _ step held => bidAtHeader_upgradeNext fulu step held) fulu ok held).2

/-- After a block the property holds, whatever the state before it. -/
theorem bidAtHeader_processBlock {s t : BeaconState Preset.mainnet fork}
    {engine : ExecutionEngine Preset.mainnet fork} {block : BeaconBlock Preset.mainnet fork}
    (ok : processBlock config checks engine s block = .ok t) : BidAtHeader t :=
  fun gloas => latestExecutionPayloadBid_slot_processBlock gloas ok

end LeanLh.Spec
