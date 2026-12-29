module

public import LeanLh.Refines.Payload.Builders
public import LeanLh.Refines.Signatures.Sets
public import LeanLh.Spec.Bid
public import LeanLh.Spec.BidSignatureAccepted

/-!
# The bid of a builder in the spec

The spec checks the builder, then the bid, then writes. Lighthouse makes the same checks in another order: it
finds a state at slot 0 only when it takes 1 from the slot. `bidTail` has the order of Lighthouse, and accepts
the same bids.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus
open LeanLh.StateAbs lean_entry

variable {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- Only the accepted values of the spec matter, not its choice of an error. -/
theorem Corr.same_ok {α β ε : Type} {x : Result α} {y y' : Except ε β} {Rel : α → β → Prop} {Stop : α → Prop}
    (same : ∀ b, y = .ok b ↔ y' = .ok b) (h : Corr x y Rel Stop) : Corr x y' Rel Stop := by
  rcases h with ⟨a, b, run, value, rel⟩ | ⟨a, err, run, value, stop⟩
  · exact .inl ⟨a, b, run, (same b).mp value, rel⟩
  · cases e : y' with
    | ok b => rw [(same b).mpr e] at value; cases value
    | error err' => exact .inr ⟨a, err', run, rfl, stop⟩

theorem ensure_bind_ok {ε β : Type} {c : Prop} [Decidable c] {err : ε} {l : Unit → Except ε β} {b : β} :
    (ensure c err >>= l) = .ok b ↔ c ∧ l () = .ok b := by
  by_cases h : c
  · simp only [ensure, h, ↓reduceIte, true_and]; exact Iff.rfl
  · simp only [ensure, h, ↓reduceIte, false_and, iff_false]
    intro k; cases k

/-- The code rejects, and so does the spec. -/
theorem Corr.reject {α β ε : Type} {x : Result α} {y : Except ε β} {Rel : α → β → Prop} {Stop : α → Prop}
    (rejects : ∀ b, y ≠ .ok b) (run : ∃ a, x = ok a ∧ Stop a) : Corr x y Rel Stop := by
  obtain ⟨a, run, stop⟩ := run
  cases e : y with
  | ok b => exact (rejects b e).elim
  | error err => exact .inr ⟨a, err, run, rfl, stop⟩

/-- The end of the code is the same in each branch before it. The first branch finds it, and it is proved once. -/
theorem share_tail {α : Sort _} {P : α → Prop} {Q : Prop} {T : α} (main : P T → Q) (tail : P T) : Q := main tail

/-- The writes of a bid: its payment, and the bid itself. -/
def bidWrites (t : BeaconState Preset.mainnet .glamsterdam) (bid : ExecutionPayloadBid Preset.mainnet .glamsterdam) :
    Except TransitionError (BeaconState Preset.mainnet .glamsterdam) := do
  let t ← recordBidPayment t (by decide) bid
  return { t with latestExecutionPayloadBid := fun _ => bid }

theorem bidWrites_free (t : BeaconState Preset.mainnet .glamsterdam)
    (bid : ExecutionPayloadBid Preset.mainnet .glamsterdam) (free : ¬ 0 < bid.value) :
    bidWrites t bid = .ok { t with latestExecutionPayloadBid := fun _ => bid } := by
  simp only [bidWrites, recordBidPayment, free, ↓reduceIte]
  rfl

theorem bidWrites_paid (t : BeaconState Preset.mainnet .glamsterdam)
    (bid : ExecutionPayloadBid Preset.mainnet .glamsterdam) (paid : 0 < bid.value) {proposer : ValidatorIndex}
    (chosen : getBeaconProposerIndex t = .ok proposer) {position : Fin (2 * Preset.mainnet.SLOTS_PER_EPOCH.toNat)}
    (placed : bidPaymentPosition Preset.mainnet bid.slot = .ok position) :
    bidWrites t bid = .ok { t with
      builderPendingPayments := fun _ =>
        (t.builderPendingPayments (by decide)).set position.val (bidPayment bid proposer) position.isLt
      latestExecutionPayloadBid := fun _ => bid } := by
  simp only [bidWrites, recordBidPayment, paid, ↓reduceIte, chosen, placed, liftAccessor, Except.mapError]
  rfl

/-- The checks of a bid after its builder, in the order of Lighthouse, and the writes. -/
def bidTail (config : Config) (t : BeaconState Preset.mainnet .glamsterdam)
    (bid : ExecutionPayloadBid Preset.mainnet .glamsterdam) :
    Except TransitionError (BeaconState Preset.mainnet .glamsterdam) := do
  let limit := (config.getBlobParameters (getCurrentEpoch t)).maxBlobsPerBlock
  ensure (bid.blobKzgCommitments.data.size ≤ limit.toNat)
    (.tooManyBlobCommitments bid.blobKzgCommitments.data.size limit.toNat)
  ensure (bid.slot = t.slot) (.bidWrongSlot bid.slot t.slot)
  ensure (bid.parentBlockHash = t.latestBlockHash (by decide))
    (.bidWrongParentHash bid.parentBlockHash (t.latestBlockHash (by decide)))
  ensure (bid.blockHash ≠ bid.parentBlockHash) (.bidRepeatsParentHash bid.blockHash)
  ensure (GENESIS_SLOT < t.slot) .bidAtGenesis
  let parentRoot ← liftAccessor (getBlockRootAtSlot t (t.slot - 1))
  ensure (bid.parentBlockRoot = parentRoot) (.bidWrongParentRoot bid.parentBlockRoot parentRoot)
  let mix ← liftAccessor (getRandaoMix t (getCurrentEpoch t))
  ensure (bid.prevRandao = mix) (.bidWrongRandao bid.prevRandao mix)
  bidWrites t bid

theorem processExecutionPayloadBid_split {checks : SignatureChecks} {t after : BeaconState Preset.mainnet .glamsterdam}
    (signed : SignedExecutionPayloadBid Preset.mainnet .glamsterdam) :
    (checkBidBuilder config checks t (by decide) signed >>= fun _ => bidTail config t signed.message) = .ok after ↔
      processExecutionPayloadBid config checks t (by decide) signed = .ok after := by
  have whole : processExecutionPayloadBid config checks t (by decide) signed =
      checkBidBuilder config checks t (by decide) signed >>= fun _ =>
        Spec.bidTailChecks config t (by decide) signed.message >>= fun _ => bidWrites t signed.message := by
    rw [processExecutionPayloadBid, Spec.checkExecutionPayloadBid_eq]
    simp only [bind_assoc]
    rfl
  rw [whole]
  cases checkBidBuilder config checks t (by decide) signed with
  | error e => exact Iff.rfl
  | ok _ =>
    show bidTail config t signed.message = _ ↔ (Spec.bidTailChecks config t (by decide) signed.message >>= _) = _
    simp only [bidTail, Spec.bidTailChecks, bind_assoc, ensure_bind_ok]
    constructor
    · rintro ⟨a, b, c, d, e, f⟩; exact ⟨a, b, e, c, d, f⟩
    · rintro ⟨a, b, e, c, d, f⟩; exact ⟨a, b, c, d, e, f⟩

theorem bidTail_slot {t after : BeaconState Preset.mainnet .glamsterdam}
    {bid : ExecutionPayloadBid Preset.mainnet .glamsterdam} (done : bidTail config t bid = .ok after) : bid.slot = t.slot := by
  rw [bidTail, ensure_bind_ok, ensure_bind_ok] at done
  exact done.2.1

/-- With `VerifySignatures::False` the spec still computes what the builder signs. That never fails. -/
theorem bid_signature_skipped {t : BeaconState Preset.mainnet .glamsterdam} {gloas}
    (signed : SignedExecutionPayloadBid Preset.mainnet .glamsterdam)
    (sized : Serialization.Ssz.SszType.Sized signed.message) {b : Builder}
    (found : getBuilder t gloas signed.message.builderIndex = .ok b) :
    verifyExecutionPayloadBidSignature config .acceptAll t gloas signed = .ok true := by
  obtain ⟨domain, hd⟩ := getDomain_total config t DOMAIN_BEACON_BUILDER none
  obtain ⟨root, hr⟩ := computeSigningRoot_total signed.message sized domain
  simp [verifyExecutionPayloadBidSignature, builderSigningRoot, found, hd, hr, SignatureChecks.acceptAll, liftAccessor,
    liftSsz, Bind.bind, Except.bind, Except.mapError, pure, Except.pure]

end LeanLh.Refines
