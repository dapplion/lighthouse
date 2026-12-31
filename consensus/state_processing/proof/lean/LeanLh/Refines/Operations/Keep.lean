module

public import LeanLh.Refines.Operations.Basics
public import LeanLh.Refines.Operations.Defs

/-!
# What the block operations keep

The steps of one request are writes to a few fields. The lemmas here give `RequestsReady` and `RequestsKeep` for
each of them, and the context of the block.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus
open LeanLh.StateAbs LeanLh.Spec lean_entry

variable {f : Live}

/-- The context of a block depends on the slot and on the lookahead of the proposers only. -/
theorem Operations.context_congr {v w : View f} {ctxt : state_processing.consensus_context.ConsensusContext}
    (good : ContextOk v ctxt) (slot : w.slot = v.slot) (lookahead : w.proposer_lookahead = v.proposer_lookahead) :
    ContextOk w ctxt := by
  have slot' : w.abs.slot = v.abs.slot := by rw [View.abs_slot, View.abs_slot, slot]
  have lookahead' : w.abs.proposerLookahead = v.abs.proposerLookahead := by
    rw [View.abs_proposer_lookahead, View.abs_proposer_lookahead, lookahead]
  have fulu : Fork.fusaka ≤ f.fork := by cases f <;> decide
  refine ⟨by rw [good.slot, slot], ?_, ?_, ?_⟩
  · rw [good.current, getCurrentEpoch, getCurrentEpoch, slot']
  · rw [good.previous, getPreviousEpoch, getPreviousEpoch, getCurrentEpoch, getCurrentEpoch, slot']
  · intro i known
    rw [← good.proposer i known, getBeaconProposerIndex, getBeaconProposerIndex]
    simp only [fulu, ↓reduceDIte, slot', lookahead']

theorem queuesFit_iff (v : View f) (electra) :
    QueuesFit v.abs electra ↔
      v.pending_partial_withdrawals.vals.length ≤ 2 ^ 27 ∧ v.pending_consolidations.vals.length ≤ 2 ^ 18 := by
  simp [QueuesFit]

theorem queuesFit_congr {v w : View f} {electra}
    (partials : w.pending_partial_withdrawals = v.pending_partial_withdrawals)
    (consolidations : w.pending_consolidations = v.pending_consolidations) (h : QueuesFit v.abs electra) :
    QueuesFit w.abs electra := by
  rw [queuesFit_iff] at h ⊢
  rw [partials, consolidations]
  exact h

namespace BuildersOnly

theorem refl (v : View f) : BuildersOnly v v := by
  cases f
  · exact rfl
  · exact ⟨_, rfl⟩

theorem of_extra {v w : View f} (h : w.extra = v.extra) : BuildersOnly v w := by
  cases f
  · exact h
  · exact ⟨v.extra.builders, h⟩

theorem trans {u v w : View f} (first : BuildersOnly u v) (second : BuildersOnly v w) : BuildersOnly u w := by
  cases f
  · exact Eq.trans second first
  · obtain ⟨a, h⟩ := first
    obtain ⟨b, h'⟩ := second
    exact ⟨b, by rw [h', h]⟩

end BuildersOnly

namespace RequestsKeep

theorem refl {v : View f} (ready : RequestsReady v) : RequestsKeep v v :=
  ⟨⟨_, _, _, _, _, _, _, _, _, _, _, rfl⟩, .refl v, ready, id⟩

theorem trans {u v w : View f} (first : RequestsKeep u v) (second : RequestsKeep v w) : RequestsKeep u w := by
  obtain ⟨⟨_, _, _, _, _, _, _, _, _, _, _, rfl⟩, extra, _, partials⟩ := first
  obtain ⟨⟨_, _, _, _, _, _, _, _, _, _, _, rfl⟩, extra', ready, partials'⟩ := second
  exact ⟨⟨_, _, _, _, _, _, _, _, _, _, _, rfl⟩, extra.trans extra', ready, partials' ∘ partials⟩

/-- The context of the block holds after the requests: they change neither the slot nor the lookahead. -/
theorem context {v w : View f} (keep : RequestsKeep v w)
    {ctxt : state_processing.consensus_context.ConsensusContext} (good : ContextOk v ctxt) : ContextOk w ctxt := by
  obtain ⟨_, _, _, _, _, _, _, _, _, _, _, rfl⟩ := keep.same
  exact Operations.context_congr good rfl rfl

/-- The requests do not write the progressive balances, the cache of the slashed validators, the slot and the
header. So a state that was ready for the operations of a block still is. -/
theorem blockReady {v w : View f} (keep : RequestsKeep v w) (block : BlockReady v) : BlockReady w := by
  refine ⟨keep.ready.registry.caches, ?_, keep.ready.registry.shaped⟩
  obtain ⟨_, _, _, _, _, _, _, _, _, _, _, rfl⟩ := keep.same
  exact block.ready.congr rfl rfl rfl rfl rfl

theorem with_pending_deposits {v : View f} (ready : RequestsReady v) (x) :
    RequestsKeep v { v with pending_deposits := x } where
  same := ⟨_, _, _, _, _, _, _, _, _, _, _, rfl⟩
  extra := .of_extra rfl
  ready := ⟨ready.registry.with_pending_deposits x, ready.cached, fun electra =>
    queuesFit_congr (v := v) rfl rfl (ready.queues electra)⟩
  partials h := by cases f <;> exact h

theorem with_builders {v : View .gloas} (ready : RequestsReady v) (x) :
    RequestsKeep v { v with extra := { v.extra with builders := x } } where
  same := ⟨_, _, _, _, _, _, _, _, _, _, _, rfl⟩
  extra := ⟨x, rfl⟩
  ready := ⟨ready.registry.with_extra _, ready.cached, fun electra =>
    queuesFit_congr (v := v) rfl rfl (ready.queues electra)⟩
  partials h := h

end RequestsKeep

end LeanLh.Refines
