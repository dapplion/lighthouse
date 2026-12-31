module

public import LeanLh.Refines.Registry.Basics
public import LeanLh.Refines.Committees.ActiveSet

/-!
# Registry: the pending payments of a slashed proposer

From Gloas, the slashing of a validator cancels the pending payments to builders for the blocks it proposed.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz
open LeanLh.StateAbs lean_entry LeanLh.Refines.Hashing
open state_processing.common.slash_validator

variable {f : Live}

/-- The payment of no bid. -/
def noPayment : types.builder.builder_pending_payment.BuilderPendingPayment :=
  ⟨0#u64, ⟨Array.repeat 20#usize 0#u8, 0#u64, 0#u64⟩, 0#u64⟩

/-- The pending payments of the builders after the slashing of a proposer. Fulu has none. -/
def withoutPayments : (f : Live) → f.Extra → Usize → f.Extra
  | .fulu, extra, _ => extra
  | .gloas, extra, i => { extra with builder_pending_payments :=
      ⟨extra.builder_pending_payments.vals.map fun payment =>
          if payment.proposer_index.val = i.val then noPayment else payment,
        by simpa using extra.builder_pending_payments.len_eq⟩ }

namespace Registry

abbrev Payment := types.builder.builder_pending_payment.BuilderPendingPayment

/-- A payment after the slashing of a proposer. -/
def cancel (i : Usize) (payment : Payment) : Payment :=
  if payment.proposer_index.val = i.val then noPayment else payment

theorem noPayment_ok : types.builder.builder_pending_payment.BuilderPendingPayment.Insts.CoreDefaultDefault.default = ok noPayment := by
  simp only [types.builder.builder_pending_payment.BuilderPendingPayment.Insts.CoreDefaultDefault.default,
    types.builder.builder_pending_withdrawal.BuilderPendingWithdrawal.Insts.CoreDefaultDefault.default,
    alloy_primitives.bits.address.Address.Insts.CoreDefaultDefault.default, lh]
  rfl

theorem cancel_abs (h64 : System.Platform.numBits = 64) (i : Usize) (payment : Payment) :
    builderPendingPayment (cancel i payment) =
      if (builderPendingPayment payment).proposerIndex = index i then .empty else builderPendingPayment payment := by
  have same : (builderPendingPayment payment).proposerIndex = index i ↔ payment.proposer_index.val = i.val := by
    rw [← UInt64.toNat_inj, index_toNat h64]; exact Iff.of_eq (congrArg (· = i.val) (u64_toNat _))
  unfold cancel
  by_cases h : payment.proposer_index.val = i.val
  · rw [ite_eq_left h, ite_eq_left (same.mpr h)]
    decide
  · rw [ite_eq_right h, ite_eq_right (mt same.mp h)]

theorem payments_loop_ok (h64 : System.Platform.numBits = 64) (i : Usize)
    (xs : milhouse.vector.Vector.U64 Payment (milhouse.update_map.MaxMap (vec_map.VecMap Payment))) :
    ∃ iter vecBack, milhouse.vector.Vector.iter_cow.U64 xs = ok (iter, vecBack) ∧ ∀ stateBack branchBack,
      (∀ y, branchBack (core.ops.control_flow.ControlFlow.Continue y) = core.result.Result.Ok y) →
      slash_validator_loop0 stateBack branchBack vecBack iter (fun it => it) i =
        ok (stateBack (.Ok ⟨xs.vals.map (cancel i), by simpa using xs.len_eq⟩), none) := by
  have small : xs.vals.length ≤ Usize.max := by rw [xs.len_eq, usize_max h64]; decide
  refine ⟨_, _, by simp only [milhouse.vector.Vector.iter_cow.U64, small, ↓reduceDIte]; rfl, fun stateBack branchBack branch => ?_⟩
  unfold slash_validator_loop0
  have run := Committees.loop_prefix (all := xs.vals)
    (body := fun (iter, back) => slash_validator_loop0.body stateBack branchBack
      (fun it : Model.IterCow Payment => if h' : (it.done ++ it.rest).length = 64 then ⟨it.done ++ it.rest, h'⟩ else xs)
      i iter back)
    (Rel := fun before after s => s.1.done = before.map (cancel i) ∧ s.1.rest = after ∧ ∀ it, s.2 it = it)
    (Fin := fun r => r = (stateBack (.Ok ⟨xs.vals.map (cancel i), by simpa using xs.len_eq⟩), none))
    ?_ ?_ (⟨[], xs.vals, by simpa using small⟩, fun it => it) ⟨rfl, rfl, fun _ => rfl⟩
  · obtain ⟨out, run, fin⟩ := run
    rw [← fin]; exact run
  · rintro ⟨⟨done, rest, short⟩, back⟩ ⟨rfl, rfl, same⟩
    obtain rfl : back = fun it => it := funext same
    refine ⟨_, ?_, rfl⟩
    simp only [slash_validator_loop0.body, milhouse.interface_iter.InterfaceIterCow.next_cow, Model.IterCow.next, lh, branch,
      Option.map_none, id, List.append_nil, List.length_map, xs.len_eq, ↓reduceDIte]
  · rintro before x after ⟨⟨done, rest, short⟩, back⟩ whole ⟨rfl, rfl, same⟩
    simp only [slash_validator_loop0.body, milhouse.interface_iter.InterfaceIterCow.next_cow, Model.IterCow.next, lh, Option.map_some,
      milhouse.cow.Cow.Insts.CoreOpsDerefDeref.deref, milhouse.cow.Cow.make_mut, noPayment_ok, Option.getD_some]
    have cast : (UScalar.cast UScalarTy.U64 i).val = i.val := cast_u64_val h64 i
    by_cases hit : x.proposer_index = UScalar.cast UScalarTy.U64 i
    · have hit' : x.proposer_index.val = i.val := by rw [hit, cast]
      simp only [hit, ↓reduceIte, lh]
      exact ⟨_, rfl, by simp [cancel, hit'], rfl, fun it => same it⟩
    · have hit' : ¬ x.proposer_index.val = i.val := fun e => hit (UScalar.eq_of_val_eq (by rw [cast, e]))
      simp only [hit, ↓reduceIte, lh]
      exact ⟨_, rfl, by simp [cancel, hit'], rfl, fun it => same it⟩

/-- `cancelProposerPayments`, on the view. -/
theorem withoutPayments_abs (h64 : System.Platform.numBits = 64) (v : View .gloas) (i : Usize) :
    ({ v with extra := withoutPayments .gloas v.extra i } : View .gloas).abs =
      cancelProposerPayments v.abs (by decide) (index i) := by
  have same := View.abs_with_builder_pending_payments v ⟨v.extra.builder_pending_payments.vals.map (cancel i),
    by simpa using v.extra.builder_pending_payments.len_eq⟩
  refine Eq.trans same ?_
  unfold cancelProposerPayments
  simp only [View.abs_builder_pending_payments]
  congr 1
  funext _
  refine RootedVector.ext ?_
  simp only [rooted, RootedVector.elements_ofVector]
  refine Vector.ext fun j inside => ?_
  simp only [vec, Vector.getElem_map, Vector.getElem_mk, List.getElem_toArray, List.getElem_map]
  refine (cancel_abs h64 i _).trans (Eq.trans ?_ (Vector.getElem_map _ inside).symm)
  exact congrArg (fun p => if p.proposerIndex = index i then Consensus.BuilderPendingPayment.empty else p)
    (List.getElem_map builderPendingPayment).symm

end Registry

end LeanLh.Refines
