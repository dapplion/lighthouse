module

public import LeanLh.Spec.Lemmas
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
# The SSZ encoding of withdrawals

Source: `Refines/WithdrawalsMatch.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz
open EthLib.Base.Uint64

/-- The SSZ encoding of a withdrawal: two 8-byte indices, the address, then the amount in 8 bytes. -/
def withdrawalBytes (w : Withdrawal) : List UInt8 :=
  (ByteOrder.toLE 8 w.index.toNat).toList ++ (ByteOrder.toLE 8 w.validatorIndex.toNat).toList ++
    w.address.toList ++ (ByteOrder.toLE 8 w.amount.toNat).toList

/-- EthLib's serializer writes a withdrawal as `withdrawalBytes`. -/
theorem withdrawalBytes_serialize (w : Withdrawal) :
    SszType.serialize w = .ok ⟨(withdrawalBytes w).toArray⟩ := by
  unfold SszType.serialize SszType.encode
  simp only [instSszTypeWithdrawal, SszType.container]
  simp [encodeStruct, SszFields.encodes, SszFields.descs, SszType.encode, SszType.encodeUint, SszType.desc,
    Serialization.Ssz.assemble, Desc.uint64, headWidth, headWidthFrom, bodyWidth, bodyWidthFrom, bodiesOfFrom,
    headOfFrom, Desc.isFixed, Desc.fixedSize, uintBytes, withdrawalBytes, bytesPerOffset, Bind.bind, Except.bind,
    pure, Except.pure]
  apply ByteArray.ext
  simp only [ByteArray.emptyWithCapacity]
  simp
  rfl

theorem withdrawalBytes_length (w : Withdrawal) : (withdrawalBytes w).length = 44 := by
  simp [withdrawalBytes]

theorem withdrawals_bytes_length (ws : List Withdrawal) : (ws.flatMap withdrawalBytes).length = ws.length * 44 := by
  induction ws with
  | nil => rfl
  | cons w ws ih =>
    rw [List.flatMap_cons, List.length_append, ih, withdrawalBytes_length, List.length_cons]
    omega

theorem forkList_eq_of_toList {α : Type} {switch fork : Fork} {limit : Nat} {later : Option Nat} {a b : ForkList switch fork α limit later}
    (h : a.data.toList = b.data.toList) : a = b := by
  obtain ⟨da, ba⟩ := a
  obtain ⟨db, bb⟩ := b
  obtain rfl : da = db := Array.toList_inj.1 h
  rfl

/-- Fixed-size elements are written one after another. -/
theorem encodeElementsOnto_eq {α : Type} [SszType α] (f : α → List UInt8)
    (hf : ∀ x : α, SszType.encode x = .ok ⟨(f x).toArray⟩) (elements : Array α) :
    ∀ (d i : Nat) (out : ByteArray), elements.size - i = d →
      SszType.encodeElementsOnto elements i out =
        .ok ⟨(out.data.toList ++ (elements.toList.drop i).flatMap f).toArray⟩ := by
  intro d
  induction d with
  | zero =>
    intro i out hd
    unfold SszType.encodeElementsOnto
    rw [dite_eq_right_of_eq_false (eq_false (by omega)), List.drop_of_length_le (by simp; omega)]
    simp
  | succ d ih =>
    intro i out hd
    have hlt : i < elements.size := by omega
    unfold SszType.encodeElementsOnto
    rw [dite_eq_left_of_eq_true (eq_true hlt)]
    simp only [hf]
    rw [List.drop_eq_getElem_cons (show i < elements.toList.length by simpa using hlt), List.flatMap_cons,
      ih (i + 1) _ (by omega)]
    simp

/-- EthLib's serializer writes the withdrawals of a payload one after another. -/
theorem withdrawals_serialize {fork : Fork} (ws : Withdrawals Preset.mainnet fork) (hsize : ws.data.size < 2 ^ 20) :
    SszType.serialize ws = .ok ⟨(ws.data.toList.flatMap withdrawalBytes).toArray⟩ := by
  have hf : ∀ w : Withdrawal, SszType.encode w = .ok ⟨(withdrawalBytes w).toArray⟩ := withdrawalBytes_serialize
  unfold SszType.serialize
  show (if (SszType.desc Withdrawal).isFixed then SszType.encodeFixedElements ws.data else _) = _
  have hfixed : (SszType.desc Withdrawal).isFixed = true := by
    rfl
  simp only [hfixed, ↓reduceIte]
  unfold SszType.encodeFixedElements
  simp only [encodeElementsOnto_eq withdrawalBytes hf ws.data _ 0 _ rfl, List.drop_zero, Bind.bind, Except.bind]
  have hempty : ∀ n, (ByteArray.emptyWithCapacity n).data.toList = [] := fun _ => rfl
  simp only [hempty, List.nil_append]
  have hlen : (⟨(ws.data.toList.flatMap withdrawalBytes).toArray⟩ : ByteArray).size = ws.data.size * 44 := by
    show (ws.data.toList.flatMap withdrawalBytes).toArray.size = _
    rw [List.size_toArray, withdrawals_bytes_length, Array.length_toList]
  have hsmall : ¬ (ws.data.size * 44 ≥ 2 ^ (8 * bytesPerOffset)) := by simp [bytesPerOffset]; omega
  simp only [hlen, hsmall, ↓reduceIte]
  rfl

end LeanLh.Spec
