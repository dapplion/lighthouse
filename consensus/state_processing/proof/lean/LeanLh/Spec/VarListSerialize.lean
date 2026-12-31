module

public import LeanLh.Spec.AttestationCommittees
public import LeanLh.Spec.AttesterSlashings
public import LeanLh.Spec.EncodersSerialize
public import LeanLh.Spec.EpochBridge
public import LeanLh.Spec.ExecutionRequests
public import LeanLh.Spec.Lemmas
public import EthLib.Base.Proofs.ByteOrder
public import EthLib.Base.Proofs.Bytes
public import EthLib.Base.Proofs.Uint64
public import EthLib.Consensus.Proofs.Accessors
public import EthLib.Consensus.Proofs.Builders
public import EthLib.Consensus.Proofs.Containers.Misc
public import EthLib.Consensus.Proofs.Participation
public import EthLib.Consensus.Proofs.Shuffle
public import EthLib.Consensus.Proofs.ShufflePermutation
public import EthLib.Consensus.Proofs.Signing
public import EthLib.Consensus.Proofs.Transition.ActiveKept
public import EthLib.Consensus.Proofs.Transition.AttesterSlashingEpoch
public import EthLib.Consensus.Proofs.Transition.Block
public import EthLib.Consensus.Proofs.Transition.BuilderPayments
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
public import EthLib.Consensus.Proofs.Transition.RegistryLifecycle
public import EthLib.Consensus.Proofs.Transition.Requests
public import EthLib.Consensus.Proofs.Transition.RewardDeltas
public import EthLib.Consensus.Proofs.Transition.StateTransition
public import EthLib.Consensus.Proofs.Transition.SyncAggregate
public import EthLib.Consensus.Proofs.Transition.Totality.Bound
public import EthLib.Consensus.Proofs.Transition.Totality.Inactivity
public import EthLib.Consensus.Proofs.Transition.Totality.Justification
public import EthLib.Consensus.Proofs.Transition.Totality.PotentialSteps
public import EthLib.Consensus.Proofs.Transition.Totality.RegistryLoadBlock
public import EthLib.Consensus.Proofs.Transition.Totality.Rewards
public import EthLib.Consensus.Proofs.Transition.Totality.SlashValidator
public import EthLib.Consensus.Proofs.Transition.Upgrade
public import EthLib.Consensus.Proofs.Transition.Withdrawals
public import EthLib.Consensus.Proposers
public import EthLib.Consensus.Transition.BuilderRequests
public import EthLib.Consensus.Transition.StateTransition
public import EthLib.Cryptography.Bls.Signatures
public import EthLib.Serialization.Proofs.Ssz.Merkle.Hasher
public import EthLib.Serialization.Proofs.Ssz.Merkle.Tree
public import EthLib.Serialization.Proofs.Ssz.Typed.Rooted

/-!
# The SSZ encoding of attestations and attester slashings

Source: `Refines/VarListSerialize.lean` of the Silver proof.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz

def variableSlots (parts : List (List UInt8)) : List (Bool × ByteArray) :=
  parts.map fun part => (false, ⟨part.toArray⟩)

theorem headWidthFrom_variable (parts : List (List UInt8)) (width : Nat) :
    headWidthFrom (variableSlots parts) width = width + 4 * parts.length := by
  induction parts generalizing width with
  | nil => rfl
  | cons part rest ih =>
    simp only [variableSlots, List.map_cons, headWidthFrom, Bool.false_eq_true, ↓reduceIte, List.length_cons]
    rw [← variableSlots, ih, bytesPerOffset]
    omega

theorem bodyWidthFrom_variable (parts : List (List UInt8)) (width : Nat) :
    bodyWidthFrom (variableSlots parts) width = width + (parts.map List.length).sum := by
  induction parts generalizing width with
  | nil => rfl
  | cons part rest ih =>
    simp only [variableSlots, List.map_cons, bodyWidthFrom, List.sum_cons]
    rw [← variableSlots, ih]
    simp [ByteArray.size]
    omega

theorem headOfFrom_variable (parts : List (List UInt8)) (start : Nat) (out : ByteArray) :
    (headOfFrom start (variableSlots parts) out).data.toList = out.data.toList ++
      ((List.range parts.length).map fun i =>
        (ByteOrder.toLE 4 (start + ((parts.take i).map List.length).sum)).toList).flatten := by
  induction parts generalizing start out with
  | nil => simp [variableSlots, headOfFrom]
  | cons part rest ih =>
    simp only [variableSlots, List.map_cons, headOfFrom, List.length_cons]
    rw [← variableSlots, ih, List.range_succ_eq_map]
    simp [ByteArray.size, uintBytes, bytesPerOffset, Function.comp_def, Nat.add_assoc]
    rfl

theorem bodiesOfFrom_variable (parts : List (List UInt8)) (out : ByteArray) :
    (bodiesOfFrom (variableSlots parts) out).data.toList = out.data.toList ++ parts.flatten := by
  induction parts generalizing out with
  | nil => simp [variableSlots, bodiesOfFrom]
  | cons part rest ih =>
    simp only [variableSlots, List.map_cons, bodiesOfFrom]
    rw [← variableSlots, ih]
    simp

/-- EthLib lays out variable-size parts as an offset table followed by the parts. -/
theorem assemble_variable (parts : List (List UInt8)) (hsmall : (varListBytes parts).length < 2 ^ 32) :
    Serialization.Ssz.assemble (parts.map fun _ => false) (parts.map fun part => ⟨part.toArray⟩) =
      .ok ⟨(varListBytes parts).toArray⟩ := by
  have hslots : ∀ items : List (List UInt8), List.zipWith Prod.mk (items.map fun _ => false)
      (items.map fun part => (⟨part.toArray⟩ : ByteArray)) = variableSlots items := fun items => by
    induction items with
    | nil => rfl
    | cons part rest ih => simpa [variableSlots] using ih
  rw [varListBytes_length] at hsmall
  unfold Serialization.Ssz.assemble
  simp only [hslots, headWidth, bodyWidth, headWidthFrom_variable, bodyWidthFrom_variable, Nat.zero_add]
  have hfits : ¬ (4 * parts.length + (parts.map List.length).sum ≥ 2 ^ (8 * bytesPerOffset)) := by
    simp [bytesPerOffset]
    omega
  simp only [hfits, ↓reduceIte, pure, Except.pure]
  refine congrArg Except.ok (ByteArray.ext ?_)
  apply Array.ext'
  rw [bodiesOfFrom_variable, headOfFrom_variable]
  simp [varListBytes, ByteArray.emptyWithCapacity]
  rfl

theorem serializeEachFrom_map {α : Type} (element : Desc) (toValue : α → Value) (bytes : α → ByteArray)
    (xs : List α) (hbytes : ∀ x ∈ xs, Serialization.Ssz.serialize element (toValue x) = .ok (bytes x))
    (done : List ByteArray) :
    serializeEachFrom element (xs.map toValue) done = .ok (done.reverse ++ xs.map bytes) := by
  induction xs generalizing done with
  | nil => simp [serializeEachFrom]
  | cons x rest ih =>
    simp [serializeEachFrom, hbytes x (by simp), ih (fun y hy => hbytes y (by simp [hy])), Bind.bind,
      Except.bind]

theorem serializeEach_map {α : Type} (element : Desc) (toValue : α → Value) (bytes : α → ByteArray)
    (xs : List α) (hbytes : ∀ x ∈ xs, Serialization.Ssz.serialize element (toValue x) = .ok (bytes x)) :
    serializeEach element (xs.map toValue) = .ok (xs.map bytes) := by
  cases xs with
  | nil => simp [serializeEach]
  | cons x rest =>
    simp [serializeEach, hbytes x (by simp),
      serializeEachFrom_map element toValue bytes rest (fun y hy => hbytes y (by simp [hy])), Bind.bind,
      Except.bind]

/-- A list of variable-size elements is written as an offset table followed by the elements. -/
theorem forkList_variable_encode {α : Type} [SszType α] {switch fork : Fork} {limit : Nat} {later : Option Nat} (f : α → List UInt8)
    (hvariable : (SszType.desc α).isFixed = false) (l : ForkList switch fork α limit later)
    (hf : ∀ x ∈ l.data.toList,
      Serialization.Ssz.serialize (SszType.desc α) (SszType.toValue x) = .ok ⟨(f x).toArray⟩)
    (hsmall : (varListBytes (l.data.toList.map f)).length < 2 ^ 32) :
    SszType.encode l = .ok ⟨(varListBytes (l.data.toList.map f)).toArray⟩ := by
  have hparts := serializeEach_map (SszType.desc α) SszType.toValue (fun x => ⟨(f x).toArray⟩) l.data.toList hf
  have hlayout := assemble_variable (l.data.toList.map f) hsmall
  rw [List.map_map] at hlayout
  show (if (SszType.desc α).isFixed then _ else
    Serialization.Ssz.serialize (if switch ≤ fork then _ else _) (.seq (l.data.toList.map SszType.toValue))) = _
  simp only [hvariable, Bool.false_eq_true, ↓reduceIte]
  split
  · rename_i after
    have within := l.bound
    rw [forkLimit_of_switch after] at within
    unfold Serialization.Ssz.serialize
    simp [boundCheck_of_withinBound _ _ within, hparts, assembleSequence, hvariable, Bind.bind, Except.bind, Function.comp_def] at hlayout ⊢
    exact hlayout
  · rename_i h
    have hbound := l.size_le (Nat.not_le.mp h)
    unfold Serialization.Ssz.serialize
    simp [hbound, hparts, assembleSequence, hvariable, Bind.bind, Except.bind, Function.comp_def] at hlayout ⊢
    exact hlayout

/-- EthLib's typed encoder writes for this value what its untyped serializer writes. -/
def Agrees {α : Type} [SszType α] (x : α) : Prop :=
  Serialization.Ssz.serialize (SszType.desc α) (SszType.toValue x) = SszType.encode x

def FieldsAgree {β : Type} [SszFields β] (b : β) : Prop :=
  ∀ done : List ByteArray,
    serializeFieldsFrom (SszFields.descs β) (SszFields.toValues b) done =
      (fun parts => done.reverse ++ parts) <$> SszFields.encodes b

theorem serializeFields_eq_from (fields : List Desc) (values : List Value) :
    serializeFields fields values = serializeFieldsFrom fields values [] := by
  cases fields <;> cases values <;> simp [serializeFields, serializeFieldsFrom]

theorem fieldsAgree_last {α : Type} [SszType α] {a : α} (h : Agrees a) : FieldsAgree a := by
  intro done
  show serializeFieldsFrom [SszType.desc α] [SszType.toValue a] done =
    (fun parts => done.reverse ++ parts) <$> (do return [← SszType.encode a])
  simp only [serializeFieldsFrom, show _ = SszType.encode a from h]
  cases SszType.encode a <;> simp [Bind.bind, Except.bind, Functor.map, Except.map, pure, Except.pure]

theorem fieldsAgree_prod {α β : Type} [SszType α] [SszFields β] {pair : α × β} (h : Agrees pair.1)
    (hrest : FieldsAgree pair.2) : FieldsAgree pair := by
  intro done
  show serializeFieldsFrom (SszType.desc α :: SszFields.descs β)
      (SszType.toValue pair.1 :: SszFields.toValues pair.2) done =
    (fun parts => done.reverse ++ parts) <$>
      (do return (← SszType.encode pair.1) :: (← SszFields.encodes pair.2))
  simp only [serializeFieldsFrom, show _ = SszType.encode pair.1 from h]
  cases SszType.encode pair.1 with
  | error e => simp [Bind.bind, Except.bind, Functor.map, Except.map]
  | ok head =>
    simp only [Bind.bind, Except.bind, hrest (head :: done)]
    cases SszFields.encodes pair.2 <;> simp [Functor.map, Except.map, pure, Except.pure]

theorem fieldsAgree_since {first fork : Fork} {α : Type} [SszType α] {field : Since first fork α}
    (h : ∀ present, Agrees (field present)) : FieldsAgree field := by
  intro done
  by_cases present : first ≤ fork
  · show serializeFieldsFrom (if first ≤ fork then [SszType.desc α] else [])
        (if present : first ≤ fork then [SszType.toValue (field present)] else []) done =
      (fun parts => done.reverse ++ parts) <$>
        (if present : first ≤ fork then (do return [← SszType.encode (field present)]) else return [])
    simp only [present, ↓reduceIte, ↓reduceDIte, serializeFieldsFrom,
      show _ = SszType.encode (field present) from h present]
    cases SszType.encode (field present) <;>
      simp [Bind.bind, Except.bind, Functor.map, Except.map, pure, Except.pure]
  · show serializeFieldsFrom (if first ≤ fork then [SszType.desc α] else [])
        (if present : first ≤ fork then [SszType.toValue (field present)] else []) done =
      (fun parts => done.reverse ++ parts) <$>
        (if present : first ≤ fork then (do return [← SszType.encode (field present)]) else return [])
    simp [present, serializeFieldsFrom, Functor.map, Except.map, pure, Except.pure]

theorem agrees_container {σ β : Type} [SszFields β] (names : List String) (fields : σ → β) (build : β → σ)
    {s : σ} (h : FieldsAgree (fields s)) : @Agrees σ (SszType.container names fields build) s := by
  show Serialization.Ssz.serialize (.container names (SszFields.descs β)) (.seq (SszFields.toValues (fields s))) =
    encodeStruct (fields s)
  unfold Serialization.Ssz.serialize
  rw [serializeFields_eq_from, h []]
  unfold encodeStruct
  cases SszFields.encodes (fields s) <;>
    simp [Bind.bind, Except.bind, Functor.map, Except.map, assembleStruct]

theorem agrees_progressiveContainer {σ β : Type} [SszFields β] (active : List Bool) (names : List String)
    (fields : σ → β) (build : β → σ) {s : σ} (h : FieldsAgree (fields s)) :
    @Agrees σ (SszType.progressiveContainer active names fields build) s := by
  show Serialization.Ssz.serialize (.progressiveContainer active names (SszFields.descs β))
    (.seq (SszFields.toValues (fields s))) = encodeStruct (fields s)
  unfold Serialization.Ssz.serialize
  rw [serializeFields_eq_from, h []]
  unfold encodeStruct
  cases SszFields.encodes (fields s) <;>
    simp [Bind.bind, Except.bind, Functor.map, Except.map, assembleStruct]

theorem agrees_forkContainer {σ β : Type} [SszFields β] (switch fork : Fork) (active : List Bool)
    (names : List String) (fields : σ → β) (build : β → σ) {s : σ} (h : FieldsAgree (fields s)) :
    @Agrees σ (SszType.forkContainer switch fork active names fields build) s := by
  by_cases hswitch : switch ≤ fork
  · have heq : SszType.forkContainer switch fork active names fields build =
        SszType.progressiveContainer active names fields build := by
      unfold SszType.forkContainer
      simp only [hswitch, ↓reduceIte]
    rw [heq]
    exact agrees_progressiveContainer active names fields build h
  · have heq : SszType.forkContainer switch fork active names fields build =
        SszType.container names fields build := by
      unfold SszType.forkContainer
      simp only [hswitch, ↓reduceIte]
    rw [heq]
    exact agrees_container names fields build h

theorem agrees_uint64 (x : UInt64) : Agrees x := by
  show Serialization.Ssz.serialize Desc.uint64 (.uint x.toNat) = SszType.encodeUint 8 x.toNat
  simp [Serialization.Ssz.serialize, SszType.encodeUint, Desc.uint64]
  have h := x.toNat_lt
  omega

theorem agrees_bytes {n : Nat} (x : Vector UInt8 n) : Agrees x := by
  show Serialization.Ssz.serialize (.byteVector n) (.bytes ⟨x.toArray⟩) =
    (if n ≥ 2 ^ (8 * bytesPerOffset) then .error (.offsetOverflow n) else .ok ⟨x.toArray⟩)
  have hsize : (⟨x.toArray⟩ : ByteArray).size = n := by simp [ByteArray.size]
  simp only [Serialization.Ssz.serialize, hsize, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte]
  split <;> rfl

theorem agrees_checkpoint (c : Checkpoint) : Agrees c :=
  agrees_container _ _ _ (fieldsAgree_prod (agrees_uint64 _) (fieldsAgree_last (agrees_bytes _)))

theorem agrees_attestationData (d : AttestationData) : Agrees d :=
  agrees_container _ _ _ (fieldsAgree_prod (agrees_uint64 _) (fieldsAgree_prod (agrees_uint64 _)
    (fieldsAgree_prod (agrees_bytes _) (fieldsAgree_prod (agrees_checkpoint _)
      (fieldsAgree_last (agrees_checkpoint _))))))

theorem agrees_attestation {fork : Fork} (a : Attestation Preset.mainnet fork) : Agrees a :=
  agrees_forkContainer _ _ _ _ _ _ (fieldsAgree_prod rfl (fieldsAgree_prod (agrees_attestationData _)
    (fieldsAgree_prod (agrees_bytes _) (fieldsAgree_since fun _ => rfl))))

def fixedSlots (parts : List (List UInt8)) : List (Bool × ByteArray) :=
  parts.map fun part => (true, ⟨part.toArray⟩)

theorem headWidthFrom_fixed (parts : List (List UInt8)) (width : Nat) :
    headWidthFrom (fixedSlots parts) width = width + parts.flatten.length := by
  induction parts generalizing width with
  | nil => rfl
  | cons part rest ih =>
    simp only [fixedSlots, List.map_cons, headWidthFrom, ↓reduceIte, List.flatten_cons, List.length_append]
    rw [← fixedSlots, ih]
    simp [ByteArray.size]
    omega

theorem bodyWidthFrom_fixed (parts : List (List UInt8)) (width : Nat) :
    bodyWidthFrom (fixedSlots parts) width = width := by
  induction parts generalizing width with
  | nil => rfl
  | cons part rest ih =>
    simp only [fixedSlots, List.map_cons, bodyWidthFrom]
    rw [← fixedSlots, ih]

theorem headOfFrom_fixed (parts : List (List UInt8)) (start : Nat) (out : ByteArray) :
    (headOfFrom start (fixedSlots parts) out).data.toList = out.data.toList ++ parts.flatten := by
  induction parts generalizing out with
  | nil => simp [fixedSlots, headOfFrom]
  | cons part rest ih =>
    simp only [fixedSlots, List.map_cons, headOfFrom]
    rw [← fixedSlots, ih]
    simp

theorem bodiesOfFrom_fixed (parts : List (List UInt8)) (out : ByteArray) :
    bodiesOfFrom (fixedSlots parts) out = out := by
  induction parts generalizing out with
  | nil => rfl
  | cons part rest ih =>
    simp only [fixedSlots, List.map_cons, bodiesOfFrom]
    rw [← fixedSlots, ih]

/-- EthLib lays out fixed-size parts one after another. -/
theorem assemble_fixed (parts : List (List UInt8)) (hsmall : parts.flatten.length < 2 ^ 32) :
    Serialization.Ssz.assemble (parts.map fun _ => true) (parts.map fun part => ⟨part.toArray⟩) =
      .ok ⟨parts.flatten.toArray⟩ := by
  have hslots : ∀ items : List (List UInt8), List.zipWith Prod.mk (items.map fun _ => true)
      (items.map fun part => (⟨part.toArray⟩ : ByteArray)) = fixedSlots items := fun items => by
    induction items with
    | nil => rfl
    | cons part rest ih => simpa [fixedSlots] using ih
  unfold Serialization.Ssz.assemble
  simp only [hslots, headWidth, bodyWidth, headWidthFrom_fixed, bodyWidthFrom_fixed, Nat.zero_add, Nat.add_zero]
  have hfits : ¬ (parts.flatten.length ≥ 2 ^ (8 * bytesPerOffset)) := by
    unfold bytesPerOffset
    omega
  simp only [hfits, ↓reduceIte, pure, Except.pure]
  refine congrArg Except.ok (ByteArray.ext ?_)
  apply Array.ext'
  rw [bodiesOfFrom_fixed, headOfFrom_fixed]
  simp [ByteArray.emptyWithCapacity]
  rfl

theorem agrees_forkList_fixed {α : Type} [SszType α] {switch fork : Fork} {limit : Nat} {later : Option Nat} (f : α → List UInt8)
    (width : Nat) (hf : ∀ x : α, SszType.encode x = .ok ⟨(f x).toArray⟩) (hagree : ∀ x : α, Agrees x)
    (hwidth : ∀ x, (f x).length = width) (hfixed : (SszType.desc α).isFixed = true)
    (l : ForkList switch fork α limit later) (hsize : width * l.data.size < 2 ^ 32) : Agrees l := by
  have hparts := serializeEach_map (SszType.desc α) SszType.toValue (fun x => ⟨(f x).toArray⟩) l.data.toList
    (fun x _ => (hagree x).trans (hf x))
  have hlayout := assemble_fixed (l.data.toList.map f)
    (by rw [flatten_map_length f width hwidth, Array.length_toList]; exact hsize)
  rw [List.map_map] at hlayout
  show Serialization.Ssz.serialize (if switch ≤ fork then _ else _) (.seq (l.data.toList.map SszType.toValue)) =
    SszType.encode l
  rw [forkList_fixed_encode f width hf hwidth hfixed l hsize]
  split
  · rename_i after
    have within := l.bound
    rw [forkLimit_of_switch after] at within
    unfold Serialization.Ssz.serialize
    simp [boundCheck_of_withinBound _ _ within, hparts, assembleSequence, hfixed, Bind.bind, Except.bind, Function.comp_def] at hlayout ⊢
    exact hlayout
  · rename_i h
    have hbound := l.size_le (Nat.not_le.mp h)
    unfold Serialization.Ssz.serialize
    simp [hbound, hparts, assembleSequence, hfixed, Bind.bind, Except.bind, Function.comp_def] at hlayout ⊢
    exact hlayout

theorem agrees_indexedAttestation {fork : Fork} (a : IndexedAttestation Preset.mainnet fork)
    (hsize : a.attestingIndices.data.size < 2 ^ 28) : Agrees a :=
  agrees_forkContainer _ _ _ _ _ _ (fieldsAgree_prod
    (agrees_forkList_fixed (fun i : ValidatorIndex => (ByteOrder.toLE 8 i.toNat).toList) 8 (fun _ => rfl)
      agrees_uint64 (fun _ => by simp) rfl _ (show 8 * a.attestingIndices.data.size < 2 ^ 32 by omega))
    (fieldsAgree_prod (agrees_attestationData _) (fieldsAgree_last (agrees_bytes _))))

theorem agrees_attesterSlashing {fork : Fork} (x : AttesterSlashing Preset.mainnet fork)
    (hfirst : x.attestation1.attestingIndices.data.size < 2 ^ 28)
    (hsecond : x.attestation2.attestingIndices.data.size < 2 ^ 28) : Agrees x :=
  agrees_container _ _ _ (fieldsAgree_prod (agrees_indexedAttestation _ hfirst)
    (fieldsAgree_last (agrees_indexedAttestation _ hsecond)))

theorem attesterSlashings_serialize {fork : Fork} {limit : Nat} {later : Option Nat}
    (l : ForkList .glamsterdam fork (AttesterSlashing Preset.mainnet fork) limit later)
    (hindices : ∀ x ∈ l.data.toList, x.attestation1.attestingIndices.data.size < 2 ^ 27 ∧
      x.attestation2.attestingIndices.data.size < 2 ^ 27)
    (hsmall : (varListBytes (l.data.toList.map attesterSlashingBytes)).length < 2 ^ 32) :
    SszType.serialize l = .ok ⟨(varListBytes (l.data.toList.map attesterSlashingBytes)).toArray⟩ :=
  forkList_variable_encode attesterSlashingBytes (by cases fork <;> rfl) l
    (fun x hx => (agrees_attesterSlashing x (by have := hindices x hx; omega) (by have := hindices x hx; omega)).trans
      (attesterSlashingBytes_serialize x (hindices x hx).1 (hindices x hx).2)) hsmall

theorem attestations_serialize {fork : Fork} {limit : Nat} {later : Option Nat}
    (l : ForkList .glamsterdam fork (Attestation Preset.mainnet fork) limit later) (electra : .pectra ≤ fork)
    (hbits : ∀ a ∈ l.data.toList, a.aggregationBits.bits.size < 2 ^ 32)
    (hsmall : (varListBytes (l.data.toList.map (attestationBytes · electra))).length < 2 ^ 32) :
    SszType.serialize l = .ok ⟨(varListBytes (l.data.toList.map (attestationBytes · electra))).toArray⟩ :=
  forkList_variable_encode (attestationBytes · electra) (by cases fork <;> rfl) l
    (fun a ha => (agrees_attestation a).trans (attestationBytes_serialize a electra (hbits a ha))) hsmall

end LeanLh.Spec
