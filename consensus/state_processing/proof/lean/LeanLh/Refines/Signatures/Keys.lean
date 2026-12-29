module

public import LeanLh.Refines.Signatures.Checks
public import LeanLh.Refines.Signatures.Indices

/-!
# The keys of the signers

The code collects the decoded key of each signer, and stops at the first that it does not find or that does not
decode. The spec looks up the keys, and `fastAggregateVerify` decodes them.
-/

@[expose] public section

namespace LeanLh.Refines.Signatures

open Aeneas Aeneas.Std Result ControlFlow
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Cryptography.Bls
open LeanLh.StateAbs lean_entry

variable {f : Live}

/-- What `get_pubkey` gives for an index. -/
def keyAt (v : View f) (i : U64) : Option CowKey :=
  v.validators.vals[(UScalar.cast .Usize i).val]?.bind fun w => decoded w.pubkey

@[lh] theorem multiple_pubkeys_eq (a b c d e g h i j k l m n)
    (s : bls.generic_aggregate_signature.GenericAggregateSignature PublicKey AggregatePublicKey PointSignature AggregateSignature)
    (keys : alloc.vec.Vec CowKey) (r : B256) :
    bls.generic_signature_set.GenericSignatureSet.multiple_pubkeys (T5 := bls.generic_aggregate_signature.GenericAggregateSignature PublicKey AggregatePublicKey PointSignature AggregateSignature)
      a b c d e g h i (core.convert.IntoFrom
        (bls.generic_signature_set.WrappedSignature.Insts.CoreConvertFromGenericAggregateSignature j k l m n)) s keys r =
      ok (⟨s.bytes, keys.val.map Model.cowKey, r⟩ : SignatureSet) := by
  simp only [bls.generic_signature_set.GenericSignatureSet.multiple_pubkeys, lh,
    bls.generic_signature_set.WrappedSignature.Insts.CoreConvertFromGenericAggregateSignature.from]

/-- The loop over the signers: the set with their keys, or an error where a key is missing. -/
theorem keys_loop {E : Type}
    {body : core.slice.iter.Iter U64 × alloc.vec.Vec CowKey →
      Result (ControlFlow (core.slice.iter.Iter U64 × alloc.vec.Vec CowKey) (core.result.Result SignatureSet E))}
    (v : View f) (s : Slice U64) (signature : Aeneas.Std.Array U8 96#usize) (message : B256)
    (fin : ∀ i ks, s.val.drop i = [] → body (⟨s, i⟩, ks) = ok (done (.Ok ⟨signature, ks.val.map Model.cowKey, message⟩)))
    (good : ∀ i ks x xs key, s.val.drop i = x :: xs → keyAt v x = some key →
      body (⟨s, i⟩, ks) = (do let ks' ← alloc.vec.Vec.push ks key; ok (cont (⟨s, i + 1⟩, ks'))))
    (bad : ∀ i ks x xs, s.val.drop i = x :: xs → keyAt v x = none → ∃ e, body (⟨s, i⟩, ks) = ok (done (.Err e)))
    (xs : List U64) (i : Nat) (ks : alloc.vec.Vec CowKey) (rest : s.val.drop i = xs) (count : ks.val.length = i) :
    (∃ keys, xs.mapM (keyAt v) = some keys ∧
      loop body (⟨s, i⟩, ks) = ok (.Ok ⟨signature, (ks.val ++ keys).map Model.cowKey, message⟩)) ∨
    xs.mapM (keyAt v) = none ∧ ∃ e, loop body (⟨s, i⟩, ks) = ok (.Err e) := by
  induction xs generalizing i ks with
  | nil =>
    refine .inl ⟨[], rfl, ?_⟩
    rw [loop.eq_1, fin i ks rest, List.append_nil]
    simp only [lh]
  | cons x xs ih =>
    cases found : keyAt v x with
    | none =>
      obtain ⟨e, stops⟩ := bad i ks x xs rest found
      refine .inr ⟨by simp [List.mapM_cons, found], e, ?_⟩
      rw [loop.eq_1, stops]
      simp only [lh]
    | some key =>
      have inside : i < s.val.length := by
        by_contra over
        rw [List.drop_eq_nil_of_le (by omega)] at rest
        cases rest
      have most := s.property
      obtain ⟨ks', pushed, value⟩ := Hashing.spec_imp_exists (alloc.vec.Vec.push_spec ks key (by omega))
      have onward := ih (i + 1) ks' (slice_next rest).2 (by rw [value]; simp [count])
      rw [loop.eq_1, good i ks x xs key rest found, pushed]
      simp only [lh, List.mapM_cons, found]
      rcases onward with ⟨keys, all, run⟩ | ⟨missing, e, run⟩
      · refine .inl ⟨key :: keys, by simp [all], ?_⟩
        rw [run, value, List.append_assoc]
        rfl
      · exact .inr ⟨by simp [missing], e, run⟩

/-! ## The keys in the spec -/

/-- A key that does not decode makes the check fail. -/
theorem foldlM_invalidKey {keys : List BLSPubkey} {key : BLSPubkey} {e : BlsError} (member : key ∈ keys)
    (bad : G1.keyValidatePoint key.bytes = .error e) (start : Nat) (sum : G1) :
    ∃ e, (keys.zipIdx start).foldlM Signatures.addPubkeyPoint sum = .error e := by
  induction keys generalizing start sum with
  | nil => cases member
  | cons first rest ih =>
    rw [List.zipIdx_cons, List.foldlM_cons]
    cases read : G1.keyValidatePoint first.bytes with
    | error e' =>
      refine ⟨.invalidPubkey (some start), ?_⟩
      simp only [Signatures.addPubkeyPoint, read]
      rfl
    | ok point =>
      have inside : key ∈ rest := by
        rcases List.mem_cons.mp member with rfl | inside
        · rw [bad] at read; cases read
        · exact inside
      obtain ⟨e', fails⟩ := ih inside (start + 1) (G1.add sum point)
      refine ⟨e', ?_⟩
      simp only [Signatures.addPubkeyPoint, read]
      exact fails

theorem fastAggregateVerify_invalidKey {keys : List BLSPubkey} {key : BLSPubkey} {e : BlsError} (member : key ∈ keys)
    (bad : G1.keyValidatePoint key.bytes = .error e) (m : ByteArray) (s : BLSSignature) :
    SignatureChecks.bls.fastAggregateVerify keys.toArray m s = false := by
  obtain ⟨e', fails⟩ := foldlM_invalidKey member bad 0 G1.zero
  have sum : Signatures.aggregatePubkeyPoint keys.toArray = .error e' := by
    unfold Signatures.aggregatePubkeyPoint
    rw [ite_eq_right (by cases keys <;> simp at member ⊢)]
    rw [← fails, ← Array.foldlM_toList, Array.toList_zipIdx]
  show Signatures.fastAggregateVerify _ _ _ = false
  unfold Signatures.fastAggregateVerify
  rw [sum]

/-- The lookup of the keys in the spec. -/
def lookKeys (v : View f) (indices : List U64) : Except TransitionError (_root_.Array BLSPubkey) :=
  (indices.map u64).toArray.mapM fun index => do
    return (← liftAccessor (getValidator v.abs index)).pubkey

theorem map_mapM_ok {ε α β : Type} {g : α → Except ε β} {xs : List α} {ys : List β}
    (h : List.toArray <$> xs.mapM g = .ok ys.toArray) : xs.mapM g = .ok ys := by
  cases run : xs.mapM g with
  | error e => rw [run] at h; cases h
  | ok zs =>
    rw [run] at h
    exact congrArg Except.ok (congrArg Array.toList (Except.ok.inj h))

theorem map_mapM_error {ε α β : Type} {g : α → Except ε β} {xs : List α} {e : ε}
    (h : List.toArray <$> xs.mapM g = .error e) : xs.mapM g = .error e := by
  cases run : xs.mapM g with
  | error e' => rw [run] at h; exact congrArg Except.error (Except.error.inj h)
  | ok zs => rw [run] at h; cases h

/-- One key of the spec against one key of the code. -/
theorem lookKey_corr (h64 : System.Platform.numBits = 64) (v : View f) (i : U64) :
    let look : Except TransitionError BLSPubkey := do return (← liftAccessor (getValidator v.abs (u64 i))).pubkey
    (∃ key, keyAt v i = some key ∧ look = .ok (specKey (Model.cowKey key))) ∨
    keyAt v i = none ∧ ((∃ e, look = .error e) ∨ ∃ key e, look = .ok key ∧ G1.keyValidatePoint key.bytes = .error e) := by
  intro look
  cases found : getValidator v.abs (u64 i) with
  | error e =>
    refine .inr ⟨?_, .inl ⟨.accessor e, ?_⟩⟩
    · rw [keyAt, cast_index h64, (getValidator_error_iff.mp found).1]
      rfl
    · simp only [look, found]
      rfl
  | ok val =>
    obtain ⟨w, at_index, rfl⟩ := getValidator_ok_iff.mp found
    have here : look = .ok (pubkey w.pubkey) := by
      simp only [look, found]
      rfl
    have key : keyAt v i = decoded w.pubkey := by
      rw [keyAt, cast_index h64, at_index]
      rfl
    rw [key]
    cases read : decoded w.pubkey with
    | none =>
      obtain ⟨e, bad⟩ := decoded_none read
      exact .inr ⟨rfl, .inr ⟨_, e, here, bad⟩⟩
    | some c =>
      obtain ⟨rfl, -⟩ := decoded_some read
      exact .inl ⟨_, rfl, here⟩

/-- The code finds the keys exactly when the spec does and they all decode. -/
theorem lookKeys_corr (h64 : System.Platform.numBits = 64) (v : View f) (indices : List U64) :
    (∃ keys, indices.mapM (keyAt v) = some keys ∧
      lookKeys v indices = .ok ((keys.map Model.cowKey).map specKey).toArray) ∨
    indices.mapM (keyAt v) = none ∧ ((∃ e, lookKeys v indices = .error e) ∨
      ∃ keys key e, lookKeys v indices = .ok (List.toArray keys) ∧ key ∈ keys ∧ G1.keyValidatePoint key.bytes = .error e) := by
  have lists : lookKeys v indices = List.toArray <$> (indices.map u64).mapM fun index => do
      return (← liftAccessor (getValidator v.abs index)).pubkey := by
    rw [lookKeys, List.mapM_toArray]
  rw [lists]
  clear lists
  induction indices with
  | nil => exact .inl ⟨[], rfl, rfl⟩
  | cons i indices ih =>
    rw [List.map_cons, List.mapM_cons, List.mapM_cons]
    rcases lookKey_corr h64 v i with ⟨key, here, look⟩ | ⟨here, ⟨e, look⟩ | ⟨key, e, look, bad⟩⟩
    · rw [here, look]
      rcases ih with ⟨keys, all, looks⟩ | ⟨missing, ⟨e, looks⟩ | ⟨keys, key', e, looks, member, bad⟩⟩
      · refine .inl ⟨key :: keys, by simp [all], ?_⟩
        rw [map_mapM_ok looks]
        rfl
      · refine .inr ⟨by simp [missing], .inl ⟨e, ?_⟩⟩
        rw [map_mapM_error looks]
        rfl
      · refine .inr ⟨by simp [missing], .inr ⟨specKey (Model.cowKey key) :: keys, key', e, ?_, List.mem_cons_of_mem _ member, bad⟩⟩
        rw [map_mapM_ok looks]
        rfl
    · rw [here, look]
      exact .inr ⟨rfl, .inl ⟨e, rfl⟩⟩
    · rw [here, look]
      refine .inr ⟨rfl, ?_⟩
      rcases ih with ⟨keys, all, looks⟩ | ⟨missing, ⟨e', looks⟩ | ⟨keys, key', e', looks, member, -⟩⟩
      · refine .inr ⟨key :: (keys.map Model.cowKey).map specKey, key, e, ?_, List.mem_cons_self .., bad⟩
        rw [map_mapM_ok looks]
        rfl
      · refine .inl ⟨e', ?_⟩
        rw [map_mapM_error looks]
        rfl
      · refine .inr ⟨key :: keys, key, e, ?_, List.mem_cons_self .., bad⟩
        rw [map_mapM_ok looks]
        rfl

end LeanLh.Refines.Signatures
