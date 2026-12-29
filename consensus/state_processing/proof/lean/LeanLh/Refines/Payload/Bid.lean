module

public import LeanLh.Refines.Payload.BidSpec
public import LeanLh.Refines.Payload.SettlePayment
public import LeanLh.Refines.Payload.ExecutionPayload
public import LeanLh.Refines.Selection.ProposerIndex
public import LeanLh.Refines.Committees.Roots
import all Aeneas.Std.Core.Cmp

/-!
# `process_execution_payload_bid`
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs lean_entry Hashing
open state_processing.per_block_processing

variable {spec : types.core.chain_spec.ChainSpec} {config : Config}

theorem infinity_iff (s : bls.generic_signature.GenericSignature blst.min_pk.PublicKey blst.min_pk.Signature) :
    s.bytes = Model.infinitySignature ↔ pointSignature s = Cryptography.Bls.Signatures.G2_POINT_AT_INFINITY := by
  have same : bytes Model.infinitySignature = Cryptography.Bls.Signatures.G2_POINT_AT_INFINITY := by decide
  rw [← same]
  exact ⟨fun h => congrArg (fun a => bytes a) h, fun h => Registry.bytes_injective h⟩

theorem payload_version_iff (b : types.builder.builder.Builder) :
    b.version = types.core.consts.gloas.PAYLOAD_BUILDER_VERSION ↔ (builder b).version = PAYLOAD_BUILDER_VERSION := by
  have same : byte types.core.consts.gloas.PAYLOAD_BUILDER_VERSION = PAYLOAD_BUILDER_VERSION := by
    simp only [types.core.consts.gloas.PAYLOAD_BUILDER_VERSION]; decide
  rw [← same]
  exact ⟨fun h => congrArg byte h, fun h => byte_injective h⟩

theorem signature_error_ok (e : signature_sets.Error) :
    BlockProcessingError.From_state_processing_per_block_processing_signature_sets_Error.BlockProcessingError.From_state_processing_per_block_processing_signature_sets_Error.from
      e = ok (.SignatureSetError e) := rfl

theorem clone_bid (b : types.execution.execution_payload_bid.ExecutionPayloadBid) :
    types.execution.execution_payload_bid.Clone.clone b = ok b := by
  simp only [types.execution.execution_payload_bid.Clone.clone,
    types.core.execution_block_hash.ExecutionBlockHash.Insts.CoreCloneClone.clone,
    alloy_primitives.bits.fixed.FixedBytes.Insts.CoreCloneClone.clone,
    alloy_primitives.bits.address.Address.Insts.CoreCloneClone.clone, core.clone.impls.CloneU64.clone, lift,
    types.core.slot_epoch.Slot.Insts.CoreCloneClone.clone, ssz_types.progressive_variable_list.Clone.clone.U4096, bind_ok]

theorem block_hash_ne (a b : types.core.execution_block_hash.ExecutionBlockHash) :
    core.cmp.PartialEq.ne.trait_default types.core.execution_block_hash.ExecutionBlockHash.Insts.CoreCmpPartialEqExecutionBlockHash
      a b = ok (decide (root a ≠ root b)) := by
  simp only [core.cmp.PartialEq.ne.trait_default, core.cmp.PartialEq.ne.default, block_hash_eq, bind_ok, bind_tc_ok,
    decide_eq_true_eq, ne_eq]

/-- The place of the payment of a bid: the second half of the vector. -/
theorem bid_position (setting : Setting spec config) (s : types.core.slot_epoch.Slot) :
    (32 + (UScalar.cast .Usize s).val % 32 < 64) ∧
      bidPaymentPosition Preset.mainnet (u64 s) = .ok ⟨32 + (UScalar.cast .Usize s).val % 32, by
        have : 2 * Preset.mainnet.SLOTS_PER_EPOCH.toNat = 64 := by decide
        omega⟩ := by
  refine ⟨by omega, ?_⟩
  have nonzero : ¬ Preset.mainnet.SLOTS_PER_EPOCH = 0 := by decide
  simp only [bidPaymentPosition, dite_eq_right nonzero]
  refine congrArg Except.ok (Fin.ext ?_)
  show Preset.mainnet.SLOTS_PER_EPOCH.toNat + (u64 s % Preset.mainnet.SLOTS_PER_EPOCH).toNat = _
  have slots : Preset.mainnet.SLOTS_PER_EPOCH.toNat = 32 := by decide
  have place : (UScalar.cast .Usize s).val = (u64 s).toNat := cast_usize_val setting.h64 s
  simp only [UInt64.toNat_mod, slots, place]

theorem index_eq (setting : Setting spec config) (i : Usize) : u64 (UScalar.cast .U64 i) = index i := by
  apply UInt64.toNat_inj.mp
  have small := i.hBounds
  simp only [UScalarTy.numBits, setting.h64] at small
  rw [index_toNat setting.h64, u64_toNat, UScalar.cast_val_eq]
  exact Nat.mod_eq_of_lt small

/-- The state of the code after the writes of a bid with a value. -/
theorem recorded_abs (v : View .gloas) (bid : types.execution.execution_payload_bid.ExecutionPayloadBid) (i : Nat)
    (inside : i < 2 * Preset.mainnet.SLOTS_PER_EPOCH.toNat)
    (payments : milhouse.vector.Vector.U64 types.builder.builder_pending_payment.BuilderPendingPayment
      (milhouse.update_map.MaxMap (vec_map.VecMap types.builder.builder_pending_payment.BuilderPendingPayment)))
    (payment : types.builder.builder_pending_payment.BuilderPendingPayment)
    (written : payments.vals = Model.writeBack v.extra.builder_pending_payments.vals i (some payment)) :
    ({ v with extra := { v.extra with
        builder_pending_payments := payments, latest_execution_payload_bid := bid } } : View .gloas).abs =
      { v.abs with
        builderPendingPayments := fun _ =>
          (v.abs.builderPendingPayments (by decide)).set i (builderPendingPayment payment) inside
        latestExecutionPayloadBid := fun _ => StateAbs.bid bid } := by
  have same := rooted_writeBack (N := 2 * Preset.mainnet.SLOTS_PER_EPOCH.toNat) builderPendingPayment
    v.extra.builder_pending_payments i inside _ payments written
  exact congrArg (fun p => ({ v.abs with
      builderPendingPayments := fun _ => p
      latestExecutionPayloadBid := fun _ => StateAbs.bid bid } : BeaconState Preset.mainnet .glamsterdam)) same

theorem process_execution_payload_bid_corr (setting : Setting spec config) (v : View .gloas)
    (signed : types.execution.signed_execution_payload_bid.SignedExecutionPayloadBid)
    (verify : state_processing.per_block_processing.VerifySignatures)
    (blobs : BlobsFit config (getCurrentEpoch v.abs)) (versions : VersionsFit config v.abs) :
    StepCorr (state_processing.per_block_processing.process_execution_payload_bid v.state signed verify spec)
      (processExecutionPayloadBid config (checksOf verify) v.abs (by decide) (signedBid signed))
      (fun _ w => BidKeep v w signed.message) := by
  refine Corr.same_ok (fun _ => processExecutionPayloadBid_split (signedBid signed)) ?_
  apply share_tail (P := fun T => StepCorr (R := Unit) (E := errors.BlockProcessingError) T
    (bidTail config v.abs (signedBid signed).message) (fun _ w => BidKeep v w signed.message))
  case main =>
    intro tail
    simp only [process_execution_payload_bid, lh]
    by_cases self : signed.message.builder_index = types.core.consts.gloas.BUILDER_INDEX_SELF_BUILD
    · have self' : (signedBid signed).message.builderIndex = BUILDER_INDEX_SELF_BUILD :=
        (congrArg u64 self).trans Signatures.self_build_eq
      rw [ite_eq_left self]
      simp only [checkBidBuilder, self', ↓reduceIte]
      by_cases free : signed.message.value = 0#u64
      · have free' : (signedBid signed).message.value = 0 := congrArg u64 free
        rw [ite_eq_left free]
        simp only [bls.generic_signature.GenericSignature.is_infinity, lh]
        refine Corr.check ((infinity_iff signed.signature).trans ⟨fun h => ⟨free', h⟩, fun h => h.2⟩) (fun _ => tail)
          fun _ => ⟨_, rfl, _, rfl⟩
      · have paid : ¬ ((signedBid signed).message.value = 0 ∧
            (signedBid signed).signature = Cryptography.Bls.Signatures.G2_POINT_AT_INFINITY) :=
          fun h => free (u64_injective h.1)
        rw [ite_eq_right free]
        simp only [ensure, paid, ↓reduceIte]
        exact .stop ⟨_, rfl⟩
    · have builds : ¬ (signedBid signed).message.builderIndex = BUILDER_INDEX_SELF_BUILD :=
        fun h => self (u64_injective (h.trans Signatures.self_build_eq.symm))
      rw [ite_eq_right self, Spec.checkBidBuilder_of_checks _ _ _ _ _ builds]
      simp only [Spec.bidBuilderChecks, bind_assoc]
      cases found : v.extra.builders.vals[signed.message.builder_index.val]? with
      | none =>
        obtain ⟨codeGet, specGet⟩ := Operations.get_builder_ok setting v (by decide) signed.message.builder_index
        rw [found] at codeGet specGet
        have specGet : getBuilder v.abs (by decide) (signedBid signed).message.builderIndex = .error _ := specGet
        simp only [codeGet, isActiveBuilder, specGet, lh]
        exact .stop ⟨_, rfl⟩
      | some b =>
      obtain ⟨codeGet, specGet⟩ := Operations.get_builder_ok setting v (by decide) signed.message.builder_index
      rw [found] at codeGet specGet
      have specGet : getBuilder v.abs (by decide) (signedBid signed).message.builderIndex = .ok (builder b) := specGet
      simp only [codeGet, specGet, lh]
      refine Corr.read (Operations.is_active_builder_corr setting v (by decide) signed.message.builder_index).lifted
        (fun active _ same => ?_) fun e => ⟨_, by simp only [lh]; rfl, _, rfl⟩
      subst same
      simp only [lh]
      refine Corr.check Iff.rfl (fun _ => ?_) fun _ => ⟨_, rfl, _, rfl⟩
      refine Corr.check (payload_version_iff b) (fun _ => ?_) fun _ => ⟨_, rfl, _, rfl⟩
      refine Corr.read (can_builder_cover_bid_corr setting v signed.message.builder_index signed.message.value).lifted
        (fun covered _ same => ?_) fun e => ⟨_, by simp only [lh]; rfl, _, rfl⟩
      subst same
      simp only [lh]
      refine Corr.check Iff.rfl (fun _ => ?_) fun _ => ⟨_, rfl, _, rfl⟩
      cases verify with
      | False =>
        have free : VerifySignatures.is_true .False = ok false := by
          simp [VerifySignatures.is_true, VerifySignatures.Insts.CoreCmpPartialEqVerifySignatures.eq,
            VerifySignatures.read_discriminant]
        simp only [free, lh, checksOf, bid_signature_skipped (signedBid signed) (Signatures.bid_sized setting.h64 _) specGet,
          ensure, ↓reduceIte, Bool.false_eq_true]
        exact tail
      | True =>
        have asked : VerifySignatures.is_true .True = ok true := by
          simp only [VerifySignatures.is_true, VerifySignatures.Insts.CoreCmpPartialEqVerifySignatures.eq, lh]; rfl
        simp only [asked, lh, checksOf, ↓reduceIte]
        by_cases slot : (signedBid signed).message.slot = v.abs.slot
        · obtain ⟨valid, specSig, ⟨set, run, same⟩ | ⟨e, run, rejected⟩⟩ :=
            Signatures.execution_payload_bid_signature_set_corr setting v (by decide) signed builds specGet slot versions
          · simp only [run, specSig, lh, same]
            refine Corr.check Iff.rfl (fun _ => ?_) fun _ => ⟨_, rfl, _, rfl⟩
            exact tail
          · subst rejected
            simp only [run, specSig, lh, signature_error_ok]
            exact .stop ⟨_, rfl⟩
        · have rejects : ∀ b, bidTail config v.abs (signedBid signed).message ≠ .ok b := fun b done => slot (bidTail_slot done)
          refine Corr.same_ok (y := bidTail config v.abs (signedBid signed).message) (fun b => ⟨fun h => (rejects b h).elim,
            fun h => ?_⟩) ?_
          · cases e : verifyExecutionPayloadBidSignature config .bls v.abs (by decide) (signedBid signed) with
            | error _ => rw [e] at h; cases h
            | ok valid => rw [e] at h; exact (ensure_bind_ok.mp h).2
          rcases Signatures.execution_payload_bid_signature_set_ok (config := config) setting v signed builds with ⟨set, run⟩ | ⟨e, run⟩
          · simp only [run, lh]
            by_cases valid : Signatures.valid set = true
            · rw [ite_eq_left valid]; exact tail
            · rw [ite_eq_right valid]
              exact .reject rejects ⟨_, rfl, _, rfl⟩
          · simp only [run, lh, signature_error_ok]
            exact .reject rejects ⟨_, rfl, _, rfl⟩
  case tail =>
    obtain ⟨most, mostRun, mostSpec⟩ := max_blobs_now setting v blobs
    obtain ⟨mix, mixRun, mixSpec⟩ := randao_now setting v
    simp only [bidTail, mostRun, mostSpec, mixRun, mixSpec, ssz_types.progressive_variable_list.ProgressiveVariableList.len.U4096,
      block_hash_ne, lh]
    have count : (signedBid signed).message.blobKzgCommitments.data.size =
        signed.message.blob_kzg_commitments.vec.val.length := by
      show ((signed.message.blob_kzg_commitments.vec.val.map _).toArray).size = _
      simp
    refine Corr.check (by rw [count, u64_toNat, UScalar.le_equiv, cast_usize_val setting.h64]; exact Iff.rfl) (fun _ => ?_)
      fun _ => ⟨_, rfl, _, rfl⟩
    refine Corr.check Iff.rfl (fun slot => ?_) fun _ => ⟨_, rfl, _, rfl⟩
    refine Corr.check Iff.rfl (fun _ => ?_) fun _ => ⟨_, rfl, _, rfl⟩
    refine Corr.check Iff.rfl (fun _ => ?_) fun _ => ⟨_, rfl, _, rfl⟩
    by_cases first : v.abs.slot = 0
    · have here : u64 v.slot = 0 := first
      have none : ¬ GENESIS_SLOT < v.abs.slot := by rw [first]; decide
      have sub : checked (subChecked (u64 v.slot) 1) = .Err .Overflow := by rw [here]; rfl
      simp only [sub, lh, ensure, none, ↓reduceIte]
      exact .stop ⟨_, rfl⟩
    have started : GENESIS_SLOT < v.abs.slot := UInt64.pos_iff_ne_zero.mpr first
    have sub : checked (subChecked (u64 v.slot) 1) = .Ok (toU64 (u64 v.slot - 1)) := by
      have : (1 : UInt64) ≤ u64 v.slot := by
        rw [UInt64.le_iff_toNat_le]
        have := UInt64.lt_iff_toNat_lt.mp started
        exact this
      simp only [subChecked, this, ↓reduceIte, checked]
    simp only [sub, lh, ensure, started, ↓reduceIte]
    have parent := (get_block_root_corr setting v (toU64 (u64 v.slot - 1))).lifted
    rw [u64_toU64] at parent
    refine Corr.read parent (fun parentRoot _ same => ?_) fun e => ⟨_, by simp only [lh]; rfl, _, rfl⟩
    subst same
    simp only [lh]
    refine Corr.check Iff.rfl (fun _ => ?_) fun _ => ⟨_, rfl, _, rfl⟩
    refine Corr.check Iff.rfl (fun _ => ?_) fun _ => ⟨_, rfl, _, rfl⟩
    have slot' : signed.message.slot = v.slot := u64_injective slot
    by_cases paid : signed.message.value > 0#u64
    · have paid' : 0 < (signedBid signed).message.value := by
        rw [UInt64.lt_iff_toNat_lt]; exact paid
      obtain ⟨i, proposerRun, proposerSpec⟩ := get_beacon_proposer_index_ok setting v
      obtain ⟨inside, placed⟩ := bid_position setting signed.message.slot
      have size : v.extra.builder_pending_payments.vals.length = 64 := v.extra.builder_pending_payments.len_eq
      have thirtyTwo : (Std.Usize.ofNat (2 * 16 + 0)).val = 32 := by simp
      have big : 64 < 2 ^ System.Platform.numBits := by rw [setting.h64]; decide
      have low : (UScalar.cast .Usize signed.message.slot).val % 32 < 32 := Nat.mod_lt _ (by decide)
      obtain ⟨old, held⟩ : ∃ p, v.extra.builder_pending_payments.vals[32 + (UScalar.cast .Usize signed.message.slot).val % 32]? =
          some p := ⟨_, List.getElem?_eq_getElem (by omega)⟩
      rw [ite_eq_left paid, bidWrites_paid _ _ paid' proposerSpec placed]
      simp only [proposerRun, lh, typenum.uint.Unsigned.to_usize.U16_U0, thirtyTwo, usizeOf_val (Nat.lt_trans low (by omega)),
        show 32 + (UScalar.cast .Usize signed.message.slot).val % 32 < 2 ^ System.Platform.numBits by omega, ↓reduceIte,
        OfNat.ofNat_ne_zero, milhouse.vector.Vector.get_mut.U64,
        usizeOf_val (show 32 + (UScalar.cast .Usize signed.message.slot).val % 32 < 2 ^ System.Platform.numBits by omega),
        held, clone_bid]
      refine Corr.both ⟨_, ({ v with extra := { v.extra with
        builder_pending_payments := ⟨Model.writeBack v.extra.builder_pending_payments.vals _ (some _),
          by simp [Model.writeBack, size]⟩, latest_execution_payload_bid := signed.message } } : View .gloas), rfl, ?_,
        ⟨_, rfl⟩, slot'⟩
      rw [recorded_abs v signed.message _ (by have : 2 * Preset.mainnet.SLOTS_PER_EPOCH.toNat = 64 := by decide
                                              omega) _ _ rfl]
      have owed : builderPendingPayment ⟨0#u64, ⟨signed.message.fee_recipient, signed.message.value,
          signed.message.builder_index⟩, UScalar.cast .U64 i⟩ = bidPayment (signedBid signed).message (index i) := by
        rw [← index_eq setting i]; rfl
      rw [owed]
      rfl
    · have free : ¬ 0 < (signedBid signed).message.value := by
        rw [UInt64.lt_iff_toNat_lt]; exact paid
      rw [ite_eq_right paid, bidWrites_free _ _ free]
      simp only [clone_bid, lh]
      exact Corr.both ⟨_, ({ v with extra := { v.extra with latest_execution_payload_bid := signed.message } } : View .gloas),
        rfl, rfl, ⟨_, rfl⟩, slot'⟩

/-- The spec accepts a bid when it accepts it with each signature, and the signature of a builder verifies. -/
theorem processExecutionPayloadBid_iff {t after : BeaconState Preset.mainnet .glamsterdam}
    (signed : SignedExecutionPayloadBid Preset.mainnet .glamsterdam)
    (count : signed.message.blobKzgCommitments.data.size < 2 ^ 256) :
    processExecutionPayloadBid config .bls t (by decide) signed = .ok after ↔
      processExecutionPayloadBid config .acceptAll t (by decide) signed = .ok after ∧
        (signed.message.builderIndex = BUILDER_INDEX_SELF_BUILD ∨
          verifyExecutionPayloadBidSignature config .bls t (by decide) signed = .ok true) := by
  rw [← processExecutionPayloadBid_split, ← processExecutionPayloadBid_split]
  by_cases self : signed.message.builderIndex = BUILDER_INDEX_SELF_BUILD
  · have same : checkBidBuilder config .bls t (by decide) signed = checkBidBuilder config .acceptAll t (by decide) signed := by
      simp only [checkBidBuilder, self, ↓reduceIte]
    rw [same]
    exact ⟨fun h => ⟨h, .inl self⟩, fun h => h.1⟩
  · rw [Spec.checkBidBuilder_of_checks _ _ _ _ _ self, Spec.checkBidBuilder_of_checks _ _ _ _ _ self]
    cases checks : Spec.bidBuilderChecks t (by decide) signed.message.builderIndex signed.message.value with
    | error e => exact ⟨fun h => (nomatch h), fun h => (nomatch h.1)⟩
    | ok _ =>
      have skipped := Spec.bid_signature_accepted config signed count checks
      show ((verifyExecutionPayloadBidSignature config .bls t _ signed >>= _) >>= _) = _ ↔
        ((verifyExecutionPayloadBidSignature config .acceptAll t _ signed >>= _) >>= _) = _ ∧ _
      rw [skipped]
      cases verdict : verifyExecutionPayloadBidSignature config .bls t (by decide) signed with
      | error e => exact ⟨fun h => (nomatch h), fun h => h.2.elim (fun s => (self s).elim) fun h => (nomatch h)⟩
      | ok valid =>
        cases valid with
        | true => exact ⟨fun h => ⟨h, .inr rfl⟩, fun h => h.1⟩
        | false => exact ⟨fun h => (nomatch h), fun h => h.2.elim (fun s => (self s).elim) fun h => (nomatch h)⟩

end LeanLh.Refines
