module

public import LeanLh.Refines.Slots.Keep
public import LeanLh.Refines.Operations.Builders
public import LeanLh.Refines.Signatures.Deposit

/-!
# Onboarding: the signature check, and the maps of the code

The code keeps the index of each new builder in a hash map, and the keys of the new validators in a hash set.
-/

@[expose] public section

namespace LeanLh.Refines.Onboard

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs lean_entry

variable {spec : types.core.chain_spec.ChainSpec} {config : Config}

abbrev Key := bls.generic_public_key_bytes.GenericPublicKeyBytes blst.min_pk.PublicKey

/-- Whether the spec takes the signature of a pending deposit. -/
def valid (config : Config) (d : PendingDeposit) : Bool :=
  match isValidDepositSignature config .bls d.pubkey d.withdrawalCredentials d.amount d.signature with
  | .ok b => b
  | .error _ => false

/-- The check never fails with an error. -/
theorem valid_ok (setting : Setting spec config) (d : types.deposit.pending_deposit.PendingDeposit) :
    isValidDepositSignature config .bls (pendingDeposit d).pubkey (pendingDeposit d).withdrawalCredentials
      (pendingDeposit d).amount (pendingDeposit d).signature = .ok (valid config (pendingDeposit d)) := by
  obtain ⟨b, same, -⟩ := Signatures.is_valid_deposit_signature_corr setting
    ⟨d.pubkey, d.withdrawal_credentials, d.amount, d.signature⟩
  have same' : isValidDepositSignature config .bls (pendingDeposit d).pubkey (pendingDeposit d).withdrawalCredentials
      (pendingDeposit d).amount (pendingDeposit d).signature = .ok b := same
  simp only [valid, same']

theorem isValid_congr {config' : Config} (same : config'.GENESIS_FORK_VERSION = config.GENESIS_FORK_VERSION)
    (key : EthLib.Cryptography.Bls.BLSPubkey) (credentials : Bytes32) (amount : Gwei)
    (s : EthLib.Cryptography.Bls.BLSSignature) :
    isValidDepositSignature config' .bls key credentials amount s = isValidDepositSignature config .bls key credentials amount s := by
  have domain : ∀ kind version, computeDomain config' kind version = computeDomain config kind version := fun _ _ => rfl
  unfold isValidDepositSignature isValidDepositMessageSignature
  rw [same, domain]

/-- The check with the cache is the check of the spec: the cache has no part in the model. -/
theorem signature_ok (setting : Setting spec config) (cache) (d : types.deposit.pending_deposit.PendingDeposit) :
    state_processing.builder_deposits_cache.is_valid_deposit_signature_cached cache d spec =
      ok (valid config (pendingDeposit d)) := by
  have run := valid_ok setting d
  have run' : isValidDepositSignature
      { Config.mainnet with GENESIS_FORK_VERSION := bytes spec.genesis_fork_version } .bls (pubkey d.pubkey)
      (root d.withdrawal_credentials) (u64 d.amount) (signature d.signature) = .ok (valid config (pendingDeposit d)) :=
    (isValid_congr setting.fits.genesis_fork_version _ _ _ _).trans run
  unfold state_processing.builder_deposits_cache.is_valid_deposit_signature_cached
  rw [run']
  refine congrArg ok ?_
  show (valid config (pendingDeposit d) && decide (d.signature.bytes ≠ Model.noSignature)) = _
  by_cases empty : d.signature.bytes = Model.noSignature
  · obtain ⟨_, r, -, -, same⟩ := Signatures.deposit_message_ok (config := config) (kind := .Deposit) setting rfl
      setting.fits.domain_deposit ⟨d.pubkey, d.withdrawal_credentials, d.amount⟩ (signature d.signature)
    have no : valid config (pendingDeposit d) = false := by
      refine Except.ok.inj (run.symm.trans (same.trans (congrArg Except.ok ?_)))
      rw [show signature d.signature = bytes d.signature.bytes from rfl, empty]
      exact Signatures.verify_noSignature (pubkey d.pubkey) (bytesOfVector r)
    rw [no]; rfl
  · simp [empty]

/-! ## The hash map -/

abbrev KeyMap := std.collections.hash.map.HashMap Key U64 std.hash.random.RandomState alloc.alloc.Global
abbrev KeySet := std.collections.hash.set.HashSet Key std.hash.random.RandomState alloc.alloc.Global

theorem splitAt_ok {K V : Type} (test : K → Result Bool) (p : K → Bool) (run : ∀ k, test k = ok (p k)) (entries before : List (K × V)) :
    ∃ found, Model.splitAt test before entries = ok found ∧
      found.map (·.2.2.1) = (entries.find? fun e => p e.1).map (·.2) := by
  induction entries generalizing before with
  | nil => exact ⟨none, rfl, rfl⟩
  | cons e rest ih =>
    obtain ⟨k, v⟩ := e
    by_cases here : p k
    · refine ⟨some (before.reverse, k, v, rest), ?_, ?_⟩
      · simp only [Model.splitAt, run, here, lh, ↓reduceIte]
      · simp [here]
    · obtain ⟨found, go, same⟩ := ih ((k, v) :: before)
      refine ⟨found, ?_, ?_⟩
      · simp only [Model.splitAt, run, here, lh, Bool.false_eq_true, ↓reduceIte, go]
      · simp [here, same]

theorem any_ok {T : Type} (test : T → Result Bool) (p : T → Bool) (run : ∀ x, test x = ok (p x)) (xs : List T) :
    Model.any test xs = ok (xs.any p) := by
  induction xs with
  | nil => rfl
  | cons x xs ih => by_cases here : p x <;> simp [Model.any, run, here, ih, bind_tc_ok]

/-- The key test of the code. -/
theorem key_test (a b : Key) :
    bls.generic_public_key_bytes.GenericPublicKeyBytes.Insts.CoreCmpPartialEqGenericPublicKeyBytes.eq a b =
      ok (decide (pubkey a = pubkey b)) := by
  refine congrArg ok ?_
  rw [Operations.key_eq]
  exact Bool.eq_iff_iff.mpr (by simp)

/-- The map holds the index of each builder. -/
def Indexes (builders : List types.builder.builder.Builder) (first : Nat) (map : KeyMap) : Prop :=
  map.entries.map (fun e => (pubkey e.1, e.2.val)) = (builders.zipIdx first).map fun x => (pubkey x.1.pubkey, x.2)

theorem indexes_find {builders : List types.builder.builder.Builder} {first : Nat} {entries : List (Key × U64)} (key : Key)
    (held : entries.map (fun e => (pubkey e.1, e.2.val)) = (builders.zipIdx first).map fun x => (pubkey x.1.pubkey, x.2)) :
    ((entries.find? fun e => decide (pubkey key = pubkey e.1)).map (·.2)).map (·.val) =
      (builders.findIdx? fun b => decide (pubkey key = pubkey b.pubkey)).map (first + ·) := by
  induction builders generalizing first entries with
  | nil =>
    simp only [List.zipIdx_nil, List.map_nil, List.map_eq_nil_iff] at held
    subst held; rfl
  | cons b rest ih =>
    cases entries with
    | nil => simp at held
    | cons e entries =>
      simp only [List.zipIdx_cons, List.map_cons, List.cons.injEq, Prod.mk.injEq] at held
      obtain ⟨⟨same, place⟩, held⟩ := held
      by_cases here : pubkey key = pubkey b.pubkey
      · simp [List.findIdx?_cons, same, here, place]
      · simp only [List.find?_cons, List.findIdx?_cons, same, here, decide_false, Bool.false_eq_true, ↓reduceIte, ih held,
          Option.map_map]
        congr 1
        funext i
        simp only [Function.comp]
        omega

theorem map_get {builders : List types.builder.builder.Builder} {map : KeyMap} (held : Indexes builders 0 map) (key : Key) :
    ∃ found, std.collections.hash.map.HashMap.get
        (bls.generic_public_key_bytes.GenericPublicKeyBytes.Insts.CoreCmpEq blst.min_pk.PublicKey)
        (bls.generic_public_key_bytes.GenericPublicKeyBytes.Insts.CoreHashHash blst.min_pk.PublicKey)
        std.hash.random.RandomState.Insts.CoreHashBuildHasherDefaultHasher
        (core.borrow.Borrow.Blanket (bls.generic_public_key_bytes.GenericPublicKeyBytes blst.min_pk.PublicKey))
        (bls.generic_public_key_bytes.GenericPublicKeyBytes.Insts.CoreHashHash blst.min_pk.PublicKey)
        (bls.generic_public_key_bytes.GenericPublicKeyBytes.Insts.CoreCmpEq blst.min_pk.PublicKey) map key = ok found ∧
      found.map (·.val) = builders.findIdx? fun b => decide (pubkey key = pubkey b.pubkey) := by
  obtain ⟨found, go, same⟩ := splitAt_ok (fun k => do
      let q ← core.borrow.Borrow.Blanket.borrow k
      bls.generic_public_key_bytes.GenericPublicKeyBytes.Insts.CoreCmpPartialEqGenericPublicKeyBytes.eq key q)
    (fun k => decide (pubkey key = pubkey k)) (fun k => by simp only [core.borrow.Borrow.Blanket.borrow, lh, key_test]) map.entries []
  refine ⟨found.map (·.2.2.1), ?_, ?_⟩
  · simp only [std.collections.hash.map.HashMap.get, go, lh]
  · rw [same, indexes_find key held]
    cases builders.findIdx? fun b => decide (pubkey key = pubkey b.pubkey) <;> simp

theorem map_insert {builders : List types.builder.builder.Builder} {map : KeyMap} (held : Indexes builders 0 map) {key : Key}
    (fresh : builders.findIdx? (fun b => decide (pubkey key = pubkey b.pubkey)) = none) {place : U64}
    (last : place.val = builders.length) {b : types.builder.builder.Builder} (same : b.pubkey = key) :
    ∃ map', std.collections.hash.map.HashMap.insert
        (bls.generic_public_key_bytes.GenericPublicKeyBytes.Insts.CoreCmpEq blst.min_pk.PublicKey)
        (bls.generic_public_key_bytes.GenericPublicKeyBytes.Insts.CoreHashHash blst.min_pk.PublicKey)
        std.hash.random.RandomState.Insts.CoreHashBuildHasherDefaultHasher map key place = ok (none, map') ∧
      Indexes (builders ++ [b]) 0 map' := by
  obtain ⟨found, go, same'⟩ := splitAt_ok
    (bls.generic_public_key_bytes.GenericPublicKeyBytes.Insts.CoreCmpPartialEqGenericPublicKeyBytes.eq key)
    (fun k => decide (pubkey key = pubkey k)) (fun k => key_test key k) map.entries []
  have none' : found = none := by
    have := congrArg (Option.map (·.val)) same'
    rw [indexes_find key held, fresh] at this
    simpa using this
  subst none'
  refine ⟨⟨map.entries ++ [(key, place)]⟩, ?_, ?_⟩
  · simp only [std.collections.hash.map.HashMap.insert, go, lh]
  · unfold Indexes at held ⊢
    simp [List.zipIdx_append, held, same, last]

/-! ## The hash set -/

theorem set_contains (set : KeySet) (key : Key) :
    std.collections.hash.set.HashSet.contains
        (bls.generic_public_key_bytes.GenericPublicKeyBytes.Insts.CoreCmpEq blst.min_pk.PublicKey)
        (bls.generic_public_key_bytes.GenericPublicKeyBytes.Insts.CoreHashHash blst.min_pk.PublicKey)
        std.hash.random.RandomState.Insts.CoreHashBuildHasherDefaultHasher
        (core.borrow.Borrow.Blanket (bls.generic_public_key_bytes.GenericPublicKeyBytes blst.min_pk.PublicKey))
        (bls.generic_public_key_bytes.GenericPublicKeyBytes.Insts.CoreHashHash blst.min_pk.PublicKey)
        (bls.generic_public_key_bytes.GenericPublicKeyBytes.Insts.CoreCmpEq blst.min_pk.PublicKey) set key =
      ok (set.vals.any fun k => decide (pubkey key = pubkey k)) := by
  unfold std.collections.hash.set.HashSet.contains
  exact any_ok _ _ (fun k => by simp only [core.borrow.Borrow.Blanket.borrow, lh, key_test]) _

theorem set_insert (set : KeySet) (key : Key) :
    ∃ new set', std.collections.hash.set.HashSet.insert
        (bls.generic_public_key_bytes.GenericPublicKeyBytes.Insts.CoreCmpEq blst.min_pk.PublicKey)
        (bls.generic_public_key_bytes.GenericPublicKeyBytes.Insts.CoreHashHash blst.min_pk.PublicKey)
        std.hash.random.RandomState.Insts.CoreHashBuildHasherDefaultHasher set key = ok (new, set') ∧
      ∀ k : Key, (set'.vals.any fun x => decide (pubkey k = pubkey x)) =
        ((set.vals.any fun x => decide (pubkey k = pubkey x)) || decide (pubkey key = pubkey k)) := by
  have run := any_ok (bls.generic_public_key_bytes.GenericPublicKeyBytes.Insts.CoreCmpPartialEqGenericPublicKeyBytes.eq key)
    (fun k => decide (pubkey key = pubkey k)) (fun k => key_test key k) set.vals
  refine ⟨!(set.vals.any fun k => decide (pubkey key = pubkey k)),
    if (set.vals.any fun k => decide (pubkey key = pubkey k)) then set else ⟨set.vals ++ [key]⟩, ?_, ?_⟩
  · simp only [std.collections.hash.set.HashSet.insert, run, lh]
  · intro k
    by_cases inside : (set.vals.any fun k => decide (pubkey key = pubkey k)) = true
    · simp only [inside, ↓reduceIte]
      by_cases same : pubkey key = pubkey k
      · rw [← same, inside]; simp
      · simp [same]
    · simp only [inside, Bool.false_eq_true, ↓reduceIte, List.any_append, List.any_cons, List.any_nil, Bool.or_false]
      congr 1
      exact Bool.eq_iff_iff.mpr (by simp [eq_comm])

end LeanLh.Refines.Onboard
