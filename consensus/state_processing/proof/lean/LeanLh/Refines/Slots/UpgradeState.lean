module

public import LeanLh.Refines.Slots.Upgraded
public import LeanLh.Refines.Slots.UpgradeOrder

/-!
# The upgrade to Gloas: the new state is the one of the spec
-/

@[expose] public section

namespace LeanLh.Refines.Upgrade

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz
open LeanLh.StateAbs lean_entry LeanLh.Refines.Onboard LeanLh.Refines.Hashing LeanLh.Spec

variable {spec : types.core.chain_spec.ChainSpec} {config : Config}

theorem available_bits (slot : types.core.slot_epoch.Slot) :
    (bitsOf (allButNow slot) 8192 : Vector Bool 8192) =
      Vector.ofFn fun i => i.val != (u64 slot % Preset.mainnet.SLOTS_PER_HISTORICAL_ROOT).toNat := by
  unfold bitsOf
  congr 1
  funext i
  have size : (u64 slot % Preset.mainnet.SLOTS_PER_HISTORICAL_ROOT).toNat = slot.val % 8192 := by
    rw [UInt64.toNat_mod]; simp; rfl
  have inside : i.val < ((List.replicate 8192 true).set (slot.val % 8192) false).length := by
    rw [List.length_set, List.length_replicate]; exact i.isLt
  show ((List.replicate 8192 true).set (slot.val % 8192) false).getD i.val false = _
  rw [size, List.getD_eq_getElem _ _ inside, List.getElem_set, List.getElem_replicate]
  split
  · next h => simp [h]
  · next h => simp [Ne.symm h]

theorem vec_replicate {n : Nat} {T α : Type} (g : T → α) (x : T) (h : (List.replicate n x).length = n) :
    vec g ⟨List.replicate n x, h⟩ = Vector.replicate n (g x) := by
  apply Vector.toArray_inj.mp
  simp [vec]

theorem no_payment : builderPendingPayment emptyPayment = .empty := by
  have address : (bytes (Array.repeat 20#usize 0#u8) : Vector UInt8 20) = Vector.replicate 20 0 := by decide
  simp only [builderPendingPayment, builderPendingWithdrawal, emptyPayment, BuilderPendingPayment.empty, address]
  rfl

theorem no_committee : fixedVec u64 emptyCommittee = Vector.replicate 512 0 := by
  apply Vector.toArray_inj.mp
  have vals : emptyCommittee.vec.val = List.replicate 512 0#u64 := copies_val 512 0#u64 small_512
  show (emptyCommittee.vec.val.map u64).toArray = (Vector.replicate 512 0).toArray
  rw [vals, List.map_replicate, Vector.toArray_replicate, List.toArray_replicate]
  rfl

theorem no_payments : rooted builderPendingPayment noPayments = .ofVector (Vector.replicate 64 .empty) := by
  rw [rooted, noPayments, vec_replicate, no_payment]

theorem no_window : rooted (fixedVec u64) noWindow = .ofVector (Vector.replicate 96 (Vector.replicate 512 0)) := by
  rw [rooted, noWindow, vec_replicate, no_committee]

theorem congr6 {A B C D E F G : Type} (k : A → B → C → D → E → F → G) {a a' : A} {b b' : B} {c c' : C} {d d' : D}
    {e e' : E} {f f' : F} (h₁ : a = a') (h₂ : b = b') (h₃ : c = c') (h₄ : d = d') (h₅ : e = e') (h₆ : f = f') :
    k a b c d e f = k a' b' c' d' e' f' := by
  subst h₁ h₂ h₃ h₄ h₅ h₆; rfl

theorem upgraded_abs (setting : Setting spec config) (v : View .fulu) (requestsRoot : B256) :
    (upgraded spec v requestsRoot).abs = upgradeGloasFields config v.abs (root requestsRoot) := by
  have versions : forkVersions (upgraded spec v requestsRoot).fork =
      (upgradeGloasFields config v.abs (root requestsRoot)).forkVersions := by
    show (⟨_, bytes spec.gloas_fork_version, _⟩ : ForkVersions) = _
    rw [setting.fits.gloas_fork_version]
    rfl
  have validators : .ofForkList (progressive validator (upgraded spec v requestsRoot).validators.vals) =
      (upgradeGloasFields config v.abs (root requestsRoot)).validators := rfl
  have available : (fun _ => ⟨bitsOf (allButNow v.slot) _⟩ : Since .glamsterdam .glamsterdam _) =
      (upgradeGloasFields config v.abs (root requestsRoot)).executionPayloadAvailability := by
    funext _; exact congrArg _ (available_bits v.slot)
  have payments : (fun _ => rooted builderPendingPayment noPayments : Since .glamsterdam .glamsterdam _) =
      (upgradeGloasFields config v.abs (root requestsRoot)).builderPendingPayments := by
    funext _; exact no_payments
  have window : (fun _ => rooted (fixedVec u64) noWindow : Since .glamsterdam .glamsterdam _) =
      (upgradeGloasFields config v.abs (root requestsRoot)).ptcWindow := by
    funext _; exact no_window
  have offer : (fun _ => bid (firstBid v requestsRoot) : Since .glamsterdam .glamsterdam _) =
      (upgradeGloasFields config v.abs (root requestsRoot)).latestExecutionPayloadBid := by
    have address : (bytes (Array.repeat 20#usize 0#u8) : Vector UInt8 20) = Vector.replicate 20 0 := by decide
    funext _
    simp only [bid, firstBid, address, Signatures.self_build_eq]
    rfl
  let fill := fun a b c d e g => ({ upgradeGloasFields config v.abs (root requestsRoot) with
    forkVersions := a, validators := b, executionPayloadAvailability := c, builderPendingPayments := d, ptcWindow := e,
    latestExecutionPayloadBid := g } : GloasState)
  exact congr6 fill versions validators available payments window offer

end LeanLh.Refines.Upgrade
