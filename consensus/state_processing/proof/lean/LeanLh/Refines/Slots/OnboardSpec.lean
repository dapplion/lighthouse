module

public import LeanLh.Refines.Slots.OnboardKeys
public import LeanLh.Refines.Operations.BuilderDeposits
public import LeanLh.Spec.Upgrade

/-!
# Onboarding: what the spec does with one pending deposit

The builders and the kept deposits are given as lists of Lighthouse values. No index is used again: each new builder
can withdraw only at the far future epoch.
-/

@[expose] public section

namespace LeanLh.Refines.Onboard

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs LeanLh.Spec lean_entry LeanLh.Refines.Operations

variable {spec : types.core.chain_spec.ChainSpec} {config : Config}

abbrev Deposit := types.deposit.pending_deposit.PendingDeposit
abbrev LhBuilder := types.builder.builder.Builder

/-- The spec state with a registry of builders. -/
def hold (t : BeaconState Preset.mainnet .glamsterdam) (builders : List LhBuilder) : BeaconState Preset.mainnet .glamsterdam :=
  { t with builders := fun _ => ⟨(builders.map builder).toArray⟩ }

def queue (kept : List Deposit) : Array PendingDeposit := (kept.map pendingDeposit).toArray

/-- Whether a kept deposit has the key and a valid signature. -/
def pends (config : Config) (kept : List Deposit) (key : EthLib.Cryptography.Bls.BLSPubkey) : Bool :=
  kept.any fun d => decide ((pendingDeposit d).pubkey = key) && valid config (pendingDeposit d)

theorem pends_ok (setting : Setting spec config) (kept : List Deposit) (key : EthLib.Cryptography.Bls.BLSPubkey) :
    isPendingValidator config .bls (queue kept).toList key = .ok (pends config kept key) := by
  induction kept with
  | nil => exact isPendingValidator_nil _ _ _
  | cons d rest ih =>
    have ih : isPendingValidator config .bls (rest.map pendingDeposit) key = .ok (pends config rest key) := by
      simpa [queue] using ih
    show isPendingValidator config .bls ((d :: rest).map pendingDeposit) key = _
    rw [List.map_cons]
    by_cases same : (pendingDeposit d).pubkey = key
    · subst same
      rw [isPendingValidator_cons_self, valid_ok setting d, except_ok_bind, ih]
      cases h : valid config (pendingDeposit d) <;> simp [pends, h]
    · rw [isPendingValidator_cons_ne _ _ _ _ _ same, ih]
      simp [pends, same]

/-- No builder of the list can withdraw. -/
def Staying (spec : types.core.chain_spec.ChainSpec) (builders : List LhBuilder) : Prop :=
  ∀ b ∈ builders, b.withdrawable_epoch = spec.far_future_epoch

theorem find_hold (t) (builders : List LhBuilder) (gloas) (key : Key) :
    (findBuilderByPubkey (hold t builders) gloas (pubkey key)).map (·.val) =
      builders.findIdx? fun b => decide (pubkey key = pubkey b.pubkey) := by
  show (((builders.map builder).toArray.findFinIdx? (·.pubkey == pubkey key))).map (·.val) = _
  rw [← Array.findIdx?_eq_map_findFinIdx?_val, List.findIdx?_toArray, List.findIdx?_map]
  congr 1
  funext b
  show (pubkey b.pubkey == pubkey key) = decide (pubkey key = pubkey b.pubkey)
  generalize pubkey b.pubkey = x
  generalize pubkey key = y
  exact Bool.eq_iff_iff.mpr (by rw [beq_iff_eq, decide_eq_true_iff]; exact eq_comm)

/-- The new builder of a deposit. -/
def fresh (spec : types.core.chain_spec.ChainSpec) (d : Deposit) : LhBuilder :=
  newBuilder spec d.pubkey types.core.consts.gloas.PAYLOAD_BUILDER_VERSION d.withdrawal_credentials d.amount
    (toU64 (computeEpochAtSlot Preset.mainnet (u64 d.slot)))

theorem add_hold (setting : Setting spec config) (t) (builders : List LhBuilder) (gloas) (staying : Staying spec builders)
    (few : builders.length < 2 ^ 64) (d : Deposit) :
    addBuilderToRegistry (hold t builders) gloas (pendingDeposit d).pubkey PAYLOAD_BUILDER_VERSION
        (credentialAddress (pendingDeposit d).withdrawalCredentials) (pendingDeposit d).amount (pendingDeposit d).slot =
      .ok (hold t (builders ++ [fresh spec d])) := by
  have none' : (builders.map builder).toArray.findIdx? (isReusableBuilder (getCurrentEpoch (hold t builders))) = none := by
    rw [List.findIdx?_toArray, List.findIdx?_eq_none_iff]
    intro b mem
    obtain ⟨b', mem', rfl⟩ := List.mem_map.mp mem
    have far : (builder b').withdrawableEpoch = FAR_FUTURE_EPOCH := by
      show u64 b'.withdrawable_epoch = _
      rw [staying b' mem', setting.fits.far_future_epoch]
    simp only [isReusableBuilder, far, not_far_le_epoch, decide_false, Bool.false_and]
  have place : getIndexForNewBuilder (hold t builders) gloas = builders.length := by
    show ((builders.map builder).toArray.findIdx? (isReusableBuilder (getCurrentEpoch (hold t builders)))).getD _ = _
    rw [none']
    simp [hold]
  have fits : ofNatChecked builders.length = .ok builders.length.toUInt64 :=
    ofNatChecked_ok_iff.mpr ⟨few, by simpa using few⟩
  have new : (⟨(pendingDeposit d).pubkey, PAYLOAD_BUILDER_VERSION,
      credentialAddress (pendingDeposit d).withdrawalCredentials, (pendingDeposit d).amount,
      computeEpochAtSlot Preset.mainnet (pendingDeposit d).slot, FAR_FUTURE_EPOCH⟩ : Builder) = builder (fresh spec d) := by
    have version : byte types.core.consts.gloas.PAYLOAD_BUILDER_VERSION = PAYLOAD_BUILDER_VERSION := by
      simp [types.core.consts.gloas.PAYLOAD_BUILDER_VERSION]; rfl
    simp only [builder, fresh, newBuilder, builderAddress_bytes, u64_toU64, setting.fits.far_future_epoch, version,
      pendingDeposit]
  have size : ((hold t builders).builders gloas).data.size = builders.length := by simp [hold]
  unfold addBuilderToRegistry
  simp only [place, fits, liftArith, liftAccessor, Except.mapError, except_ok_bind, new]
  rw [dite_eq_right (by rw [size]; exact Nat.lt_irrefl _)]
  refine congrArg (fun data => Except.ok ({ t with builders := fun _ => ⟨data⟩ } : BeaconState _ _)) ?_
  simp [hold]

theorem put_hold (t) (builders : List LhBuilder) (gloas) {i : Nat} (h : i < ((hold t builders).builders gloas).data.size)
    (b : LhBuilder) : (hold t builders).putBuilder gloas i h (builder b) = hold t (builders.set i b) := by
  refine congrArg (fun data => ({ t with builders := fun _ => ⟨data⟩ } : BeaconState _ _)) ?_
  apply Array.toList_inj.mp
  simp [hold]

end LeanLh.Refines.Onboard
