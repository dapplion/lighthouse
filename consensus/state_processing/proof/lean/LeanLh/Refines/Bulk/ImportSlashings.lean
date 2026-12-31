module

public import LeanLh.Refines.Bulk.ImportDefs
public import LeanLh.Refines.Bulk.VerifierInclude
public import LeanLh.Refines.Signatures.ForkAt
public import EthLib.Consensus.ForkChoice.Handlers

/-!
# The attester slashings that the import refuses

EIP-8560: from a given epoch, a block with an attester slashing is refused. In the spec this is a check of `on_block`, not of the state
transition. `refusesSlashings` never panics, and it is `SlashingsRefused`, which is the check of the spec.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs LeanLh.Refines.Signatures lean_entry

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- The block has an attester slashing, and its epoch is not before `disabledEpoch`.

The rule ends at the fork Izar. No `ChainSpec` of this proof has a date for Izar: see `SpecFits`. -/
def SlashingsRefused (disabledEpoch : types.core.slot_epoch.Epoch) (block : BlockOf f) : Prop :=
  block.message.body.attesterSlashings ≠ [] ∧ u64 disabledEpoch ≤ computeEpochAtSlot Preset.mainnet block.abs.message.slot

instance (disabledEpoch : types.core.slot_epoch.Epoch) (block : BlockOf f) : Decidable (SlashingsRefused disabledEpoch block) :=
  inferInstanceAs (Decidable (_ ∧ _))

theorem refusesSlashings_eq (fits : SpecFits spec config) (disabledEpoch : types.core.slot_epoch.Epoch) (block : BlockOf f) :
    refusesSlashings disabledEpoch block.message.ref spec = ok (decide (SlashingsRefused disabledEpoch block)) := by
  have body : types.block.beacon_block.BeaconBlockRef.body block.message.ref = ok block.message.body.ref := by
    cases f <;> rfl
  obtain ⟨n, count, size⟩ : ∃ n : Std.Usize,
      types.block.beacon_block_body.BeaconBlockBodyRef.attester_slashings_len block.message.body.ref = ok n ∧
        (n.val = 0 ↔ block.message.body.attesterSlashings = []) := by
    cases f <;> exact ⟨_, rfl, by simp [BodyOf.attesterSlashings, List.length_eq_zero_iff]; exact Iff.rfl⟩
  have slot : types.block.beacon_block.BeaconBlockRef.slot block.message.ref = ok (toU64 block.abs.message.slot) := by
    cases f <;> simp only [types.block.beacon_block.BeaconBlockRef.slot, BlockOf.message, MessageOf.ref] <;> congr 1
  have near : u64 (toU64 (computeEpochAtSlot Preset.mainnet block.abs.message.slot)) ≠ FAR_FUTURE_EPOCH := by
    simpa using epoch_of_slot_near (toU64 block.abs.message.slot)
  obtain ⟨called, run, -, known, -⟩ := fork_name_at_epoch_ok fits near
  have before : izarEnabled called = false := by cases called <;> first | rfl | exact absurd rfl known.2
  have epochs : disabledEpoch.val ≤ (toU64 (computeEpochAtSlot Preset.mainnet block.abs.message.slot)).val ↔
      u64 disabledEpoch ≤ computeEpochAtSlot Preset.mainnet block.abs.message.slot := by
    rw [UInt64.le_iff_toNat_le, ← u64_toNat, ← u64_toNat, u64_toU64]
  simp only [refusesSlashings, attesterSlashingsDisabled, body, count, slot, run, before, bind_ok, slot_epoch_eq, u64_toU64, epochs,
    size, SlashingsRefused]
  by_cases none : block.message.body.attesterSlashings = [] <;>
    by_cases late : u64 disabledEpoch ≤ computeEpochAtSlot Preset.mainnet block.abs.message.slot <;> simp [none, late]

/-- The config of the spec, with the epoch of EIP-8560 that the node uses. An operator can set another one than the config has. -/
def withDisabledEpoch (config : Config) (disabledEpoch : types.core.slot_epoch.Epoch) : Config :=
  { config with ATTESTER_SLASHINGS_DISABLED_EPOCH := u64 disabledEpoch }

/-- `SlashingsRefused` is the rule of the spec. -/
theorem attesterSlashingsAllowed_iff (config : Config) (disabledEpoch : types.core.slot_epoch.Epoch) (block : BlockOf f) :
    attesterSlashingsAllowed (withDisabledEpoch config disabledEpoch) block.abs.message = true ↔
      ¬ SlashingsRefused disabledEpoch block := by
  have fulu : Fork.fusaka ≤ f.fork := by cases f <;> decide
  have empty : block.abs.message.body.attesterSlashings.data.isEmpty = true ↔ block.message.body.attesterSlashings = [] := by
    rw [Array.isEmpty_iff]
    cases f <;> (show (List.map _ _).toArray = #[] ↔ _ = []; simp; exact Iff.rfl)
  simp only [attesterSlashingsAllowed, fulu, decide_true, Bool.not_true, Bool.false_or, Bool.or_eq_true, decide_eq_true_eq, empty,
    withDisabledEpoch, SlashingsRefused, not_and, UInt64.not_le]
  by_cases none : block.message.body.attesterSlashings = []
  · simp [none]
  · exact ⟨fun early _ => decide_eq_true_iff.mp (early.resolve_right none), fun early => .inl (decide_eq_true_iff.mpr (early none))⟩

end LeanLh.Refines
