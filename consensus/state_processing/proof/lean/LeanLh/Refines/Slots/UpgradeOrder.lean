module

public import LeanLh.Refines.Slots.Availability
public import LeanLh.Spec.Upgrade

/-!
# The upgrade to Gloas: the order of the last two steps

The spec makes the window of the payload committees, then onboards the builders. Lighthouse does it in the other order.
The result is the same: neither step reads what the other writes.
-/

@[expose] public section

namespace LeanLh.Refines.Upgrade

open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz
open LeanLh.Spec LeanLh.Refines.Availability

abbrev GloasState := BeaconState Preset.mainnet .glamsterdam

variable (w : Since .glamsterdam .glamsterdam (PayloadTimelinessCommitteeWindow Preset.mainnet)) (s : GloasState)
  (config : Config) (checks : SignatureChecks)

/-- The state with another window of payload committees. -/
def withWindow (s : GloasState) : GloasState := { s with ptcWindow := w }

/-- Onboarding does not read the window. -/
theorem add_window (gloas) (key) (version) (address) (amount) (slot) :
    addBuilderToRegistry (withWindow w s) gloas key version address amount slot =
      (addBuilderToRegistry s gloas key version address amount slot).map (withWindow w) := by
  unfold addBuilderToRegistry
  avail_frame []

theorem onboard_deposit_window (keys : List EthLib.Cryptography.Bls.BLSPubkey) (p : GloasState × Array PendingDeposit) (d : PendingDeposit) :
    onboardDeposit config checks keys (withWindow w p.1, p.2) d =
      (onboardDeposit config checks keys p d).map (fun p => (withWindow w p.1, p.2)) := by
  obtain ⟨s, kept⟩ := p
  unfold onboardDeposit
  have same : ∀ gloas, findBuilderByPubkey (withWindow w s) gloas d.pubkey = findBuilderByPubkey s gloas d.pubkey := fun _ => rfl
  simp only [same]
  split
  · rfl
  · cases findBuilderByPubkey s _ d.pubkey with
    | some i => avail_frame []
    | none => avail_frame [add_window]

theorem onboard_window :
    onboardBuildersFromPendingDeposits config checks (withWindow w s) =
      (onboardBuildersFromPendingDeposits config checks s).map (withWindow w) := by
  unfold onboardBuildersFromPendingDeposits
  simp only [← Array.foldlM_toList]
  have loop := foldlM_map (fun p : GloasState × Array PendingDeposit => (withWindow w p.1, p.2))
    (onboard_deposit_window w config checks (s.validators.data.map (·.pubkey)).toList)
    (s.pendingDeposits (by decide)).data.toList (s, #[])
  refine Eq.trans (congrArg (· >>= _) loop) ?_
  avail_frame []

/-- The window does not depend on the builders or on the queue of deposits. -/
theorem window_builders (builders) (deposits) :
    initializePtcWindow ({ s with builders := builders, pendingDeposits := deposits } : GloasState) = initializePtcWindow s := rfl

end LeanLh.Refines.Upgrade
