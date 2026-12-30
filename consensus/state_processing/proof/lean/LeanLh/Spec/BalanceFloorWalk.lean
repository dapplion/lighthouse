module

public import LeanLh.Spec.BalanceFloor
public import LeanLh.Spec.SlotsWalk
public import EthLib.Consensus.Proofs.Transition.Invariants
import LeanLh.Spec.BalanceFloorBlock
import EthLib.Consensus.Proofs.Transition.ActivationExitOrder
import EthLib.Consensus.Proofs.Transition.ActiveKept
import EthLib.Consensus.Proofs.Transition.BlockLedger
import EthLib.Consensus.Proofs.Transition.BlockRoots
import EthLib.Consensus.Proofs.Transition.EpochDecomposition
import EthLib.Consensus.Proofs.Transition.EpochUpdates
import EthLib.Consensus.Proofs.Transition.PayloadInputs

/-!
# The slots and the blocks of a chain keep the floor of the balances

Inside an epoch a slot changes no validator and no balance. The end of an epoch sets each effective balance to at most a
quarter of an ETH above the balance. A block is the subject of `BalanceFloorBlock.lean`.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Consensus.Internal EthLib.Base.Uint64

variable {fork : Fork} {config : Config} {checks : SignatureChecks}

/-- The sync reward depends on the validators and the epoch only. -/
theorem syncRewardAt_congr {post : Fork} {s : BeaconState Preset.mainnet fork} {t : BeaconState Preset.mainnet post}
    (validators : t.validators.data = s.validators.data) (epoch : getCurrentEpoch t = getCurrentEpoch s) :
    syncRewardAt t = syncRewardAt s := by
  unfold syncRewardAt activeBalanceTotal isActiveAt
  rw [epoch, validators]

/-- `BalanceFloor` depends on the validators, the balances, the epoch and the slot of the latest header only. -/
theorem BalanceFloor.of_data {post : Fork} {s : BeaconState Preset.mainnet fork} {t : BeaconState Preset.mainnet post}
    (held : BalanceFloor config s) (validators : t.validators.data = s.validators.data)
    (balances : t.balances.data = s.balances.data) (epoch : t.slot.toNat / 32 = s.slot.toNat / 32)
    (header : t.latestBlockHeader.slot = s.latestBlockHeader.slot) : BalanceFloor config t := by
  have now : getCurrentEpoch t = getCurrentEpoch s := by
    have one : (getCurrentEpoch s).toNat = s.slot.toNat / 32 := getCurrentEpoch_toNat s
    have two : (getCurrentEpoch t).toNat = t.slot.toNat / 32 := getCurrentEpoch_toNat t
    exact UInt64.toNat_inj.mp (by rw [one, two, epoch])
  refine ⟨held.delay, by rw [validators]; exact held.exits, fun i v found later => ?_⟩
  have floor := held.floor i v (by rw [← validators]; exact found) (now ▸ later)
  have blocks : slotsWithBlock t = slotsWithBlock s := by unfold slotsWithBlock; rw [header, epoch]
  have actual : actualBalanceAt ⟨post, t⟩ i.toNat = actualBalanceAt ⟨fork, s⟩ i.toNat := by simp only [actualBalanceAt, balances]
  rw [blocks, actual, syncRewardAt_congr validators now]
  exact floor

/-- A block keeps the floor. -/
theorem balanceFloor_processBlock {s t : BeaconState Preset.mainnet fork} {engine : ExecutionEngine Preset.mainnet fork}
    {block : BeaconBlock Preset.mainnet fork} (electra : .pectra ≤ fork) (within : s.RegistryWithinLimit)
    (ok : processBlock config checks engine s block = .ok t) (held : BalanceFloor config s) : BalanceFloor config t := by
  have step := FloorStep.block electra within ok
  have same : syncRewardAt t = syncRewardAt s := by
    unfold syncRewardAt
    rw [BlockLedger.activeBalanceTotal_eq step.epoch (activeKept_processBlock ok) (effectiveKept_processBlock ok)
      (stepKeeps_processBlock ok).1]
  have blocks : slotsWithBlock s + 1 ≤ slotsWithBlock t := by
    obtain ⟨_, _, latest⟩ := latestBlockHeader_processBlock ok
    obtain ⟨here, newer, -⟩ := processBlock_parentRoot ok
    have := UInt64.lt_iff_toNat_lt.mp newer
    unfold slotsWithBlock
    rw [latest, step.slot, here]
    rw [here] at this
    dsimp only
    omega
  refine ⟨held.delay, fun w member => ?_, fun i w found later => ?_⟩
  · obtain ⟨i, inside, rfl⟩ := Array.mem_iff_getElem.mp member
    have after : t.validators.data[i]? = some t.validators.data[i] := Array.getElem?_eq_getElem inside
    cases before : s.validators.data[i]? with
    | none => exact (step.new i _ before after).2
    | some v =>
      obtain ⟨w, there, moved⟩ := step.old i v before
      obtain rfl := Option.some.inj (there.symm.trans after)
      exact moved.waits (held.exits v (Array.mem_of_getElem? before))
  · cases before : s.validators.data[i.toNat]? with
    | none =>
      have := (step.new _ w before found).1
      omega
    | some v =>
      obtain ⟨w', there, moved⟩ := step.old _ v before
      obtain rfl := Option.some.inj (found.symm.trans there)
      have waits := held.exits v (Array.mem_of_getElem? before)
      rw [step.epoch] at later
      have floor := held.floor i v before (moved.locked waits later)
      have falls := step.falls i v w before found waits later
      have paid := moved.paid_le
      have more := Nat.mul_le_mul_right (512 * syncRewardAt s) blocks
      rw [Nat.add_mul, Nat.one_mul] at more
      rw [moved.effective, same]
      rw [same] at falls
      omega

/-- The end of an epoch keeps `ExitWaits`. -/
theorem exitWaits_processEpoch {s t : BeaconState Preset.mainnet fork} (ok : processEpoch config checks s = .ok t)
    (held : ∀ v ∈ s.validators.data, ExitWaits config v) : ∀ v ∈ t.validators.data, ExitWaits config v := by
  refine (processEpoch_trace ok).transport
    (fun a b : BeaconState Preset.mainnet fork => (∀ v ∈ a.validators.data, ExitWaits config v) → ∀ v ∈ b.validators.data, ExitWaits config v)
    (fun _ => id) (fun one two => two ∘ one) (fun k _ a b stage waits => ?_) held
  have edge := EpochStage.action_cases.mp stage
  by_cases justification : k = .justification
  · subst justification
    rw [congrArg (·.data) (edge.validators_eq ⟨nofun, nofun, nofun⟩)]
    exact waits
  · have ordered := (edge.frame justification).exitsOrdered fun v member => (waits v member).1
    have delayed := edge.exit_withdrawable_delay fun i v found => (waits v (Array.mem_of_getElem? found)).2
    intro v member
    obtain ⟨i, inside, rfl⟩ := Array.mem_iff_getElem.mp member
    exact ⟨ordered _ member, delayed i _ (Array.getElem?_eq_getElem inside)⟩

/-- The first part of a slot, which stores the roots, keeps the floor. -/
theorem balanceFloor_processSlot {s t : BeaconState Preset.mainnet fork} (ok : processSlot s = .ok t)
    (held : BalanceFloor config s) : BalanceFloor config t := by
  obtain ⟨_, -, header⟩ := processSlot_latestBlockHeader ok
  obtain ⟨_, rfl⟩ := processSlot_ok ok
  exact held.of_data rfl rfl rfl (by rw [header]; split <;> rfl)

/-- Right after the effective balances were computed, no balance is more than 0.25 ETH below its effective balance. -/
theorem BalanceFloor.of_hysteresis {s : BeaconState Preset.mainnet fork} (delay : 0 < config.MIN_VALIDATOR_WITHDRAWABILITY_DELAY.toNat)
    (matched : BalancesMatch s) (exits : ∀ v ∈ s.validators.data, ExitWaits config v) (hysteresis : Hysteresis s) :
    BalanceFloor config s := by
  refine ⟨delay, exits, fun i v found _ => ?_⟩
  have inside : i.toNat < s.balances.data.size := by
    have := (Array.getElem?_eq_some_iff.mp found).1
    unfold BalancesMatch at matched
    omega
  have read := Array.getElem?_eq_getElem inside
  have down := hysteresis.down i.toNat v _ found read
  have band : Preset.mainnet.downwardBand = 250000000 := by decide
  have actual : actualBalanceAt ⟨fork, s⟩ i.toNat = s.balances.data[i.toNat].toNat := by
    simp only [actualBalanceAt, read, Option.map_some, Option.getD_some]
  rw [band] at down
  omega

/-- One slot keeps the floor. At the end of an epoch the new effective balances give it again. -/
theorem balanceFloor_advanceSlot {s t : BeaconState Preset.mainnet fork} (valid : Invariant s)
    (ok : advanceSlot config checks s = .ok t) (held : BalanceFloor config s) : BalanceFloor config t := by
  have matched := (advanceSlot_invariant valid ok).1.balancesMatch
  have whole := ok
  obtain ⟨run, rfl⟩ := advanceSlot_steps ok
  have first := balanceFloor_processSlot run.cachedOk held
  have next := run.next_toNat
  rcases epochIfLast_cases run.epochedOk with ⟨boundary, epochedOk⟩ | ⟨inside, same⟩
  · have exits := exitWaits_processEpoch epochedOk first.exits
    exact .of_hysteresis held.delay matched exits (hysteresis_of_advanceSlot (by decide) whole boundary)
  · have epoch := nextSlot_epoch_of_inside next inside
    have slot := processSlot_slot run.cachedOk
    exact first.of_data (congrArg (·.validators.data) same) (congrArg (·.balances.data) same) (by rw [slot]; exact epoch)
      (congrArg (·.latestBlockHeader.slot) same)

/-- The upgrades to Gloas and to Heze keep the floor. -/
theorem balanceFloor_upgradeNext {pre : ForkedBeaconState Preset.mainnet}
    {post : {post : ForkedBeaconState Preset.mainnet // pre.fork < post.fork}} (fulu : .fusaka ≤ pre.fork)
    (ok : upgradeNext config checks pre = .ok post) (held : BalanceFloor config pre.state) : BalanceFloor config post.val.state := by
  obtain ⟨preFork, preState⟩ := pre
  dsimp only at fulu
  cases preFork <;>
    simp only [upgradeNext, bind_ok_iff, pure, Except.pure, Except.ok.injEq, throw, throwThe, MonadExceptOf.throw,
      reduceCtorEq] at ok
  all_goals try exact absurd fulu (by decide)
  · obtain ⟨_, upgraded, rfl⟩ := ok
    unfold upgradeToGloas at upgraded
    obtain ⟨root, -, rest⟩ := bind_ok_iff.mp upgraded
    obtain ⟨window, -, onboarded⟩ := bind_ok_iff.mp rest
    obtain ⟨⟨builders, pending, rfl⟩, -⟩ := onboardBuildersFromPendingDeposits_spec onboarded
    exact held.of_data rfl rfl rfl rfl
  · obtain ⟨_, upgraded, rfl⟩ := ok
    obtain rfl := upgradeToHeze_ok_iff.mp upgraded
    exact held.of_data rfl rfl rfl rfl

/-- A walk of slots from a valid state keeps the floor, across epochs and upgrades. -/
theorem balanceFloor_advanceSlotsAcross {count : ℕ} {s t : ForkedBeaconState Preset.mainnet} (fulu : .fusaka ≤ s.fork)
    (valid : Invariant s.state) (ok : advanceSlotsAcross config checks count s = .ok t) (held : BalanceFloor config s.state) :
    BalanceFloor config t.state :=
  (advanceSlotsAcross_walk (property := fun st => Invariant st.state ∧ BalanceFloor config st.state)
    (fun _ step held => ⟨(advanceSlot_invariant held.1 step).1, balanceFloor_advanceSlot held.1 step held.2⟩)
    (fun fulu _ step held => ⟨(upgradeNext_invariant held.1 step).1, balanceFloor_upgradeNext fulu step held.2⟩)
    fulu ok ⟨valid, held⟩).2.2

/-- The slots before a block keep the floor, from a valid state. -/
theorem balanceFloor_processSlotsAcross {s t : ForkedBeaconState Preset.mainnet} {slot : Slot} (fulu : .fusaka ≤ s.fork)
    (valid : Invariant s.state) (ok : processSlotsAcross config checks s slot = .ok t) (held : BalanceFloor config s.state) :
    BalanceFloor config t.state := by
  simp only [processSlotsAcross, bind_ok_iff, ensure_ok_iff] at ok
  obtain ⟨_, _, advanced⟩ := ok
  exact balanceFloor_advanceSlotsAcross fulu valid advanced held

end LeanLh.Spec
