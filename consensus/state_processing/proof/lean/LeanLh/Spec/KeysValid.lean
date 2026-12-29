module

public import EthLib.Base.Proofs.Bytes
public import EthLib.Cryptography.Bls.Signatures
public import EthLib.Consensus.Proofs.Transition.EpochDecomposition
public import EthLib.Consensus.Proofs.Transition.EpochPending
public import EthLib.Consensus.Proofs.Transition.EpochUpdates
public import EthLib.Consensus.Proofs.Transition.Invariants
public import EthLib.Consensus.Proofs.Transition.RegistryLifecycle
public import EthLib.Consensus.Proofs.Transition.ForkBoundary
public import EthLib.Consensus.Proofs.Transition.StateTransition
public import EthLib.Consensus.Proofs.Transition.Totality.RegistryLoadBlock

/-!
# Every key of the registry passes key validation

A key joins the registry only through a deposit whose signature verifies.
BLS verification rejects a key that fails key validation.
So a registry of valid keys stays one through every epoch stage.

`eth_aggregate_pubkeys` fails only on an empty list or a key that fails key validation.
With `KeysValid` it therefore succeeds on any non-empty list of registry keys.

Source: `Refines/KeysValid.lean` of the Silver proof.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz
open EthLib.Cryptography.Bls EthLib.Cryptography.Bls.Signatures

variable {preset : Preset} {fork : Fork} {config : Config}

/-- Every key of the registry passes key validation. -/
def KeysValid (state : BeaconState preset fork) : Prop :=
  ∀ key ∈ validatorKeys state, ∃ point, G1.keyValidatePoint key.bytes = .ok point

theorem KeysValid.of_keys {other : Fork} {s : BeaconState preset fork} {t : BeaconState preset other}
    (valid : KeysValid s) (same : validatorKeys t = validatorKeys s) : KeysValid t := by
  unfold KeysValid
  rw [same]
  exact valid

theorem KeysValid.of_data {other : Fork} {s : BeaconState preset fork} {t : BeaconState preset other}
    (valid : KeysValid s) (same : t.validators.data = s.validators.data) : KeysValid t :=
  valid.of_keys (by unfold validatorKeys; rw [same])

/-- A registry that keeps its keys as a prefix and does not grow keeps `KeysValid`. -/
theorem KeysValid.of_prefix {other : Fork} {s : BeaconState preset fork} {t : BeaconState preset other}
    (valid : KeysValid s) (kept : validatorKeys s <+: validatorKeys t)
    (size : t.validators.data.size = s.validators.data.size) : KeysValid t :=
  valid.of_keys (validatorKeys_eq_of_prefix_size kept size)

/-- A key whose signature verifies passes key validation. -/
theorem keyValid_of_verify {pk : BLSPubkey} {msg : ByteArray} {sig : BLSSignature}
    (h : verify pk msg sig = true) : ∃ point, G1.keyValidatePoint pk.bytes = .ok point := by
  unfold verify coreVerify at h
  simp only [exactBytes?_packBytes] at h
  split at h
  · cases h
  cases hk : G1.keyValidatePoint pk.bytes with
  | ok point => exact ⟨point, rfl⟩
  | error e =>
    rw [hk] at h
    simp at h

/-- A deposit that the BLS check accepts carries a key that passes key validation. -/
theorem keyValid_of_depositSignature {pubkey : BLSPubkey} {credentials : Bytes32} {amount : Gwei}
    {signature : BLSSignature}
    (h : isValidDepositSignature config SignatureChecks.bls pubkey credentials amount signature = .ok true) :
    ∃ point, G1.keyValidatePoint pubkey.bytes = .ok point := by
  unfold isValidDepositSignature isValidDepositMessageSignature at h
  simp only [bind_ok_iff, pure, Except.pure, Except.ok.injEq] at h
  obtain ⟨_, _, _, _, verified⟩ := h
  exact keyValid_of_verify verified

/-- A pending deposit keeps `KeysValid`: a new key comes with a signature that verifies. -/
theorem keysValid_applyPendingDeposit {s t : BeaconState preset fork} {deposit : PendingDeposit}
    (step : applyPendingDeposit config SignatureChecks.bls s deposit = .ok t) (valid : KeysValid s) :
    KeysValid t := by
  rcases applyPendingDeposit_cases step with rfl | ⟨_, raised⟩ | ⟨⟨_, signed⟩, added⟩
  · exact valid
  · exact valid.of_data (by rw [increaseBalance_validators raised])
  · intro key member
    unfold validatorKeys at member
    rw [addValidatorToRegistry_validators_eq_push added, Array.toList_push, List.map_append,
      List.mem_append] at member
    rcases member with old | new
    · exact valid key old
    · simp only [List.map_cons, List.map_nil, List.mem_singleton] at new
      subst new
      exact keyValid_of_depositSignature signed

/-- Each stage of an epoch keeps `KeysValid`. -/
theorem keysValid_edge {k : EpochStage} {a b : BeaconState preset fork}
    (edge : EpochStage.Edge config SignatureChecks.bls k a b) (valid : KeysValid a) : KeysValid b := by
  by_cases registry : k = .registry
  · subst registry
    exact valid.of_prefix (edge.frame nofun).pubkeysPrefix (sameSizes_processRegistryUpdates edge).1
  by_cases effective : k = .effectiveBalances
  · subst effective
    exact valid.of_prefix (edge.frame nofun).pubkeysPrefix (sameSizes_processEffectiveBalanceUpdates edge).1
  by_cases deposits : k = .pendingDeposits
  · subst deposits
    simp only [EpochStage.Edge] at edge
    split at edge
    · exact processPendingDeposits_of (fun s t => KeysValid s → KeysValid t) (fun _ => id)
        (fun one two => two ∘ one) (fun step => keysValid_applyPendingDeposit step)
        (fun _ _ _ held => held.of_data rfl) edge valid
    · exact edge ▸ valid
  · exact valid.of_data (congrArg (·.data) (edge.validators_eq ⟨registry, deposits, effective⟩))

/-- A run of epoch stages keeps `KeysValid`. -/
theorem keysValid_trace {stages : List EpochStage} {s t : BeaconState preset fork}
    (trace : EpochTrace (EpochStage.action config SignatureChecks.bls) stages s t) (valid : KeysValid s) :
    KeysValid t :=
  trace.transport (fun a b => KeysValid a → KeysValid b) (fun _ => id) (fun one two => two ∘ one)
    (fun _ _ _ _ ok => keysValid_edge (EpochStage.action_cases.mp ok)) valid

/-- An epoch keeps `KeysValid`. -/
theorem keysValid_processEpoch {s t : BeaconState preset fork}
    (computed : processEpoch config SignatureChecks.bls s = .ok t) (valid : KeysValid s) : KeysValid t :=
  keysValid_trace (processEpoch_trace computed) valid

/-- One slot keeps `KeysValid`. -/
theorem keysValid_advanceSlot {s t : BeaconState preset fork}
    (computed : advanceSlot config SignatureChecks.bls s = .ok t) (valid : KeysValid s) : KeysValid t := by
  obtain ⟨run, rfl⟩ := advanceSlot_steps computed
  obtain ⟨writes, cachedEq⟩ := processSlot_ok run.cachedOk
  have cached : KeysValid run.cached := valid.of_data (by rw [cachedEq])
  have epoched : KeysValid run.epoched := by
    obtain ⟨_, epochedOk⟩ | ⟨_, same⟩ := epochIfLast_cases run.epochedOk
    · exact keysValid_processEpoch epochedOk cached
    · rw [same]
      exact cached
  exact epoched.of_data rfl

/-- The upgrades due at a slot keep `KeysValid`: none changes the registry size. -/
theorem keysValid_processUpgrades {checks : SignatureChecks} {forked after : ForkedBeaconState preset}
    (computed : processUpgrades config checks forked = .ok after) (valid : KeysValid forked.state) :
    KeysValid after.state :=
  processUpgrades_induction (property := fun st => KeysValid st.state)
    (fun held stepOk =>
      held.of_prefix (upgradeFrame_upgradeNext stepOk).pubkeysPrefix (upgradeNext_validators_size_eq stepOk))
    valid computed

/-- A walk of slots keeps `KeysValid`, across epochs and upgrades. -/
theorem keysValid_advanceSlotsAcross :
    ∀ {count : Nat} {forked after : ForkedBeaconState preset},
      advanceSlotsAcross config SignatureChecks.bls count forked = .ok after → KeysValid forked.state →
      KeysValid after.state
  | 0, forked, after, computed, valid => by
    simp only [advanceSlotsAcross, pure, Except.pure, Except.ok.injEq] at computed
    exact computed ▸ valid
  | count + 1, forked, after, computed, valid => by
    simp only [advanceSlotsAcross, bind_ok_iff] at computed
    obtain ⟨next, nextOk, rest⟩ := computed
    obtain ⟨advanced, advancedOk, upgraded⟩ := bind_ok_iff.mp nextOk
    exact keysValid_advanceSlotsAcross rest
      (keysValid_processUpgrades (forked := ⟨forked.fork, advanced⟩) upgraded
        (keysValid_advanceSlot advancedOk valid))

/-- The slots before a block keep `KeysValid`. -/
theorem keysValid_processSlotsAcross {forked after : ForkedBeaconState preset} {slot : Consensus.Slot}
    (computed : processSlotsAcross config SignatureChecks.bls forked slot = .ok after)
    (valid : KeysValid forked.state) : KeysValid after.state := by
  simp only [processSlotsAcross, bind_ok_iff, ensure_ok_iff] at computed
  obtain ⟨_, _, advanced⟩ := computed
  exact keysValid_advanceSlotsAcross advanced valid

/-- A block with no deposit keeps `KeysValid`: it adds no validator. -/
theorem keysValid_processBlock {checks : SignatureChecks} {s d : BeaconState preset fork}
    {engine : ExecutionEngine preset fork} {block : BeaconBlock preset fork}
    (computed : processBlock config checks engine s block = .ok d) (notHeze : fork < .hegota)
    (none : (block.body.deposits notHeze).data.size = 0) (valid : KeysValid s) : KeysValid d := by
  have frame := frame_processBlock computed
  have upper := processBlock_validators_size_le computed
  have lower := frame.registryGrows
  have count : blockDepositCount block.body = 0 := by simp [blockDepositCount, none]
  exact valid.of_prefix frame.pubkeysPrefix (by omega)

/-- The sum of keys that all pass key validation, from any running sum. -/
theorem foldlM_addPubkeyPoint_ok :
    ∀ (keys : List BLSPubkey) (start : Nat) (sum : G1),
      (∀ key ∈ keys, ∃ point, G1.keyValidatePoint key.bytes = .ok point) →
      ∃ total, (keys.zipIdx start).foldlM addPubkeyPoint sum = .ok total
  | [], _, sum, _ => ⟨sum, rfl⟩
  | key :: rest, start, sum, valid => by
    obtain ⟨point, found⟩ := valid key (List.mem_cons_self ..)
    have added : addPubkeyPoint sum (key, start) = .ok (G1.add sum point) := by
      simp only [addPubkeyPoint, found]
      rfl
    obtain ⟨total, rest_ok⟩ := foldlM_addPubkeyPoint_ok rest (start + 1) (G1.add sum point)
      (fun other member => valid other (List.mem_cons_of_mem _ member))
    exact ⟨total, by rw [List.zipIdx_cons, List.foldlM_cons, added]; exact rest_ok⟩

/-- `eth_aggregate_pubkeys` succeeds on a non-empty list of keys that all pass key validation. -/
theorem ethAggregatePubkeys_ok {keys : Array BLSPubkey} (some : keys.size ≠ 0)
    (valid : ∀ key ∈ keys, ∃ point, G1.keyValidatePoint key.bytes = .ok point) :
    ∃ aggregate, ethAggregatePubkeys keys = .ok aggregate := by
  obtain ⟨total, summed⟩ := foldlM_addPubkeyPoint_ok keys.toList 0 G1.zero
    (fun key member => valid key (Array.mem_toList_iff.mp member))
  have point : aggregatePubkeyPoint keys = .ok total := by
    unfold aggregatePubkeyPoint
    rw [ite_eq_right (by simpa [Array.isEmpty] using some)]
    rw [← summed, ← Array.foldlM_toList, Array.toList_zipIdx]
  exact ⟨pointToPubkey total, by simp only [ethAggregatePubkeys, point]; rfl⟩

end LeanLh.Spec
