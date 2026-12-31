module

public import LeanLh.Refines.Block
public import LeanLh.Refines.Committees.Basics
public import EthLib.Consensus.Transition.Operations
public import EthLib.Consensus.Proofs.Transition.Totality.Bound

/-!
# Attestations and slashings: the definitions

- `AttestationOf`, `IndexedOf` and `AttesterSlashingOf` are the types of one fork, with their value in the spec.
- `VotesReady` is what the attestations need of the state, besides `BlockReady`.
- `IndexedOk` and `PayloadIndexedOk` are the invariants of the two maps of the context.
- `RootsDiffer` is the one condition on SHA-256: two different attestations of a block have different roots.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz
open LeanLh.StateAbs lean_entry

/-! ## The containers of a fork -/

/-- An attestation. -/
def AttestationOf : Live → Type
  | .fulu => types.attestation.attestation.AttestationElectra
  | .gloas => types.attestation.attestation.AttestationGloas

/-- An indexed attestation. -/
def IndexedOf : Live → Type
  | .fulu => types.attestation.indexed_attestation.IndexedAttestationElectra
  | .gloas => types.attestation.indexed_attestation.IndexedAttestationGloas

/-- An attester slashing. -/
def AttesterSlashingOf : Live → Type
  | .fulu => types.slashing.attester_slashing.AttesterSlashingElectra
  | .gloas => types.slashing.attester_slashing.AttesterSlashingGloas

namespace AttestationOf

def ref : {f : Live} → AttestationOf f → types.attestation.attestation.AttestationRef
  | .fulu, a => .Electra a
  | .gloas, a => .Gloas a

def abs : {f : Live} → AttestationOf f → Attestation Preset.mainnet f.fork
  | .fulu, a => attestationFulu a
  | .gloas, a => attestationGloas a

def data : {f : Live} → AttestationOf f → types.attestation.attestation_data.AttestationData
  | .fulu, a => types.attestation.attestation.AttestationElectra.data a
  | .gloas, a => types.attestation.attestation.AttestationGloas.data a

/-- One bit for each member of the committees. -/
def bits : {f : Live} → AttestationOf f → List Bool
  | .fulu, a => (types.attestation.attestation.AttestationElectra.aggregation_bits a).bits
  | .gloas, a => (types.attestation.attestation.AttestationGloas.aggregation_bits a).bits

/-- One bit for each committee. -/
def committeeBits : {f : Live} → AttestationOf f → ssz.bitfield.Bitfield ssz.bitfield.Fixed.U64
  | .fulu, a => types.attestation.attestation.AttestationElectra.committee_bits a
  | .gloas, a => types.attestation.attestation.AttestationGloas.committee_bits a

/-- The lengths that the Rust types give. The model of a bitfield keeps no bound, so a theorem takes them.
Every decoded attestation has them. -/
structure Sized {f : Live} (a : AttestationOf f) : Prop where
  bits : a.bits.length ≤ f.limit 131072
  bits' : a.bits.length ≤ Usize.max
  committees : a.committeeBits.bits.length = 64

end AttestationOf

namespace IndexedOf

def ref : {f : Live} → IndexedOf f → types.attestation.indexed_attestation.IndexedAttestationRef
  | .fulu, a => .Electra a
  | .gloas, a => .Gloas a

def owned : {f : Live} → IndexedOf f → types.attestation.indexed_attestation.IndexedAttestation
  | .fulu, a => .Electra a
  | .gloas, a => .Gloas a

def abs : {f : Live} → IndexedOf f → IndexedAttestation Preset.mainnet f.fork
  | .fulu, a => indexedAttestationFulu a
  | .gloas, a => indexedAttestationGloas a

def data : {f : Live} → IndexedOf f → types.attestation.attestation_data.AttestationData
  | .fulu, a => types.attestation.indexed_attestation.IndexedAttestationElectra.data a
  | .gloas, a => types.attestation.indexed_attestation.IndexedAttestationGloas.data a

/-- The indices of the validators that signed. -/
def indices : {f : Live} → IndexedOf f → alloc.vec.Vec U64
  | .fulu, a => (types.attestation.indexed_attestation.IndexedAttestationElectra.attesting_indices a).vec
  | .gloas, a => (types.attestation.indexed_attestation.IndexedAttestationGloas.attesting_indices a).vec

end IndexedOf

namespace AttesterSlashingOf

def ref : {f : Live} → AttesterSlashingOf f → types.slashing.attester_slashing.AttesterSlashingRef
  | .fulu, s => .Electra s
  | .gloas, s => .Gloas s

def abs : {f : Live} → AttesterSlashingOf f → AttesterSlashing Preset.mainnet f.fork
  | .fulu, s => attesterSlashingFulu s
  | .gloas, s => attesterSlashingGloas s

def first : {f : Live} → AttesterSlashingOf f → IndexedOf f
  | .fulu, s => types.slashing.attester_slashing.AttesterSlashingElectra.attestation_1 s
  | .gloas, s => types.slashing.attester_slashing.AttesterSlashingGloas.attestation_1 s

def second : {f : Live} → AttesterSlashingOf f → IndexedOf f
  | .fulu, s => types.slashing.attester_slashing.AttesterSlashingElectra.attestation_2 s
  | .gloas, s => types.slashing.attester_slashing.AttesterSlashingGloas.attestation_2 s

end AttesterSlashingOf

namespace BodyOf

/-- The attestations of a block. -/
def attestations : {f : Live} → BodyOf f → List (AttestationOf f)
  | .fulu, b => (types.block.beacon_block_body.BeaconBlockBodyFulu.attestations b).vec.val
  | .gloas, b => (types.block.beacon_block_body.BeaconBlockBodyGloas.attestations b).vec.val

/-- The attester slashings of a block. -/
def attesterSlashings : {f : Live} → BodyOf f → List (AttesterSlashingOf f)
  | .fulu, b => (types.block.beacon_block_body.BeaconBlockBodyFulu.attester_slashings b).vec.val
  | .gloas, b => (types.block.beacon_block_body.BeaconBlockBodyGloas.attester_slashings b).vec.val

/-- The proposer slashings of a block. -/
def proposerSlashings : {f : Live} → BodyOf f → Slice types.slashing.proposer_slashing.ProposerSlashing
  | .fulu, b => (types.block.beacon_block_body.BeaconBlockBodyFulu.proposer_slashings b).vec.deref
  | .gloas, b => (types.block.beacon_block_body.BeaconBlockBodyGloas.proposer_slashings b).vec.deref

end BodyOf

variable {f : Live}

/-! ## What the attestations need of the state -/

/-- The conditions on the spec state. Every state that a chain reaches has them. -/
structure VotesFit {fork : Fork} (config : Config) (t : BeaconState Preset.mainnet fork) : Prop where
  /-- The slot is far from the end of `u64`. The spec adds 8192 to the slot of a vote that Lighthouse does not
  always read a block root for. -/
  slot : t.slot.toNat + 8192 < 2 ^ 64
  /-- The fork of the state is the one of the schedule. Lighthouse reads the schedule at the slot of a vote. -/
  schedule : config.consensusForkAtEpoch (getCurrentEpoch t) = fork
  /-- No effective balance is above 2048 ETH. Lighthouse has a table of base rewards up to there. -/
  capped : ∀ validator ∈ t.validators.data, validator.effectiveBalance.toNat ≤ 2048 * 10 ^ 9
  /-- The effective balances sum to less than `2^64` Gwei. The totals of the attesting balances add them. -/
  total : effectiveBalanceSum t < 2 ^ 64

/-- The bits of the available payloads have the length of their Rust type. The model of a bitfield keeps no
length. Fulu has no such bits. -/
def AvailabilitySized : {f : Live} → View f → Prop
  | .fulu, _ => True
  | .gloas, v => v.extra.execution_payload_availability.bits.length = 8192

/-- What the attestations of a block need of the state, besides `BlockReady`. -/
structure VotesReady (config : Config) (v : View f) : Prop where
  availability : AvailabilitySized v
  fit : VotesFit config v.abs
  previous : CommitteesBuilt v .Previous
  current : CommitteesBuilt v .Current
  epoch : ∃ inner, v.epoch_cache.inner = some inner ∧ inner.value.key.epoch = v.currentEpoch

/-- The attestations read the slot, the registry, the committees, the effective balances and the available
payloads. A step that keeps them keeps `VotesReady`. -/
theorem VotesReady.congr {config : Config} {v w : View f} (h : VotesReady config v) (slot : w.slot = v.slot)
    (validators : w.validators = v.validators) (committees : w.committee_caches = v.committee_caches)
    (epoch : w.epoch_cache = v.epoch_cache) (availability : AvailabilitySized v → AvailabilitySized w) :
    VotesReady config w := by
  have slots : w.abs.slot = v.abs.slot := by rw [View.abs_slot, View.abs_slot, slot]
  have registry : w.abs.validators.data = v.abs.validators.data := by
    rw [View.abs_validators, View.abs_validators, validators]
  have now : getCurrentEpoch w.abs = getCurrentEpoch v.abs := by simp only [getCurrentEpoch, slots]
  have before : getPreviousEpoch w.abs = getPreviousEpoch v.abs := by simp only [getPreviousEpoch, now]
  have built : ∀ relative, relative ≠ .Next → CommitteesBuilt v relative → CommitteesBuilt w relative := by
    intro relative near ⟨cache, place, key⟩
    refine ⟨cache, by rw [committees]; exact place, ?_⟩
    rw [key]
    cases relative with
    | Previous => simp only [epochOf, before]
    | Current => simp only [epochOf, now]
    | Next => exact absurd rfl near
  obtain ⟨inner, some, key⟩ := h.epoch
  refine ⟨availability h.availability, ⟨by rw [slots]; exact h.fit.slot, by rw [now]; exact h.fit.schedule, by rw [registry]; exact h.fit.capped, ?_⟩,
    built _ (by simp) h.previous, built _ (by simp) h.current, inner, by rw [epoch, some], ?_⟩
  · have := h.fit.total
    simpa only [effectiveBalanceSum, registry] using this
  · rw [key]
    simp only [View.currentEpoch, now]

/-! ## The maps of the context -/

/-- Two attestations of a list that have the same root are the same attestation.

The context keeps the indexed attestations by the root of the attestation, so it would take one for the other.
Two different attestations with the same root are a collision of SHA-256. -/
def RootsDiffer {α : Type} [SszType α] (attestations : List α) : Prop :=
  ∀ a ∈ attestations, ∀ b ∈ attestations, SszType.hashTreeRoot a = SszType.hashTreeRoot b → a = b

/-- The indexed attestation that the code computes when the context has none. -/
def AttestationOf.indexed {f : Live} (state : types.state.beacon_state.BeaconState) (a : AttestationOf f) :
    Result (core.result.Result types.attestation.indexed_attestation.IndexedAttestation
      (state_processing.per_block_processing.errors.BlockOperationError
        state_processing.per_block_processing.errors.AttestationInvalid)) :=
  match f with
  | .fulu => state_processing.common.get_attesting_indices.attesting_indices_electra.get_indexed_attestation_from_state
      state a
  | .gloas => state_processing.common.get_attesting_indices.attesting_indices_gloas.get_indexed_attestation_from_state
      state a

/-- Each indexed attestation of the context is the one that the code computes for an attestation of the list
with that root. -/
structure IndexedOk (v : View f) (ctxt : state_processing.consensus_context.ConsensusContext)
    (attestations : List (AttestationOf f)) : Prop where
  entries : ∀ key indexed, (key, indexed) ∈ ctxt.indexed_attestations.entries →
    ∃ a ∈ attestations, treeRoot a.abs = ok key ∧ a.indexed v.state = ok (.Ok indexed)

/-- The same for the payload attestations. -/
structure PayloadIndexedOk (spec : types.core.chain_spec.ChainSpec) (v : View f)
    (ctxt : state_processing.consensus_context.ConsensusContext)
    (attestations : List types.attestation.payload_attestation.PayloadAttestation) : Prop where
  entries : ∀ key indexed, (key, indexed) ∈ ctxt.indexed_payload_attestations.entries →
    ∃ a ∈ attestations, treeRoot (payloadAttestation a) = ok key ∧
      state_processing.common.get_payload_attesting_indices.get_indexed_payload_attestation v.state a spec =
        ok (.Ok indexed)

/-- An indexed payload attestation, in the spec. -/
def indexedPayloadAttestation (a : types.attestation.indexed_payload_attestation.IndexedPayloadAttestation) :
    IndexedPayloadAttestation Preset.mainnet :=
  ⟨⟨(a.attesting_indices.vec.val.map u64).toArray, by
      simp only [List.size_toArray, List.length_map]
      exact a.attesting_indices.len_le⟩,
    payloadAttestationData a.data, aggregateSignature a.signature⟩

theorem IndexedOk.empty {v : View f} {ctxt : state_processing.consensus_context.ConsensusContext}
    (empty : ctxt.indexed_attestations.entries = []) (attestations : List (AttestationOf f)) :
    IndexedOk v ctxt attestations :=
  ⟨fun _ _ entry => absurd (empty ▸ entry) (by simp)⟩

theorem PayloadIndexedOk.empty {spec : types.core.chain_spec.ChainSpec} {v : View f}
    {ctxt : state_processing.consensus_context.ConsensusContext}
    (empty : ctxt.indexed_payload_attestations.entries = [])
    (attestations : List types.attestation.payload_attestation.PayloadAttestation) :
    PayloadIndexedOk spec v ctxt attestations :=
  ⟨fun _ _ entry => absurd (empty ▸ entry) (by simp)⟩

/-! ## What the attestations change -/

/-- From Gloas an attestation adds to the weight of a builder payment. Fulu has none. -/
def PaymentsOnly : {f : Live} → f.Extra → f.Extra → Prop
  | .fulu, extra, extra' => extra' = extra
  | .gloas, extra, extra' => ∃ payments, extra' = { extra with builder_pending_payments := payments }

/-- The attestations change the participation flags with their totals, the balance of the proposer and the
builder payments. -/
def AttestationsKeep (v w : View f) : Prop :=
  ∃ previous current balances progressive extra,
    w = { v with
      previous_epoch_participation := previous, current_epoch_participation := current, balances := balances,
      progressive_balances_cache := progressive, extra := extra } ∧
    PaymentsOnly v.extra extra

/-- The slashings change the registry, the balances, the churn of the exits and the builder payments. -/
def SlashingsKeep (v w : View f) : Prop :=
  ∃ validators balances slashings exit_cache slashings_cache progressive_balances_cache left epoch extra,
    w = { v with
      validators, balances, slashings, exit_cache, slashings_cache, progressive_balances_cache,
      exit_balance_to_consume := left, earliest_exit_epoch := epoch, extra } ∧
    PaymentsOnly v.extra extra

theorem PaymentsOnly.refl {f : Live} (extra : f.Extra) : PaymentsOnly extra extra := by
  cases f with
  | fulu => rfl
  | gloas => exact ⟨_, rfl⟩

theorem PaymentsOnly.trans {f : Live} {a b c : f.Extra} (one : PaymentsOnly a b) (two : PaymentsOnly b c) :
    PaymentsOnly a c := by
  cases f with
  | fulu => exact Eq.trans two one
  | gloas =>
    obtain ⟨p, rfl⟩ := one
    obtain ⟨q, rfl⟩ := two
    exact ⟨q, rfl⟩

/-- The same bits of available payloads. -/
theorem PaymentsOnly.availability {f : Live} {v w : View f} (h : PaymentsOnly v.extra w.extra)
    (sized : AvailabilitySized v) : AvailabilitySized w := by
  cases f with
  | fulu => trivial
  | gloas =>
    obtain ⟨p, same⟩ := h
    simp only [AvailabilitySized, same]
    exact sized

theorem AttestationsKeep.refl (v : View f) : AttestationsKeep v v :=
  ⟨_, _, _, _, _, rfl, PaymentsOnly.refl _⟩

theorem AttestationsKeep.trans {u v w : View f} (one : AttestationsKeep u v) (two : AttestationsKeep v w) :
    AttestationsKeep u w := by
  obtain ⟨a, b, c, d, e, rfl, extra⟩ := one
  obtain ⟨a', b', c', d', e', rfl, extra'⟩ := two
  exact ⟨a', b', c', d', e', rfl, extra.trans extra'⟩

theorem SlashingsKeep.refl (v : View f) : SlashingsKeep v v :=
  ⟨_, _, _, _, _, _, _, _, _, rfl, PaymentsOnly.refl _⟩

theorem SlashingsKeep.trans {u v w : View f} (one : SlashingsKeep u v) (two : SlashingsKeep v w) :
    SlashingsKeep u w := by
  obtain ⟨a, b, c, d, e, g, h, i, j, rfl, extra⟩ := one
  obtain ⟨a', b', c', d', e', g', h', i', j', rfl, extra'⟩ := two
  exact ⟨a', b', c', d', e', g', h', i', j', rfl, extra.trans extra'⟩

end LeanLh.Refines
