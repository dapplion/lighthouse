import LeanLh.Refines.Final.Main
import LeanLh.Refines.Final.ImportChain
import LeanLh.Refines.Segment.Segment

/-! The final theorems use only the three standard axioms of Lean. `LeanLh.lean` checks the same for each constant of the proof. -/

open Lean in
/-- Fail if a definition or a theorem in a file of `LeanLh/` depends on another axiom than the three of Lean. -/
def LeanLh.checkAxioms : CoreM Unit := do
  let env ← getEnv
  for entry in env.constants.map₁.toList do
    let item := entry.1
    let some file := env.getModuleIdxFor? item | continue
    unless Name.isPrefixOf `LeanLh env.header.moduleNames[file.toNat]! do continue
    for used in ← collectAxioms item do
      unless [``propext, ``Classical.choice, ``Quot.sound].contains used do
        throwError "{item} depends on the axiom {used}"

/-- info: 'LeanLh.Refines.lighthouse_transition' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in
#print axioms LeanLh.Refines.lighthouse_transition

/-- info: 'LeanLh.Refines.lighthouse_accepts_iff' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in
#print axioms LeanLh.Refines.lighthouse_accepts_iff

/-- info: 'LeanLh.Refines.lighthouse_chain' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in
#print axioms LeanLh.Refines.lighthouse_chain

/-- info: 'LeanLh.Refines.lighthouse_mainnet' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in
#print axioms LeanLh.Refines.lighthouse_mainnet

/-- info: 'LeanLh.Refines.lighthouse_import' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in
#print axioms LeanLh.Refines.lighthouse_import

/-- info: 'LeanLh.Refines.lighthouse_import_mainnet' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in
#print axioms LeanLh.Refines.lighthouse_import_mainnet

/-- info: 'LeanLh.Refines.lighthouse_import_refused' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in
#print axioms LeanLh.Refines.lighthouse_import_refused

/-- info: 'LeanLh.Refines.lighthouse_import_mainnet_refused' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in
#print axioms LeanLh.Refines.lighthouse_import_mainnet_refused

/-- info: 'LeanLh.Refines.lighthouse_import_chain' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in
#print axioms LeanLh.Refines.lighthouse_import_chain

/-- info: 'LeanLh.Refines.lighthouse_import_chain_mainnet' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in
#print axioms LeanLh.Refines.lighthouse_import_chain_mainnet

/-- info: 'LeanLh.Refines.lighthouse_segment' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in
#print axioms LeanLh.Refines.lighthouse_segment

/-- info: 'LeanLh.Refines.lighthouse_segment_mainnet' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in
#print axioms LeanLh.Refines.lighthouse_segment_mainnet

/-- info: 'LeanLh.Refines.lighthouse_segment_refused' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in
#print axioms LeanLh.Refines.lighthouse_segment_refused

/-- info: 'LeanLh.Refines.lighthouse_segment_refused_mainnet' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in
#print axioms LeanLh.Refines.lighthouse_segment_refused_mainnet

/-- info: 'LeanLh.Refines.lighthouse_segment_epochs' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in
#print axioms LeanLh.Refines.lighthouse_segment_epochs

/-- info: 'LeanLh.Refines.lighthouse_segment_epochs_mainnet' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in
#print axioms LeanLh.Refines.lighthouse_segment_epochs_mainnet

/-- info: 'LeanLh.Refines.lighthouse_segment_epochs_refused' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in
#print axioms LeanLh.Refines.lighthouse_segment_epochs_refused
