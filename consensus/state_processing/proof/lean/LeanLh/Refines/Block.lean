module

public import LeanLh.Refines.Step

/-!
# The block of a fork

A block, its message and its body at Fulu or Gloas, the value that the code passes around for each, and what
it is in the spec.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus
open LeanLh.StateAbs lean_entry

/-- The body of a block. -/
def BodyOf : Live → Type
  | .fulu => types.block.beacon_block_body.BeaconBlockBodyFulu
  | .gloas => types.block.beacon_block_body.BeaconBlockBodyGloas

/-- The message of a block. -/
def MessageOf : Live → Type
  | .fulu => types.block.beacon_block.BeaconBlockFulu
  | .gloas => types.block.beacon_block.BeaconBlockGloas

/-- A signed block. -/
def BlockOf : Live → Type
  | .fulu => types.block.signed_beacon_block.SignedBeaconBlockFulu
  | .gloas => types.block.signed_beacon_block.SignedBeaconBlockGloas

variable {f : Live}

namespace BodyOf

def ref : {f : Live} → BodyOf f → types.block.beacon_block_body.BeaconBlockBodyRef
  | .fulu, b => .Fulu b
  | .gloas, b => .Gloas b

def abs : {f : Live} → BodyOf f → BeaconBlockBody Preset.mainnet f.fork
  | .fulu, b => bodyFulu b
  | .gloas, b => bodyGloas b

end BodyOf

namespace MessageOf

def ref : {f : Live} → MessageOf f → types.block.beacon_block.BeaconBlockRef
  | .fulu, b => .Fulu b
  | .gloas, b => .Gloas b

def body : {f : Live} → MessageOf f → BodyOf f
  | .fulu, b => types.block.beacon_block.BeaconBlockFulu.body b
  | .gloas, b => types.block.beacon_block.BeaconBlockGloas.body b

def abs : {f : Live} → MessageOf f → BeaconBlock Preset.mainnet f.fork
  | .fulu, b => messageFulu b
  | .gloas, b => messageGloas b

end MessageOf

namespace BlockOf

def signed : {f : Live} → BlockOf f → types.block.signed_beacon_block.SignedBeaconBlock
  | .fulu, b => .Fulu b
  | .gloas, b => .Gloas b

def message : {f : Live} → BlockOf f → MessageOf f
  | .fulu, b => types.block.signed_beacon_block.SignedBeaconBlockFulu.message b
  | .gloas, b => types.block.signed_beacon_block.SignedBeaconBlockGloas.message b

def abs : {f : Live} → BlockOf f → SignedBeaconBlock Preset.mainnet f.fork
  | .fulu, b => blockFulu b
  | .gloas, b => blockGloas b

end BlockOf

end LeanLh.Refines
