/-- The SHA-256 digest. -/
def Model.sha256 (data : List Std.U8) : EthLib.Consensus.Root :=
  EthLib.Cryptography.Hash.Sha256.hash32 ⟨(data.map StateAbs.byte).toArray⟩

/-- The key bytes, if they encode a key that passes `KeyValidate`. blst checks the same when it
reads a key. The error code of blst is not modelled. -/
def Model.readKey (bytes : Array Std.U8 48#usize) : core.result.Result (Array Std.U8 48#usize) bls.Error :=
  match EthLib.Cryptography.Bls.G1.keyValidatePoint (StateAbs.bytes bytes) with
  | .ok _ => .Ok bytes
  | .error .pointAtInfinity => .Err .InvalidInfinityPublicKey
  | .error _ => .Err (.BlstError .BLST_BAD_ENCODING)

/-- The bytes of the empty signature. -/
def Model.noSignature : Array Std.U8 96#usize := Array.repeat 96#usize 0#u8

/-- One key and one message. The empty signature never verifies. -/
def Model.verify (key : Array Std.U8 48#usize) (message : StateAbs.B256) (signature : Array Std.U8 96#usize) :
    Bool :=
  signature ≠ Model.noSignature ∧
    EthLib.Consensus.SignatureChecks.bls.verify ⟨StateAbs.bytes key⟩
      (EthLib.Base.bytesOfVector (StateAbs.root message)) (StateAbs.bytes signature)

/-- Several keys and one message. No keys and the empty signature never verify. -/
def Model.fastAggregateVerify (keys : List (Array Std.U8 48#usize)) (message : StateAbs.B256)
    (signature : Array Std.U8 96#usize) : Bool :=
  keys ≠ [] ∧ signature ≠ Model.noSignature ∧
    EthLib.Consensus.SignatureChecks.bls.fastAggregateVerify
      (keys.map fun k => ⟨StateAbs.bytes k⟩).toArray
      (EthLib.Base.bytesOfVector (StateAbs.root message)) (StateAbs.bytes signature)

/-- Trusted. Derived `Clone` of plain data. -/
def alloy_primitives.bits.address.Address.Insts.CoreCloneClone.clone :
    alloy_primitives.bits.address.Address → Result alloy_primitives.bits.address.Address :=
  fun a => ok a

/-- Trusted. All zeros. -/
def alloy_primitives.bits.address.Address.Insts.CoreDefaultDefault.default :
    Result alloy_primitives.bits.address.Address :=
  ok (Array.repeat 20#usize 0#u8)

/-- Trusted. Derived `Clone` of plain data. -/
def alloy_primitives.bits.fixed.FixedBytes.Insts.CoreCloneClone.clone {N : Std.Usize} :
    alloy_primitives.bits.fixed.FixedBytes N → Result (alloy_primitives.bits.fixed.FixedBytes N) :=
  fun b => ok b

/-- Trusted. Compares the bytes. -/
def alloy_primitives.bits.fixed.FixedBytes.Insts.CoreCmpPartialEqFixedBytes.eq {N : Std.Usize} :
    alloy_primitives.bits.fixed.FixedBytes N → alloy_primitives.bits.fixed.FixedBytes N →
      Result Bool :=
  fun a b => ok (decide (a.val = b.val))

/-- Trusted. The same bytes. -/
def alloy_primitives.bits.fixed.FixedBytes.Insts.CoreConvertFromArrayU8N.from {N : Std.Usize} :
    Array Std.U8 N → Result (alloy_primitives.bits.fixed.FixedBytes N) :=
  fun a => ok a

/-- Trusted. Indexes the array of bytes. -/
def alloy_primitives.bits.fixed.FixedBytes.Insts.CoreOpsIndexIndex.index
    {__IdxT : Type _} {Clause0_Output : Type _} {N : Std.Usize}
    (coreopsindexIndexArrayU8N__IdxTClause0_OutputInst : core.ops.index.Index
    (Array Std.U8 N) __IdxT Clause0_Output) :
    alloy_primitives.bits.fixed.FixedBytes N → __IdxT → Result Clause0_Output :=
  fun b i => coreopsindexIndexArrayU8N__IdxTClause0_OutputInst.index b i

/-- Trusted. The bytes of the slice. Panics when there are not `N`. -/
def alloy_primitives.bits.fixed.FixedBytes.from_slice (N : Std.Usize) :
    Slice Std.U8 → Result (alloy_primitives.bits.fixed.FixedBytes N) :=
  fun s => if h : s.val.length = N.val then ok (Array.from s.val h) else fail .panic

/-- Trusted. The bytes in order. -/
def alloy_primitives.bits.fixed.FixedBytes.as_slice {N : Std.Usize} :
    alloy_primitives.bits.fixed.FixedBytes N → Result (Slice Std.U8) :=
  fun b => ok (Std.Array.to_slice b)

/-- Trusted. Whether every byte is zero. -/
def alloy_primitives.bits.fixed.FixedBytes.is_zero {N : Std.Usize} :
    alloy_primitives.bits.fixed.FixedBytes N → Result Bool :=
  fun b => ok (b.val.all (· = 0#u8))

/-- Trusted. The same key, as bytes. -/
def bls.generic_aggregate_public_key.GenericAggregatePublicKey.to_public_key
    {Pub : Type _} {AggPub : Type _} (TAggregatePublicKeyInst :
    bls.generic_aggregate_public_key.TAggregatePublicKey AggPub Pub) :
    bls.generic_aggregate_public_key.GenericAggregatePublicKey Pub AggPub →
      Result (bls.generic_public_key.GenericPublicKey Pub) :=
  fun k => ok ⟨k.bytes⟩

/-- Trusted. The sum of the keys. blst rejects an empty list. -/
def bls.generic_aggregate_public_key.GenericAggregatePublicKey.aggregate
    {Pub : Type _} {AggPub : Type _} (TAggregatePublicKeyInst :
    bls.generic_aggregate_public_key.TAggregatePublicKey AggPub Pub) :
    Slice (bls.generic_public_key.GenericPublicKey Pub) → Result (core.result.Result
      (bls.generic_aggregate_public_key.GenericAggregatePublicKey Pub AggPub) bls.Error) :=
  fun keys => ok (match EthLib.Cryptography.Bls.Signatures.ethAggregatePubkeys
      (keys.val.map fun k => ⟨StateAbs.bytes k.bytes⟩).toArray with
    | .ok k => .Ok ⟨StateAbs.toBytes k.bytes⟩
    | .error _ => .Err (.BlstError .BLST_AGGR_TYPE_MISMATCH))

/-- Trusted. The same key, as bytes. -/
def bls.generic_public_key.GenericPublicKey.compress
    {Pub : Type _} (TPublicKeyInst : bls.generic_public_key.TPublicKey Pub) :
    bls.generic_public_key.GenericPublicKey Pub → Result
      (bls.generic_public_key_bytes.GenericPublicKeyBytes Pub) :=
  fun k => ok ⟨k.bytes⟩

/-- Trusted. Derived `Clone` of plain data. -/
def bls.generic_public_key_bytes.GenericPublicKeyBytes.Insts.CoreCloneClone.clone {Pub : Type _} :
    bls.generic_public_key_bytes.GenericPublicKeyBytes Pub → Result
      (bls.generic_public_key_bytes.GenericPublicKeyBytes Pub) :=
  fun k => ok k

/-- Trusted. The key that the bytes encode, if it is valid. -/
def bls.generic_public_key_bytes.GenericPublicKeyBytes.decompress
    {Pub : Type _} (generic_public_keyTPublicKeyInst : bls.generic_public_key.TPublicKey Pub) :
    bls.generic_public_key_bytes.GenericPublicKeyBytes Pub → Result (core.result.Result
      (bls.generic_public_key.GenericPublicKey Pub) bls.Error) :=
  fun k => ok (match Model.readKey k.bytes with
    | .Ok bytes => .Ok ⟨bytes⟩
    | .Err e => .Err e)

/-- Trusted. Compares the bytes. -/
def bls.generic_public_key_bytes.GenericPublicKeyBytes.Insts.CoreCmpPartialEqGenericPublicKeyBytes.eq
    {Pub : Type _} :
    bls.generic_public_key_bytes.GenericPublicKeyBytes Pub →
      bls.generic_public_key_bytes.GenericPublicKeyBytes Pub → Result Bool :=
  fun a b => ok (decide (a.bytes.val = b.bytes.val))

/-- Trusted. See `Model.verify`. -/
def bls.generic_signature.GenericSignature.verify
    {Pub : Type _} {Sig : Type _} (TSignatureInst : bls.generic_signature.TSignature Sig Pub)
    (generic_public_keyTPublicKeyInst : bls.generic_public_key.TPublicKey Pub)
    (corecloneCloneInst : core.clone.Clone Pub) :
    bls.generic_signature.GenericSignature Pub Sig →
      bls.generic_public_key.GenericPublicKey Pub →
      alloy_primitives.bits.fixed.FixedBytes 32#usize → Result Bool :=
  fun s k message => ok (Model.verify k.bytes message s.bytes)

/-- Trusted. Derived `Clone` of plain data. -/
def bls.generic_signature_bytes.GenericSignatureBytes.Insts.CoreCloneClone.clone
    {Pub : Type _} {Sig : Type _} (corecloneCloneInst : core.clone.Clone Pub)
    (corecloneCloneInst1 : core.clone.Clone Sig) :
    bls.generic_signature_bytes.GenericSignatureBytes Pub Sig → Result
      (bls.generic_signature_bytes.GenericSignatureBytes Pub Sig) :=
  fun s => ok s

/-- Trusted. The point that the bytes encode. All zeros encode no point.
The error code of blst is not modelled. -/
def bls.generic_signature_bytes.GenericSignatureBytes.decompress
    {Pub : Type _} {Sig : Type _} (generic_signatureTSignatureInst :
    bls.generic_signature.TSignature Sig Pub) (generic_public_keyTPublicKeyInst :
    bls.generic_public_key.TPublicKey Pub) :
    bls.generic_signature_bytes.GenericSignatureBytes Pub Sig → Result (core.result.Result
      (bls.generic_signature.GenericSignature Pub Sig) bls.Error) :=
  fun s => ok (match EthLib.Cryptography.Bls.G2.uncompress (StateAbs.bytes s.bytes) with
    | .ok _ => .Ok ⟨s.bytes⟩
    | .error _ => .Err (.BlstError .BLST_BAD_ENCODING))

/-- Trusted. Derived `Clone` of plain data. -/
def bls.Error.Insts.CoreCloneClone.clone : bls.Error → Result bls.Error :=
  fun e => ok e

/-- Trusted. SHA-256. -/
def ethereum_hashing.hash : Slice Std.U8 → Result (alloc.vec.Vec Std.U8) :=
  fun s => ok (.from (StateAbs.toRoot (Model.sha256 s.val)).val (by scalar_tac))

open Classical in
/-- Replaces the value of a key, or adds the key. -/
noncomputable def Model.insertEntry {K V : Type} (entries : List (K × V)) (key : K) (v : V) : List (K × V) :=
  if ∃ e ∈ entries, e.1 = key then entries.map fun e => if e.1 = key then (key, v) else e
  else entries ++ [(key, v)]

open Classical in
/-- Adds a value that is not there yet. -/
noncomputable def Model.insertVal {T : Type} (vals : List T) (x : T) : List T :=
  if x ∈ vals then vals else vals ++ [x]

/-- The bytes of an integer, least significant first. -/
def Model.leBytes (x : Nat) (k : Nat) : List Std.U8 :=
  (List.range k).map fun i => ⟨BitVec.ofNat 8 (x / 256 ^ i)⟩

open Classical in
/-- Trusted. The integer square root of a `u64`, the only type that the code calls it with. -/
noncomputable def integer_sqrt.IntegerSquareRoot.integer_sqrt {Self : Type} : Self → Result Self :=
  fun x => if h : Self = Std.U64 then
      ok (cast h.symm (Std.U64.ofNatCore (Nat.sqrt (cast h x).val)
        (Nat.lt_of_le_of_lt (Nat.sqrt_le_self _) (by scalar_tac))))
    else fail .undef

/-- Trusted. Derived `Clone`. -/
def merkle_proof.MerkleTreeError.Insts.CoreCloneClone.clone :
    merkle_proof.MerkleTreeError → Result merkle_proof.MerkleTreeError :=
  fun e => ok e

/-- The number of bits. A bitfield fits in memory, so the remainder changes nothing. -/
def Model.bitLen {T : Type _} (b : ssz.bitfield.Bitfield T) : Std.Usize :=
  Std.Usize.ofNatCore (b.bits.length % 2 ^ System.Platform.numBits) (Nat.mod_lt _ (by positivity))

/-- Trusted. Derived `Clone`. -/
def ssz.bitfield.Bitfield.Insts.CoreCloneClone.clone
    {T : Type _} : ssz.bitfield.Bitfield T → Result (ssz.bitfield.Bitfield T) :=
  fun b => ok b

/-- Trusted. Writes bit `i`, or returns `OutOfBounds`. -/
def ssz.bitfield.Bitfield.set {T : Type _} :
    ssz.bitfield.Bitfield T → Std.Usize → Bool → Result
      ((core.result.Result Unit ssz.bitfield.Error) × (ssz.bitfield.Bitfield T)) :=
  fun b i v =>
    if i.val < b.bits.length then ok (.Ok (), ⟨b.bits.set i.val v⟩)
    else ok (.Err (.OutOfBounds i (Model.bitLen b)), b)

/-- Trusted. Reads bit `i`, or returns `OutOfBounds`. -/
def ssz.bitfield.Bitfield.get {T : Type _} :
    ssz.bitfield.Bitfield T → Std.Usize → Result (core.result.Result Bool ssz.bitfield.Error) :=
  fun b i => match b.bits[i.val]? with
    | some v => ok (.Ok v)
    | none => ok (.Err (.OutOfBounds i (Model.bitLen b)))

/-- Trusted. Moves each bit up by `n` and clears the low `n` bits. -/
def ssz.bitfield.Bitfield.shift_up {T : Type _} :
    ssz.bitfield.Bitfield T → Std.Usize → Result ((core.result.Result Unit
      ssz.bitfield.Error) × (ssz.bitfield.Bitfield T)) :=
  fun b n =>
    if n.val ≤ b.bits.length then
      ok (.Ok (), ⟨List.replicate n.val false ++ b.bits.take (b.bits.length - n.val)⟩)
    else ok (.Err (.OutOfBounds n (Model.bitLen b)), b)

/-- Trusted. Derived `Clone`. -/
def ssz.decode.DecodeError.Insts.CoreCloneClone.clone :
    ssz.decode.DecodeError → Result ssz.decode.DecodeError :=
  fun e => ok e

/-- Trusted. The values of the `Vec`, which must be `N`. -/
def ssz_types.fixed_vector.FixedVector.new.U[N] {T0 : Type _} :
    alloc.vec.Vec T0 → Result
      (core.result.Result (ssz_types.fixed_vector.FixedVector.U[N] T0) ssz_types.Error) :=
  fun v => ok (if h : v.val.length = N then .Ok ⟨v, h⟩ else .Err (.OutOfBounds v.len N#usize))

/-- Trusted. An iterator over the values. -/
def ssz_types.fixed_vector.IntoIterator.into_iter.U[N] {T0 : Type _} :
    ssz_types.fixed_vector.FixedVector.U[N] T0 → Result (alloc.vec.into_iter.IntoIter T0) :=
  fun v => alloc.vec.IntoIteratorVec.into_iter v.vec

/-- Trusted. Derived `Clone`. -/
def ssz_types.Error.Insts.CoreCloneClone.clone : ssz_types.Error → Result ssz_types.Error :=
  fun e => ok e

/-- Trusted. The number that the type stands for: `UInt<U, B>` is `2 * U + B`. -/
def typenum.uint.Unsigned.to_u64.U[A]_U[B] : Result Std.U64 := ok (Std.U64.ofNat (2 * A + B))

/-- Trusted. The number that the type stands for: `UInt<U, B>` is `2 * U + B`. -/
def typenum.uint.Unsigned.to_usize.U[A]_U[B] : Result Std.Usize := ok (Std.Usize.ofNat (2 * A + B))

/-- Trusted. The value of the key. Equal keys in Rust are equal here. -/
noncomputable def rpds.map.hash_trie_map.HashTrieMap.get
  {K V P H Q Clause0_Hasher : Type} :
  rpds.map.hash_trie_map.HashTrieMap K V P H Clause0_Hasher → Q → Result (Option V) :=
  fun m key => ok ((m.entries.find? fun e => @decide (HEq e.1 key) (Classical.propDecidable _)).map (·.2))

/-- Trusted. The map with the new value for the key. -/
noncomputable def rpds.map.hash_trie_map.HashTrieMap.insert_mut
  {K V P H Clause0_Hasher : Type} :
  rpds.map.hash_trie_map.HashTrieMap K V P H Clause0_Hasher → K → V →
    Result (rpds.map.hash_trie_map.HashTrieMap K V P H Clause0_Hasher) :=
  fun m key v => ok ⟨Model.insertEntry m.entries key v⟩

/-- Trusted. No entries. -/
def rpds.map.hash_trie_map.HashTrieMap.Insts.CoreDefaultDefault.default
  (K V P H Clause0_Hasher : Type _) :
  Result (rpds.map.hash_trie_map.HashTrieMap K V P H Clause0_Hasher) :=
  ok ⟨[]⟩

/-- Trusted. Whether the set has the value. -/
noncomputable def rpds.set.hash_trie_set.HashTrieSet.contains
  {T P H V Clause0_Hasher : Type} :
  rpds.set.hash_trie_set.HashTrieSet T P H Clause0_Hasher → V → Result Bool :=
  fun s x => ok (s.vals.any fun y => @decide (HEq y x) (Classical.propDecidable _))

/-- Trusted. The set with the value. -/
noncomputable def rpds.set.hash_trie_set.HashTrieSet.insert_mut
  {T P H Clause0_Hasher : Type} :
  rpds.set.hash_trie_set.HashTrieSet T P H Clause0_Hasher → T →
    Result (rpds.set.hash_trie_set.HashTrieSet T P H Clause0_Hasher) :=
  fun s x => ok ⟨Model.insertVal s.vals x⟩

/-- Trusted. No values. -/
def rpds.set.hash_trie_set.HashTrieSet.Insts.CoreDefaultDefault.default
  (T P H Clause0_Hasher : Type _) :
  Result (rpds.set.hash_trie_set.HashTrieSet T P H Clause0_Hasher) :=
  ok ⟨[]⟩
