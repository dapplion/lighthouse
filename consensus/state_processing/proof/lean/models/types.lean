-- Trusted models of the types that Charon keeps opaque.
-- `fill-models.py` puts each block in the place of the axiom of the same name.
-- A name that ends in `U[N]` stands for the instances at every size `N`.
-- Blocks under `Model` are helpers, placed before the others.

/-- A list of at most `N` values that fits in memory. -/
structure Model.BoundedList (N : Nat) (T : Type u) : Type u where
  vals : List T
  len_le : vals.length ≤ N
  len_le_max : vals.length ≤ Usize.max

/-- A list of exactly `N` values. -/
structure Model.FixedList (N : Nat) (T : Type u) : Type u where
  vals : List T
  len_eq : vals.length = N

/-- A `Vec` of at most `N` values. -/
structure Model.BoundedVec (N : Nat) (T : Type u) : Type u where
  vec : alloc.vec.Vec T
  len_le : vec.val.length ≤ N

/-- A `Vec` of exactly `N` values. -/
structure Model.FixedVec (N : Nat) (T : Type u) : Type u where
  vec : alloc.vec.Vec T
  len_eq : vec.val.length = N

/-- An iterator over a list: the values it has not returned yet. -/
structure Model.Iter (T : Type u) : Type u where
  rest : List T

/-- A copy-on-write iterator: the values it returned, each as its pointer left it, and the others. -/
structure Model.IterCow (T : Type u) : Type u where
  done : List T
  rest : List T
  len_le_max : done.length + rest.length ≤ Usize.max

/-- Trusted. The values of the list, with the pending updates of its map applied.
A list has at most `N` values: `push` and `try_from_iter` check it. -/
abbrev milhouse.list.List.U[N] (T0 : Type u) (_T1 : Type v) : Type u := Model.BoundedList N T0

/-- Trusted. The values of the list, with the pending updates of its map applied. -/
abbrev milhouse.progressive_list.ProgressiveList (T : Type u) (_U : Type v) : Type u :=
  Model.BoundedList Usize.max T

/-- Trusted. The values of the vector, with the pending updates of its map applied.
A vector has `N` values: every constructor checks it and no method changes it. -/
abbrev milhouse.vector.Vector.U[N] (T0 : Type u) (_T1 : Type v) : Type u := Model.FixedList N T0

/-- Trusted. The list that the view borrows. -/
inductive milhouse.any_list.AnyListMut.U[N] (T0 : Type u) (T1 : Type v) : Type u where
  | Basic (list : Model.BoundedList N T0)
  | Progressive (list : Model.BoundedList Usize.max T0)

/-- Trusted. An iterator over the updated values. -/
abbrev milhouse.interface_iter.InterfaceIter (T : Type u) (_U : Type v) : Type u := Model.Iter T

/-- Trusted. An iterator over the updated values. -/
abbrev milhouse.progressive_list.ProgressiveListIter (T : Type u) (_U : Type v) : Type u :=
  Model.Iter T

/-- Trusted. See `Model.IterCow`. -/
abbrev milhouse.interface_iter.InterfaceIterCow (T : Type u) (_U : Type v) : Type u :=
  Model.IterCow T

/-- Trusted. See `Model.IterCow`. -/
abbrev milhouse.any_list.AnyListIterCow (T : Type u) (_U : Type v) : Type u := Model.IterCow T

/-- Trusted. A `Cow` is the current value of one list element.
`make_mut` returns the value to write. Its error, `CowMissingEntry`, needs an immutable `Cow`
without a map entry, which milhouse's lists never build. -/
structure milhouse.cow.Cow (T : Type u) : Type u where
  value : T

/-- Trusted. A `Vec` whose length `new`, `push` and `try_from` keep at `N` or below. -/
abbrev ssz_types.variable_list.VariableList.U[N] (T0 : Type u) : Type u := Model.BoundedVec N T0

/-- Trusted. As `VariableList`. The limit 2^64 - 1 stands for no limit. -/
abbrev ssz_types.progressive_variable_list.ProgressiveVariableList.U[N] (T0 : Type u) : Type u :=
  Model.BoundedVec N T0

/-- Trusted. A `Vec` whose length `new` and `try_from` fix at `N`. -/
abbrev ssz_types.fixed_vector.FixedVector.U[N] (T0 : Type u) : Type u := Model.FixedVec N T0

/-- Trusted. The bits of a bitfield; its length is the length of the list. -/
structure ssz.bitfield.Bitfield (T : Type u) : Type where
  bits : List Bool

/-- Trusted. The bits that the iterator has not returned yet. -/
structure ssz.bitfield.BitIter (T : Type u) : Type where
  rest : List Bool

/-- Trusted. The bytes; equality compares them. -/
structure bls.generic_public_key_bytes.GenericPublicKeyBytes (Pub : Type u) : Type where
  bytes : Array Std.U8 48#usize

/-- Trusted. The bytes; equality compares them. -/
structure bls.generic_signature_bytes.GenericSignatureBytes (Pub : Type u) (Sig : Type v) : Type where
  bytes : Array Std.U8 96#usize

/-- Trusted. A decompressed key, named by its compressed bytes. -/
structure bls.generic_public_key.GenericPublicKey (Pub : Type u) : Type where
  bytes : Array Std.U8 48#usize

/-- Trusted. An aggregated key, named by its compressed bytes. -/
structure bls.generic_aggregate_public_key.GenericAggregatePublicKey (Pub : Type u) (AggPub : Type v) :
    Type where
  bytes : Array Std.U8 48#usize

/-- Trusted. A decompressed signature, named by its compressed bytes. All zeros is the empty one. -/
structure bls.generic_signature.GenericSignature (Pub : Type u) (Sig : Type v) : Type where
  bytes : Array Std.U8 96#usize

/-- Trusted. A decompressed signature, named by its compressed bytes. All zeros is the empty one. -/
structure bls.generic_aggregate_signature.GenericAggregateSignature (Pub : Type u) (AggPub : Type v)
    (Sig : Type w) (AggSig : Type z) : Type where
  bytes : Array Std.U8 96#usize

/-- Trusted. The wrapped signature, by its compressed bytes. -/
structure bls.generic_signature_set.WrappedSignature (Pub : Type u) (AggPub : Type v) (Sig : Type w)
    (AggSig : Type z) : Type where
  bytes : Array Std.U8 96#usize

/-- Trusted. A signature, the keys that signed, by their compressed bytes, and the message. -/
structure bls.generic_signature_set.GenericSignatureSet (Pub : Type u) (AggPub : Type v) (Sig : Type w)
    (AggSig : Type z) : Type where
  signature : Array Std.U8 96#usize
  signing_keys : List (Array Std.U8 48#usize)
  message : Array Std.U8 32#usize

/-- Trusted. An `Arc` is the value it shares. -/
structure alloc.rcs.arc.Arc (T : Type u) : Type u where
  value : T

/-- Trusted. The values; where they are stored does not matter. -/
structure smallvec.SmallVec (A : Type u) (Clause0_Item : Type v) : Type v where
  vec : alloc.vec.Vec Clause0_Item

/-- Trusted. An unsigned integer of `BITS` bits. -/
structure ruint.Uint (BITS : Std.Usize) (LIMBS : Std.Usize) : Type where
  bv : BitVec BITS.val

/-- Trusted. The keys with their values, in the order of insertion.
Rust gives no order; no code here iterates over the map. -/
structure std.collections.hash.map.HashMap (K : Type u) (V : Type v) (S : Type w) (A : Type z) :
    Type (max u v) where
  entries : List (K × V)

/-- Trusted. The map that the entry borrows, and the key, which it does not have. -/
structure std.collections.hash.map.VacantEntry (K : Type u) (V : Type v) (A : Type z) :
    Type (max u v) where
  entries : List (K × V)
  key : K

/-- Trusted. The map that the entry borrows, split at the key. -/
structure std.collections.hash.map.OccupiedEntry (K : Type u) (V : Type v) (A : Type z) :
    Type (max u v) where
  before : List (K × V)
  key : K
  value : V
  after : List (K × V)

/-- Trusted. The different values, in the order of insertion.
Rust gives no order: no proof may use the order. -/
structure std.collections.hash.set.HashSet (T : Type u) (S : Type v) (A : Type w) : Type u where
  vals : List T

/-- Trusted. See `HashSet`. -/
structure std.collections.hash.set.IntoIter (K : Type u) (A : Type v) : Type u where
  rest : List K

/-- Trusted. The values in increasing order. -/
structure alloc.collections.btree.set.BTreeSet (T : Type u) (A : Type v) : Type u where
  vals : List T

/-- Trusted. The values not returned yet. -/
structure alloc.collections.btree.set.Iter (T : Type u) : Type u where
  rest : List T

/-- Trusted. The values not returned yet. -/
structure alloc.collections.btree.set.IntoIter (T : Type u) (A : Type v) : Type u where
  rest : List T

/-- Trusted. The keys with their values. No code here iterates over the map. -/
structure rpds.map.hash_trie_map.HashTrieMap (K : Type u) (V : Type v) (P : Type w) (H : Type x)
    (Clause0_Hasher : Type y) : Type (max u v) where
  entries : List (K × V)

/-- Trusted. The different values. No code here iterates over the set. -/
structure rpds.set.hash_trie_set.HashTrieSet (T : Type u) (P : Type w) (H : Type x)
    (Clause0_Hasher : Type y) : Type u where
  vals : List T

/-- Trusted. The values not returned yet. -/
structure core.array.iter.IntoIter (T : Type u) (N : Std.Usize) : Type u where
  rest : List T

/-- Trusted. Follows the standard library: `a` is dropped at its end. -/
structure core.iter.adapters.chain.Chain (A : Type u) (B : Type v) : Type (max u v) where
  a : Option A
  b : B

/-- Trusted. Follows the standard library. -/
structure core.iter.adapters.cloned.Cloned (I : Type u) : Type u where
  iter : I

/-- Trusted. Follows the standard library. -/
structure core.iter.adapters.copied.Copied (I : Type u) : Type u where
  iter : I

/-- Trusted. Follows the standard library. -/
structure core.iter.adapters.filter.Filter (I : Type u) (P : Type v) : Type (max u v) where
  iter : I
  predicate : P

/-- Trusted. Follows the standard library. -/
structure core.iter.adapters.filter_map.FilterMap (I : Type u) (F : Type v) : Type (max u v) where
  iter : I
  f : F

/-- Trusted. Follows the standard library; nothing here iterates from the back. -/
structure core.iter.adapters.flatten.FlatMap (I : Type u) (U : Type v) (F : Type w)
    (Clause0_Item : Type x) (Clause0_IntoIter : Type y) : Type (max u w y) where
  iter : I
  f : F
  front : Option Clause0_IntoIter

/-- Trusted. Follows the standard library. -/
structure core.iter.adapters.skip.Skip (I : Type u) : Type u where
  iter : I
  n : Std.Usize

/-- Trusted. The copies not returned yet. -/
structure core.iter.sources.repeat_n.RepeatN (A : Type u) : Type u where
  element : A
  count : Std.Usize

/-- Trusted. The value; `new` checks that it is not zero. -/
structure core.num.nonzero.NonZero (T : Type u) (Clause0_NonZeroInner : Type v) : Type u where
  value : T

/-- Trusted. An iterator over a slice in parallel is one over its values in order. -/
structure rayon.slice.Iter (T : Type u) : Type u where
  vals : List T

/-- Trusted. See `rayon.slice.Iter`. -/
structure rayon.iter.enumerate.Enumerate (I : Type u) : Type u where
  base : I

/-- Trusted. The iterator, and the last window that it returned. -/
structure itertools_1.tuple_impl.TupleWindows (I : Type u) (T : Type v) (Clause1_Clause0_Item : Type w)
    (Clause1_Clause0_Buffer : Type x) : Type (max u v) where
  iter : I
  last : Option T

/-- Trusted. The bytes written so far. -/
structure bytes.bytes_mut.BytesMut : Type where
  bytes : List Std.U8

/-- Trusted. The bytes to hash so far. -/
structure ethereum_hashing.DynamicContext : Type where
  message : List Std.U8

/-- Trusted. A length of time. -/
structure core.time.Duration : Type where
  nanos : Nat
