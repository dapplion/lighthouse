/-- `find` of an iterator, by its `next`. -/
def Model.find {I : Type u} {T : Type v} {P : Type w} (next : I → Result ((Option T) × I))
    (call : P → T → Result (Bool × P)) (it : I) (p : P) : Result ((Option T) × I) := do
  let (x, it') ← next it
  match x with
  | none => ok (none, it')
  | some v => do
    let (found, p') ← call p v
    if found then ok (some v, it') else Model.find next call it' p'
partial_fixpoint

/-- `count` of an iterator, by its `next`. -/
def Model.count {I : Type u} {T : Type v} (next : I → Result ((Option T) × I)) (it : I)
    (n : Std.Usize) : Result Std.Usize := do
  let (x, it') ← next it
  match x with
  | none => ok n
  | some _ => do
    let n' ← n + 1#usize
    Model.count next it' n'
partial_fixpoint

/-- `position` of an iterator, by its `next`. -/
def Model.position {I : Type u} {T : Type v} {P : Type w} (next : I → Result ((Option T) × I))
    (call : P → T → Result (Bool × P)) (it : I) (p : P) (n : Std.Usize) :
    Result ((Option Std.Usize) × I) := do
  let (x, it') ← next it
  match x with
  | none => ok (none, it')
  | some v => do
    let (found, p') ← call p v
    if found then ok (some n, it')
    else do
      let n' ← n + 1#usize
      Model.position next call it' p' n'
partial_fixpoint

/-- Inserts into a list in increasing order, after the equal values. -/
def Model.insertOrdered {T : Type u} (cmp : T → T → Result Ordering) (x : T) :
    List T → Result (List T)
  | [] => ok [x]
  | y :: ys => do
    let c ← cmp x y
    match c with
    | .lt => ok (x :: y :: ys)
    | .eq => do let ys' ← Model.insertOrdered cmp x ys; ok (y :: ys')
    | .gt => do let ys' ← Model.insertOrdered cmp x ys; ok (y :: ys')

/-- The values in increasing order. -/
def Model.sort {T : Type u} (cmp : T → T → Result Ordering) : List T → List T → Result (List T)
  | acc, [] => ok acc
  | acc, x :: xs => do
    let acc' ← Model.insertOrdered cmp x acc
    Model.sort cmp acc' xs

/-- Whether no value is above the next one. -/
def Model.isSorted {T : Type u} (cmp : T → T → Result (Option Ordering)) : List T → Result Bool
  | [] => ok true
  | [_] => ok true
  | x :: y :: ys => do
    let c ← cmp x y
    match c with
    | some .lt => Model.isSorted cmp (y :: ys)
    | some .eq => Model.isSorted cmp (y :: ys)
    | some .gt => ok false
    | none => ok false

/-- A slice with these values. Panics when they do not fit in memory. -/
def Model.slice {T : Type u} (vals : List T) : Result (Slice T) :=
  if h : vals.length ≤ Usize.max then ok (Slice.from vals h) else fail .panic

/-- The first values of an iterator, at most `n`. -/
def Model.take {I : Type u} {T : Type v} (next : I → Result ((Option T) × I)) :
    Nat → I → Result (List T × I)
  | 0, it => ok ([], it)
  | n + 1, it => do
    let (x, it') ← next it
    match x with
    | none => ok ([], it')
    | some v => do
      let (vs, it'') ← Model.take next n it'
      ok (v :: vs, it'')

/-- Trusted. Follows the standard library. -/
def Array.Insts.CoreIterTraitsCollectIntoIteratorTIntoIter.into_iter := fun a => ok ⟨a.val⟩

/-- Trusted. Follows the standard library. -/
def core.array.iter.IntoIter.Insts.CoreIterTraitsIteratorIterator.next :=
  fun it => match it.rest with
    | [] => ok (none, it)
    | x :: xs => ok (some x, ⟨xs⟩)

/-- Trusted. Calls the function. -/
def core.convert.into.as_FnOnce.call_once := fun f x => f x

/-- Trusted. Calls the function. -/
def core.convert.into.as_FnMut.call_mut := fun f x => do let y ← f x; ok (y, f)

/-- Trusted. Calls the function. -/
def core.convert.num.u64_u8.from.as_FnOnce.call_once := fun f x => f x

/-- Trusted. Calls the function. -/
def core.convert.num.u64_u16.from.as_FnOnce.call_once := fun f x => f x

/-- Trusted. Calls the function. -/
def core.num.u16.from_le_bytes.as_FnOnce.call_once := fun f x => f x

/-- Trusted. Calls the function. -/
def alloc.borrow.Cow.Owned.as_FnOnce.call_once := fun f x => f x

/-- Trusted. Calls the function. -/
def alloy_primitives.bits.address.Address.from_slice.as_FnOnce.call_once := fun f x => f x

/-- Trusted. Follows the standard library. -/
def core.iter.traits.iterator.Iterator.find.default :=
  fun it p => Model.find IteratorInst.next opsfunctionFnMutPTupleClause0_ItemBoolInst.call_mut it p

/-- Trusted. The default version: the standard library only overrides it to be faster. -/
def core.iter.adapters.chain.Chain.Insts.CoreIterTraitsIteratorIterator.find :=
  fun it p => Model.find
    (core.iter.adapters.chain.Chain.Insts.CoreIterTraitsIteratorIterator.next
      traitsiteratorIteratorInst traitsiteratorIteratorInst1)
    opsfunctionFnMutPTupleClause0_ItemBoolInst.call_mut it p

/-- Trusted. The default version: the standard library only overrides it to be faster. -/
def core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIterator.find :=
  fun it p => Model.find core.slice.iter.IteratorSliceIter.next
    opsfunctionFnMutPTupleTBoolInst.call_mut it p

/-- Trusted. Follows the standard library. -/
def core.iter.traits.iterator.Iterator.count.default := fun it => Model.count IteratorInst.next it 0#usize

/-- Trusted. The default version: the standard library only overrides it to be faster. -/
def core.iter.adapters.chain.Chain.Insts.CoreIterTraitsIteratorIterator.count :=
  fun it => Model.count
    (core.iter.adapters.chain.Chain.Insts.CoreIterTraitsIteratorIterator.next
      traitsiteratorIteratorInst traitsiteratorIteratorInst1) it 0#usize

/-- Trusted. The default version: the standard library only overrides it to be faster. -/
def core.iter.adapters.copied.Copied.Insts.CoreIterTraitsIteratorIterator.count :=
  fun it => Model.count
    (core.iter.adapters.copied.Copied.Insts.CoreIterTraitsIteratorIterator.next
      traitsiteratorIteratorInst markerCopyInst) it 0#usize

/-- Trusted. The default version: the standard library only overrides it to be faster. -/
def core.iter.adapters.filter.Filter.Insts.CoreIterTraitsIteratorIterator.count :=
  fun it => Model.count
    (core.iter.adapters.filter.Filter.Insts.CoreIterTraitsIteratorIterator.next
      traitsiteratorIteratorInst opsfunctionFnMutPTupleClause0_ItemBoolInst) it 0#usize

/-- Trusted. The default version: the standard library only overrides it to be faster. -/
def core.iter.adapters.skip.Skip.Insts.CoreIterTraitsIteratorIterator.count :=
  fun it => Model.count
    (core.iter.adapters.skip.Skip.Insts.CoreIterTraitsIteratorIterator.next
      traitsiteratorIteratorInst) it 0#usize

/-- Trusted. The default version: the standard library only overrides it to be faster. -/
def core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIterator.count :=
  fun it => Model.count core.slice.iter.IteratorSliceIter.next it 0#usize

/-- Trusted. Follows the standard library. -/
def core.iter.sources.repeat_n.RepeatN.Insts.CoreIterTraitsIteratorIterator.next :=
  fun it =>
    if it.count.val = 0 then ok (none, it)
    else do
      let count ← it.count - 1#usize
      ok (some it.element, ⟨it.element, count⟩)

/-- Trusted. The number of copies left. -/
def core.iter.sources.repeat_n.RepeatN.Insts.CoreIterTraitsIteratorIterator.count := fun it => ok it.count

/-- Trusted. Follows the standard library. -/
def core.iter.traits.iterator.Iterator.position :=
  fun it p => Model.position IteratorInst.next opsfunctionFnMutPTupleClause0_ItemBoolInst.call_mut it p 0#usize

/-- Trusted. Follows the standard library. -/
def core.option.Option.is_none_or :=
  fun o f => match o with
    | none => ok true
    | some v => opsfunctionFnOnceT1TupleTBoolInst.call_once f v

/-- Trusted. Follows the standard library. -/
def core.option.Option.unwrap_or_else :=
  fun o f => match o with
    | some v => ok v
    | none => opsfunctionFnOnceFTupleTInst.call_once f ()

/-- Trusted. Follows the standard library. The backward function gives the option back. -/
def core.option.Option.ok_or.ok_or_at_mut :=
  fun o e => ok (match o with
    | some v => .Ok v
    | none => .Err e, fun r => match r with
    | .Ok v => some v
    | .Err _ => none)

/-- Trusted. Follows the standard library. The backward function gives the option back. -/
def core.option.Option.ok_or.ok_or_at_mut2 :=
  fun o e => ok (match o with
    | some v => .Ok v
    | none => .Err e, fun r => match r with
    | .Ok v => some v
    | .Err _ => none)

/-- Trusted. Follows the standard library. -/
def core.option.Option.and_then :=
  fun o f => match o with
    | some v => opsfunctionFnOnceFTupleTOptionInst.call_once f v
    | none => ok none

/-- Trusted. Follows the standard library. -/
def core.option.OptionOption.flatten :=
  fun o => match o with
    | some o => ok o
    | none => ok none

/-- The values until the first `None`, and whether there was one. -/
def Model.collectSome {I : Type u} {T : Type v}
    (inst : core.iter.traits.iterator.Iterator I (Option T)) (it : I) (acc : List T) :
    Result (List T × Bool) := do
  let (x, it') ← inst.next it
  match x with
  | none => ok (acc.reverse, false)
  | some (some v) => Model.collectSome inst it' (v :: acc)
  | some none => ok (acc.reverse, true)
partial_fixpoint

/-- Trusted. Follows the standard library: collects up to the first `None`. -/
def core.option.Option.Insts.CoreIterTraitsCollectFromIteratorOption.from_iter
  {T : Type} {V : Type _} {I : Type _} {Clause1_IntoIter : Type _}
  (itertraitscollectFromIteratorInst : core.iter.traits.collect.FromIterator V T)
  (itertraitscollectIntoIteratorIOptionClause1_IntoIterInst :
    core.iter.traits.collect.IntoIterator I (Option T) Clause1_IntoIter) : I → Result (Option V) :=
  fun i => do
    let it ← itertraitscollectIntoIteratorIOptionClause1_IntoIterInst.into_iter i
    let (vals, stopped) ← Model.collectSome
      itertraitscollectIntoIteratorIOptionClause1_IntoIterInst.iteratorInst it []
    let v ← itertraitscollectFromIteratorInst.from_iter (Model.listIterator T) vals
    ok (if stopped then none else some v)

/-- Trusted. Follows the standard library. The second result is the borrowed value at the end. -/
def core.result.Result.map.map_at_mut :=
  fun r f => match r with
    | .Ok v => do
      let (u, v') ← opsfunctionFnOnceT3TupleMut0T0T2Inst.call_once f v
      .ok (.Ok u, .Ok v')
    | .Err e => .ok (.Err e, .Err e)

/-- Trusted. Follows the standard library. -/
def core.result.Result.and_then :=
  fun r f => match r with
    | .Ok v => opsfunctionFnOnceFTupleTResultInst.call_once f v
    | .Err e => .ok (.Err e)

/-- Trusted. `?` on a `Result` with a borrow. The backward function gives the result back. -/
def Model.branchMut {T E : Type _} (r : core.result.Result T E) :
    core.ops.control_flow.ControlFlow (core.result.Result Never E) T ×
      (core.ops.control_flow.ControlFlow (core.result.Result Never E) T → core.result.Result T E) :=
  (match r with
    | .Ok v => .Continue v
    | .Err e => .Break (.Err e), fun c => match c with
    | .Continue v => .Ok v
    | .Break (.Err e) => .Err e
    | .Break (.Ok v) => nomatch v)

/-- Trusted. See `Model.branchMut`. -/
def core.result.Try.branch.branch_at_mut := fun r => ok (Model.branchMut r)

/-- Trusted. See `Model.branchMut`. -/
def core.result.Try.branch.branch_at_mut3 := fun r => ok (Model.branchMut r)

/-- Trusted. Follows the standard library. -/
def core.slice.Slice.last := fun s => ok s.val.getLast?

/-- Trusted. The values in increasing order. -/
def core.slice.Slice.sort_unstable :=
  fun s => do
    let vals ← Model.sort cmpOrdInst.cmp [] s.val
    Model.slice vals

/-- Trusted. Follows the standard library. -/
def core.slice.Slice.is_sorted := fun s => Model.isSorted cmpPartialOrdInst.partial_cmp s.val

/-- Trusted. Follows the standard library. Panics when a range is out of bounds. -/
def core.slice.Slice.copy_within :=
  fun s r dest => do
    let first ← opsrangeRangeBoundsRUsizeInst.start_bound r
    let last ← opsrangeRangeBoundsRUsizeInst.end_bound r
    let start := match first with
      | .Included n => n.val
      | .Excluded n => n.val + 1
      | .Unbounded => 0
    let stop := match last with
      | .Included n => n.val + 1
      | .Excluded n => n.val
      | .Unbounded => s.val.length
    if start ≤ stop ∧ stop ≤ s.val.length ∧ dest.val + (stop - start) ≤ s.val.length then
      Model.slice (s.val.take dest.val ++ (s.val.take stop).drop start ++
        s.val.drop (dest.val + (stop - start)))
    else fail .panic

/-- Trusted. Follows the standard library. -/
def Pair.Insts.CoreCmpPartialEqPair.eq :=
  fun a b => do
    let c ← cmpPartialEqInst.eq a.1 b.1
    if c then cmpPartialEqInst1.eq a.2 b.2 else ok false

/-- Trusted. Follows the standard library. -/
def Pair.Insts.CoreCmpPartialEqPair.ne :=
  fun a b => do
    let c ← cmpPartialEqInst.eq a.1 b.1
    if c then do let d ← cmpPartialEqInst1.eq a.2 b.2; ok (!d) else ok true

/-- Trusted. Follows the standard library. -/
def Pair.Insts.CoreCmpPartialOrdPair.partial_cmp :=
  fun a b => do
    let c ← cmpPartialOrdInst.partial_cmp a.1 b.1
    match c with
    | some .eq => cmpPartialOrdInst1.partial_cmp a.2 b.2
    | some .lt => ok (some .lt)
    | some .gt => ok (some .gt)
    | none => ok none

/-- Trusted. Follows the standard library. -/
def Pair.Insts.CoreCmpPartialOrdPair.lt :=
  fun a b => do
    let c ← cmpPartialOrdInst.partial_cmp a.1 b.1
    let c' ← (match c with
      | some .eq => cmpPartialOrdInst1.partial_cmp a.2 b.2
      | some .lt => ok (some .lt)
      | some .gt => ok (some .gt)
      | none => ok none)
    match c' with
    | some .lt => ok true
    | some .eq => ok false
    | some .gt => ok false
    | none => ok false

/-- Trusted. Follows the standard library. -/
def Pair.Insts.CoreCmpOrd.cmp :=
  fun a b => do
    let c ← cmpOrdInst.cmp a.1 b.1
    match c with
    | .eq => cmpOrdInst1.cmp a.2 b.2
    | .lt => ok .lt
    | .gt => ok .gt

/-- Trusted. The old value of the key, and the map with the new one. -/
def std.collections.hash.map.HashMap.insert :=
  fun m key v => do
    let found ← Model.splitAt (corecmpEqInst.partialEqInst.eq key) [] m.entries
    match found with
    | some (before, k, old, after) => ok (some old, ⟨before ++ (k, v) :: after⟩)
    | none => ok (none, ⟨m.entries ++ [(key, v)]⟩)

/-- Trusted. The value of the entry; the backward function stores its final value. -/
def std.collections.hash.map.OccupiedEntry.into_mut := fun e => ok (e.value, fun v => { e with value := v })

/-- Trusted. The new value; the backward function stores its final value. -/
def std.collections.hash.map.VacantEntry.insert :=
  fun e v => ok (v, fun v' => { e with entries := e.entries ++ [(e.key, v')] })

/-- Trusted. No values. -/
def std.collections.hash.set.HashSetTRandomStateGlobal.new := ok ⟨[]⟩

/-- Trusted. Whether the set has no values. -/
def std.collections.hash.set.HashSet.is_empty := fun s => ok s.vals.isEmpty

/-- Trusted. Whether the set has the value. -/
def std.collections.hash.set.HashSet.contains :=
  fun s x => Model.any (fun y => do
    let q ← coreborrowBorrowInst.borrow y
    corecmpEqInst1.partialEqInst.eq x q) s.vals

/-- Trusted. Whether the value is new, and the set with it. -/
def std.collections.hash.set.HashSet.insert :=
  fun s x => do
    let found ← Model.any (corecmpEqInst.partialEqInst.eq x) s.vals
    ok (!found, if found then s else ⟨s.vals ++ [x]⟩)

/-- Adds the values that are not there yet. -/
def Model.insertNew {T : Type u} (eq : T → T → Result Bool) : List T → List T → Result (List T)
  | acc, [] => ok acc
  | acc, x :: xs => do
    let found ← Model.any (eq x) acc
    Model.insertNew eq (if found then acc else acc ++ [x]) xs

/-- Trusted. The set of the items. -/
def std.collections.hash.set.HashSetTSGlobal.Insts.CoreIterTraitsCollectFromIterator.from_iter :=
  fun i => do
    let it ← coreitertraitscollectIntoIteratorInst.into_iter i
    let items ← Model.collect coreitertraitscollectIntoIteratorInst.iteratorInst it
    let vals ← Model.insertNew corecmpEqInst.partialEqInst.eq [] items
    ok ⟨vals⟩

/-- Trusted. The values. -/
def std.collections.hash.set.HashSet.Insts.CoreIterTraitsCollectIntoIteratorTIntoIter.into_iter :=
  fun s => ok ⟨s.vals⟩

/-- Trusted. The next value. -/
def std.collections.hash.set.IntoIter.Insts.CoreIterTraitsIteratorIterator.next :=
  fun it => match it.rest with
    | [] => ok (none, it)
    | x :: xs => ok (some x, ⟨xs⟩)

/-- Trusted. Follows the standard library. -/
def alloc.borrow.ToOwned.Blanket.to_owned := fun x => corecloneCloneInst.clone x

/-- Trusted. The constructor. -/
def alloc.borrow.Cow.Owned.constructor := fun x => ok (.Owned x)

/-- Trusted. Follows the standard library. -/
def alloc.borrow.Cow.Insts.CoreOpsDerefDeref.deref :=
  fun c => match c with
    | .Borrowed b => ok b
    | .Owned x => ToOwnedInst.coreborrowBorrowInst.borrow x

/-- Trusted. A `Box` is its content. -/
def Box.Insts.CoreConvertFrom.from := fun x => ok x

/-- Trusted. The values in increasing order. -/
def alloc.collections.btree.set.BTreeSet.Insts.CoreIterTraitsCollectIntoIteratorTIntoIter.into_iter :=
  fun s => ok ⟨s.vals⟩

/-- Trusted. The next value. -/
def alloc.collections.btree.set.IntoIter.Insts.CoreIterTraitsIteratorIterator.next :=
  fun it => match it.rest with
    | [] => ok (none, it)
    | x :: xs => ok (some x, ⟨xs⟩)

/-- The values that pass the test. -/
def Model.filter {T : Type u} (test : T → Result Bool) : List T → Result (List T)
  | [] => ok []
  | x :: xs => do
    let keep ← test x
    let rest ← Model.filter test xs
    ok (if keep then x :: rest else rest)

/-- Trusted. The values that are in both sets. -/
def alloc.collections.btree.set.BTreeSet.Insts.CoreOpsBitBitAndBTreeSetBTreeSet.bitand :=
  fun a b => do
    let vals ← Model.filter (fun x => Model.any (fun y => do
      let c ← corecmpOrdInst.cmp x y
      match c with
      | .lt => ok false
      | .eq => ok true
      | .gt => ok false) b.vals) a.vals
    ok ⟨vals⟩

/-- Trusted. Follows the standard library. -/
def alloc.rcs.arc.Arc.Insts.CoreDefaultDefault.default := do let v ← coredefaultDefaultInst.default; ok ⟨v⟩

/-- Trusted. The values. -/
def alloc.vec.Vec.Insts.CoreBorrowBorrowSlice.borrow := fun v => ok (alloc.vec.Vec.deref v)

/-- Trusted. Clones each value. -/
def Slice.Insts.AllocBorrowToOwnedVec.to_owned := fun s => alloc.slice.Slice.to_vec corecloneCloneInst s

/-- Trusted. An iterator over the values. -/
def alloc.vec.Vec.Insts.CoreIterTraitsCollectIntoIteratorTIter.into_iter :=
  fun v => core.slice.Slice.iter (alloc.vec.Vec.deref v)

/-- Trusted. The values, then the items. Panics when they do not fit in memory. -/
def alloc.vec.Vec.Insts.CoreIterTraitsCollectExtend.extend :=
  fun v i => do
    let it ← coreitertraitscollectIntoIteratorInst.into_iter i
    let items ← Model.collect coreitertraitscollectIntoIteratorInst.iteratorInst it
    if h : (v.val ++ items).length ≤ Usize.max then ok (.from (v.val ++ items) h) else fail .panic

/-- Trusted. The bytes of the slice. Panics when there are not 20. -/
def alloy_primitives.bits.address.Address.from_slice :=
  fun s => if h : s.val.length = 20 then ok (Array.from s.val (by simpa using h)) else fail .panic

/-- Trusted. The bytes. -/
def alloy_primitives.bits.address.Address.Insts.CoreOpsDerefDerefFixedBytes20.deref := fun a => ok a

/-- Trusted. Compares the bytes. -/
def alloy_primitives.bits.address.Address.Insts.CoreCmpPartialEqAddress.eq :=
  fun a b => ok (decide (a.val = b.val))

/-- Trusted. The bytes of the slice, or an error when there are not 20. -/
def alloy_primitives.bits.address.Address.Insts.CoreConvertTryFromSliceU8TryFromSliceError.try_from :=
  fun s => ok (if h : s.val.length = 20 then .Ok (Array.from s.val (by simpa using h)) else .Err ())

/-- Trusted. All zeros. -/
def alloy_primitives.bits.fixed.FixedBytes.Insts.CoreDefaultDefault.default := ok (Array.repeat N 0#u8)

/-- Trusted. All zeros. -/
def alloy_primitives.bits.fixed.FixedBytes.Insts.Fixed_bytesFixedBytesExtended.zero :=
  ok (Array.repeat N 0#u8)

/-- Trusted. A mutable borrow of the bytes. -/
def alloy_primitives.bits.fixed.FixedBytes.Insts.CoreConvertAsMutArrayU8N.as_mut := fun b => ok (b, fun b' => b')

/-- Trusted. The exclusive or of each byte. -/
def alloy_primitives.bits.fixed.FixedBytes.Insts.CoreOpsBitBitXorFixedBytesFixedBytes.bitxor :=
  fun a b => ok (Array.from (List.zipWith (· ^^^ ·) a.val b.val) (by simp))

/-- The bytes of the signature at infinity. -/
def Model.infinitySignature : Array Std.U8 96#usize := (Array.repeat 96#usize 0#u8).set 0#usize 0xc0#u8

/-- Trusted. Derived `Clone` of plain data. -/
def bls.generic_aggregate_signature.GenericAggregateSignature.Insts.CoreCloneClone.clone := fun s => ok s

/-- Trusted. Whether it is the signature at infinity. -/
def bls.generic_aggregate_signature.GenericAggregateSignature.is_infinity :=
  fun s => ok (decide (s.bytes = Model.infinitySignature))

/-- Trusted. Derived `Clone` of plain data. -/
def bls.generic_public_key.GenericPublicKey.Insts.CoreCloneClone.clone := fun k => ok k

/-- Trusted. The bytes. -/
def bls.generic_public_key_bytes.GenericPublicKeyBytes.as_serialized := fun k => ok (Std.Array.to_slice k.bytes)

/-- Trusted. Derived `Clone` of plain data. -/
def bls.generic_signature.GenericSignature.Insts.CoreCloneClone.clone := fun s => ok s

/-- Trusted. The signature at infinity. -/
def bls.generic_signature.GenericSignature.infinity := ok (.Ok ⟨Model.infinitySignature⟩)

/-- Trusted. Whether it is the signature at infinity. -/
def bls.generic_signature.GenericSignature.is_infinity :=
  fun s => ok (decide (s.bytes = Model.infinitySignature))

/-- Trusted. The compressed bytes. -/
def bls.generic_signature_bytes.GenericSignatureBytes.Insts.CoreConvertFromGenericSignature.from :=
  fun s => ok ⟨s.bytes⟩

/-- Trusted. The same signature. -/
def bls.generic_signature_set.WrappedSignature.Insts.CoreConvertFromGenericSignature.from :=
  fun s => ok ⟨s.bytes⟩

/-- Trusted. The same signature. -/
def bls.generic_signature_set.WrappedSignature.Insts.CoreConvertFromGenericAggregateSignature.from :=
  fun s => ok ⟨s.bytes⟩

/-- The bytes of a key that is borrowed or owned. -/
def Model.cowKey {Pub : Type u} (k : alloc.borrow.Cow (bls.generic_public_key.GenericPublicKey Pub)
    (bls.generic_public_key.GenericPublicKey Pub)) : Array Std.U8 48#usize :=
  match k with
  | .Borrowed k => k.bytes
  | .Owned k => k.bytes

/-- Trusted. The constructor. -/
def bls.generic_signature_set.GenericSignatureSet.single_pubkey :=
  fun s k message => do
    let s' ← coreconvertIntoT5WrappedSignatureInst.into s
    ok ⟨s'.bytes, [Model.cowKey k], message⟩

/-- Trusted. The constructor. -/
def bls.generic_signature_set.GenericSignatureSet.multiple_pubkeys :=
  fun s ks message => do
    let s' ← coreconvertIntoT5WrappedSignatureInst.into s
    ok ⟨s'.bytes, ks.val.map Model.cowKey, message⟩

/-- Trusted. See `Model.fastAggregateVerify`. -/
def bls.generic_signature_set.GenericSignatureSet.verify :=
  fun s => ok (Model.fastAggregateVerify s.signing_keys s.message s.signature)

/-- Trusted. An iterator over the windows. -/
def itertools_1.Itertools.tuple_windows := fun it => ok ⟨it, none⟩

/-- An iterator over a list, by its position. Its type is small for items of any universe. -/
def Model.positionIterator {T : Type u} (vals : List T) : core.iter.traits.collect.IntoIterator Nat T Nat where
  iteratorInst := { next := fun i => ok (vals[i]?, i + 1) }
  into_iter := fun i => ok i

/-- Trusted. Follows `itertools`: the next window drops the first item and adds the next one. -/
def itertools_1.tuple_impl.TupleWindows.Insts.CoreIterTraitsIteratorIterator.next :=
  fun it => match it.last with
    | some last => do
      let (x, iter') ← coreitertraitsiteratorIteratorInst.next it.iter
      match x with
      | none => ok (none, ⟨iter', some last⟩)
      | some v => do
        let last' ← HomogeneousTupleInst.TupleCollectInst.left_shift_push last v
        ok (some last', ⟨iter', some last'⟩)
    | none => do
      let n ← HomogeneousTupleInst.TupleCollectInst.num_items
      let (items, iter') ← Model.take coreitertraitsiteratorIteratorInst.next n.val it.iter
      let window ← HomogeneousTupleInst.TupleCollectInst.collect_from_iter_no_buf
        (Model.positionIterator items) 0
      ok (window, ⟨iter', window⟩)

/-- Trusted. A pair. -/
def Pair.Insts.Itertools_1Tuple_implTupleCollectAArrayOption1.num_items := ok 2#usize

/-- Trusted. Drops the first item. -/
def Pair.Insts.Itertools_1Tuple_implTupleCollectAArrayOption1.left_shift_push := fun p x => ok (p.2, x)

/-- A list of two values as a pair. -/
def Model.pair? {T : Type u} (vals : List T) : Option (T × T) :=
  match vals with
  | [x, y] => some (x, y)
  | [] => none
  | [_] => none
  | _ :: _ :: _ :: _ => none

/-- Trusted. The first two items. -/
def Pair.Insts.Itertools_1Tuple_implTupleCollectAArrayOption1.collect_from_iter_no_buf :=
  fun i => do
    let it ← coreitertraitscollectIntoIteratorInst.into_iter i
    let r ← Model.take coreitertraitscollectIntoIteratorInst.iteratorInst.next 2 it
    ok (Model.pair? r.1)

/-- Feeds the items to a folder. -/
def Model.consumeAll {F : Type u} {T : Type v} {R : Type w} (inst : rayon.iter.plumbing.Folder F T R) :
    F → List T → Result R
  | f, [] => inst.complete f
  | f, x :: xs => do let f' ← inst.consume f x; Model.consumeAll inst f' xs

/-- A consumer that keeps the items in order. -/
def Model.collector (T : Type) : rayon.iter.plumbing.UnindexedConsumer Unit T (List T) Unit (List T) where
  ConsumerInst := {
    FolderInst := {
      consume := fun acc x => ok (acc ++ [x])
      complete := fun acc => ok acc
      full := fun _ => ok false }
    ReducerInst := { reduce := fun _ a b => ok (a ++ b) }
    split_at := fun _ _ => ok ((), (), ())
    into_folder := fun _ => ok []
    full := fun _ => ok false }
  split_off_left := fun _ => ok ()
  to_reducer := fun _ => ok ()

/-- The indices with the items. -/
def Model.enumerate {T : Type u} : Std.Usize → List T → Result (List (Std.Usize × T))
  | _, [] => ok []
  | i, x :: xs => do
    let rest ← (match xs with
      | [] => ok []
      | _ :: _ => do let i' ← i + 1#usize; Model.enumerate i' xs)
    ok ((i, x) :: rest)

/-- Applies the function to the items in order, until one result breaks. -/
def Model.forEach {F : Type u} {T : Type v} {R : Type w} {E : Type z}
    (call : F → T → Result R) (inst : rayon.iter.private.Try R Unit E) (f : F) :
    List T → Result R
  | [] => inst.from_output ()
  | x :: xs => do
    let r ← call f x
    let c ← inst.branch r
    match c with
    | .Continue _ => Model.forEach call inst f xs
    | .Break e => inst.from_residual e

/-- Trusted. A borrow of a collection in parallel. -/
def rayon.iter.IntoParallelRefIterator.Blanket.par_iter := fun i => IntoParallelIteratorInst.into_par_iter i

/-- Trusted. Each item with its index. -/
def rayon.iter.IndexedParallelIterator.enumerate := fun it => ok ⟨it⟩

/-- Trusted. The items of the slice. -/
def Slice.Insts.RayonIterIntoParallelIteratorIterT.into_par_iter := fun s => ok ⟨s.val⟩

/-- Trusted. Feeds the items to the consumer in order: `rayon` keeps the order of the results. -/
def rayon.slice.Iter.Insts.RayonIterParallelIterator.drive_unindexed :=
  fun it c => do
    let f ← iterplumbingUnindexedConsumerInst.ConsumerInst.into_folder c
    Model.consumeAll iterplumbingUnindexedConsumerInst.ConsumerInst.FolderInst f it.vals

/-- Trusted. As for the iterator over the slice, with the indices. -/
def rayon.iter.enumerate.Enumerate.Insts.RayonIterParallelIteratorPairUsizeClause0_Clause0_Item.drive_unindexed
  {I : Type _} {C : Type _} {Clause0_Clause0_Item : Type} {Clause1_Clause0_Folder : Type _}
  {Clause1_Clause0_Reducer : Type _} {Clause1_Clause0_Result : Type _}
  (IndexedParallelIteratorInst : rayon.iter.IndexedParallelIterator I Clause0_Clause0_Item)
  (inst : rayon.iter.plumbing.UnindexedConsumer C (Std.Usize × Clause0_Clause0_Item)
    Clause1_Clause0_Folder Clause1_Clause0_Reducer Clause1_Clause0_Result) :
  rayon.iter.enumerate.Enumerate I → C → Result Clause1_Clause0_Result :=
  fun it c => do
    let items ← IndexedParallelIteratorInst.ParallelIteratorInst.drive_unindexed
      (Model.collector Clause0_Clause0_Item) it.base ()
    let items ← Model.enumerate 0#usize items
    let f ← inst.ConsumerInst.into_folder c
    Model.consumeAll inst.ConsumerInst.FolderInst f items

/-- Trusted. The first result that breaks, in order. `rayon` can return any of them, so two runs of
Lighthouse can return different errors. They agree on whether there is an error. -/
def rayon.iter.ParallelIterator.try_for_each
  {Self : Type _} {OP : Type _} {R : Type _} {Clause0_Item : Type} {Clause4_Residual : Type _}
  (ParallelIteratorInst : rayon.iter.ParallelIterator Self Clause0_Item)
  (coreopsfunctionFnOPTupleClause0_ItemRInst : core.ops.function.Fn OP Clause0_Item R)
  (privateTryRTupleClause4_ResidualInst : rayon.iter.private.Try R Unit Clause4_Residual) :
  Self → OP → Result R :=
  fun it op => do
    let items ← ParallelIteratorInst.drive_unindexed (Model.collector Clause0_Item) it ()
    Model.forEach coreopsfunctionFnOPTupleClause0_ItemRInst.call privateTryRTupleClause4_ResidualInst op items

/-- Trusted. As for `?`. -/
def core.result.Result.Insts.RayonIterPrivateTryTResultNeverE.branch :=
  fun r => match r with
    | .Ok v => .ok (.Continue v)
    | .Err e => .ok (.Break (.Err e))

/-- Trusted. As for `?`. -/
def core.result.Result.Insts.RayonIterPrivateTryTResultNeverE.from_residual :=
  fun r => match r with
    | .Ok v => nomatch v
    | .Err e => .ok (.Err e)

/-- Trusted. As for `?`. -/
def core.result.Result.Insts.RayonIterPrivateTryTResultNeverE.from_output := fun v => .ok (.Ok v)

/-- Trusted. The number of items. -/
def rayon.slice.Iter.Insts.RayonIterIndexedParallelIterator.len :=
  fun it => if h : it.vals.length ≤ Usize.max then ok (Model.usize it.vals.length h) else fail .panic

/-- Trusted. The set of the items. -/
noncomputable def rpds.set.hash_trie_set.HashTrieSet.Insts.CoreIterTraitsCollectFromIterator.from_iter
  {T : Type} (P : Type _) (H : Type _) {I : Type _} (Clause2_Hasher : Type _) {Clause6_IntoIter : Type _}
  (coreitertraitscollectIntoIteratorInst : core.iter.traits.collect.IntoIterator I T Clause6_IntoIter) :
  I → Result (rpds.set.hash_trie_set.HashTrieSet T P H Clause2_Hasher) :=
  fun i => do
    let it ← coreitertraitscollectIntoIteratorInst.into_iter i
    let items ← Model.collect coreitertraitscollectIntoIteratorInst.iteratorInst it
    ok ⟨items.foldl Model.insertVal []⟩

/-- Trusted. Compares the numbers. -/
def ruint.Uint.Insts.CoreCmpPartialEqUint.eq := fun a b => ok (decide (a.bv = b.bv))

/-- Trusted. Zero. -/
def ruint.Uint.Insts.CoreDefaultDefault.default := ok ⟨0⟩

/-- Trusted. No values. -/
def smallvec.SmallVec.new := ok ⟨.new _⟩

/-- Trusted. One value more. -/
def smallvec.SmallVec.push := fun v x => do let vec ← alloc.vec.Vec.push v.vec x; ok ⟨vec⟩

/-- Trusted. The values. -/
def smallvec.SmallVec.Insts.CoreOpsDerefDerefSlice.deref := fun v => ok (alloc.vec.Vec.deref v.vec)

/-- Trusted. The same values. -/
def smallvec.SmallVec.Insts.CoreConvertFromVec.from := fun v => ok ⟨v⟩

/-- Trusted. The size of the array. -/
def Array.Insts.SmallvecArray.size := ok N

/-- Trusted. The number of bits. -/
def ssz.bitfield.Bitfield.len := fun b => ok (Model.bitLen b)

/-- Trusted. An iterator over the bits. -/
def ssz.bitfield.Bitfield.iter := fun b => ok ⟨b.bits⟩

/-- Trusted. Whether no bit is set. -/
def ssz.bitfield.Bitfield.is_zero := fun b => ok (b.bits.all (!·))

/-- Trusted. The number of bits that are set. -/
def ssz.bitfield.Bitfield.num_set_bits :=
  fun b => if h : b.bits.count true ≤ Usize.max then ok (Model.usize (b.bits.count true) h) else fail .panic

/-- Trusted. The next bit. -/
def ssz.bitfield.BitIter.Insts.CoreIterTraitsIteratorIteratorBool.next :=
  fun it => match it.rest with
    | [] => ok (none, it)
    | x :: xs => ok (some x, ⟨xs⟩)

/-- Trusted. The bits of the bytes, the lowest bit of a byte first. The bytes must be as many as the
bits need. The length is a multiple of 8, so no bit is in excess. -/
def ssz.bitfield.Bitfield.from_bytes.U8192 :=
  fun v => ok (if v.vec.val.length = 1024
    then .Ok ⟨v.vec.val.flatMap fun x => (List.range 8).map x.val.testBit⟩
    else .Err (.InvalidByteCount v.vec.len 1024#usize))

/-- Trusted. Derived `Clone`. -/
def tree_hash.merkle_hasher.Error.Insts.CoreCloneClone.clone := fun e => ok e

/-- Trusted. All values. -/
def milhouse.any_list.AnyListRef.to_vec.U[N]  :=
  fun view => match view with
    | .Basic l => ok (.from l.vals l.len_le_max)
    | .Progressive l => ok (.from l.vals l.len_le_max)

/-- Trusted. As `get_cow`. -/
def milhouse.any_list.AnyListMut.into_get_cow.U[N] :=
  fun view i => match view with
    | .Basic l => ok (l.vals[i.val]?.map (⟨·⟩),
      fun v => .Basic (l.setVals (Model.writeBack l.vals i.val (v.map (·.value)))))
    | .Progressive l => ok (l.vals[i.val]?.map (⟨·⟩),
      fun v => .Progressive (l.setVals (Model.writeBack l.vals i.val (v.map (·.value)))))

/-- Trusted. The same values. -/
def milhouse.list.Clone.clone.U[N] := fun l => ok l

/-- Trusted. Dropping a list has no effect that the caller can see. -/
def milhouse.list.List.Destruct.drop_glue.U[N] := fun l => ok l

/-- Trusted. The list of the items, or `BuilderFull` when there are more than `N`. -/
def milhouse.list.List.try_from_iter.U[N] :=
  fun i => do
    let it ← coreitertraitscollectIntoIteratorInst.into_iter i
    let items ← Model.collect coreitertraitscollectIntoIteratorInst.iteratorInst it
    ok (match Model.BoundedList.ofList? N items with
      | some l => .Ok l
      | none => .Err .BuilderFull)

/-- Trusted. An iterator over the values. -/
def milhouse.list.List.iter.U[N] := fun l => ok ⟨l.vals⟩

/-- Trusted. The list of the values. -/
def milhouse.progressive_list.ProgressiveList.new :=
  fun v => ok (match Model.BoundedList.ofList? Usize.max v.val with
    | some l => .Ok l
    | none => .Err .BuilderFull)

/-- Trusted. The list of the items. -/
def milhouse.progressive_list.ProgressiveList.try_from_iter :=
  fun i => do
    let it ← coreitertraitscollectIntoIteratorInst.into_iter i
    let items ← Model.collect coreitertraitscollectIntoIteratorInst.iteratorInst it
    ok (match Model.BoundedList.ofList? Usize.max items with
      | some l => .Ok l
      | none => .Err .BuilderFull)

/-- Trusted. The value at an index, or `None` out of bounds. -/
def milhouse.progressive_list.ProgressiveList.get := fun l i => ok l.vals[i.val]?

/-- Trusted. The value at an index to write; the caller gives it back as it leaves it. -/
def milhouse.progressive_list.ProgressiveList.get_mut :=
  fun l i => ok (l.vals[i.val]?, fun v => l.setVals (Model.writeBack l.vals i.val v))

/-- Trusted. The number of values, pending ones included. -/
def milhouse.progressive_list.ProgressiveList.len := fun l => ok (Model.BoundedList.len l)

/-- Trusted. Whether there are no values. -/
def milhouse.progressive_list.ProgressiveList.is_empty := fun l => ok l.vals.isEmpty

/-- Trusted. An iterator over the values. -/
def milhouse.progressive_list.ProgressiveList.iter := fun l => ok ⟨l.vals⟩

/-- Trusted. An iterator over the values. -/
def milhouse.progressive_list.ProgressiveList.Insts.CoreIterTraitsCollectIntoIteratorTProgressiveListIter.into_iter :=
  fun l => ok ⟨l.vals⟩

/-- Trusted. Drops the first values, or returns an error when there are fewer. -/
def milhouse.progressive_list.ProgressiveList.pop_front := fun l n => ok (Model.BoundedList.popFront l n)

/-- Trusted. The next value. -/
def milhouse.progressive_list.ProgressiveListIter.Insts.CoreIterTraitsIteratorIterator.next := fun it => ok it.next

/-- Trusted. `N` copies. -/
def milhouse.vector.Vector.from_elem.U[N] := fun x => ok (.Ok ⟨List.replicate N x, by simp⟩)

/-- Trusted. The copy-on-write iterator over the whole vector. The vector fits in memory. -/
def milhouse.vector.Vector.iter_cow.U[N] :=
  fun v => if h : v.vals.length ≤ Usize.max then
      ok (⟨[], v.vals, by simpa using h⟩, fun it =>
        if h' : (it.done ++ it.rest).length = N then ⟨it.done ++ it.rest, h'⟩ else v)
    else fail .panic

/-- Trusted. The same values. -/
def ssz_types.fixed_vector.FixedVector.U[N].Insts.CoreCloneClone.clone := fun v => ok v

/-- Trusted. The same values. -/
def ssz_types.fixed_vector.Clone.clone.U[N] := fun v => ok v

/-- Trusted. Dropping a vector has no effect that the caller can see. -/
def ssz_types.fixed_vector.FixedVector.Destruct.drop_glue.U[N] := fun v => ok v

/-- Trusted. `N` copies. The vector fits in memory. -/
def ssz_types.fixed_vector.FixedVector.from_elem.U[N] :=
  fun x => if h : (List.replicate N x).length ≤ Usize.max then ok ⟨.from (List.replicate N x) h, by simp⟩
    else fail .panic

/-- Trusted. The values. -/
def ssz_types.fixed_vector.Deref.deref.U[N] := fun v => ok (alloc.vec.Vec.deref v.vec)

/-- Trusted. The same values. -/
def ssz_types.progressive_variable_list.Clone.clone.U[N] := fun v => ok v

/-- Trusted. Dropping a list has no effect that the caller can see. -/
def ssz_types.progressive_variable_list.ProgressiveVariableList.Destruct.drop_glue.U[N] := fun v => ok v

/-- Trusted. The number of values. -/
def ssz_types.progressive_variable_list.ProgressiveVariableList.len.U[N] := fun v => ok v.vec.len

/-- Trusted. The values of the `Vec`, at most `N`. -/
def ssz_types.progressive_variable_list.ProgressiveVariableList.new.U[N] :=
  fun v => ok (if h : v.val.length ≤ N then .Ok ⟨v, h⟩ else .Err (.OutOfBounds v.len N#usize))

/-- Trusted. No values. -/
def ssz_types.progressive_variable_list.Default.default.U[N] := ok ⟨.new _, Nat.zero_le _⟩

/-- Trusted. The values. -/
def ssz_types.progressive_variable_list.Deref.deref.U[N] := fun v => ok (alloc.vec.Vec.deref v.vec)

/-- Trusted. The same values. -/
def ssz_types.variable_list.Clone.clone.U[N] := fun v => ok v

/-- Trusted. Dropping a list has no effect that the caller can see. -/
def ssz_types.variable_list.VariableList.Destruct.drop_glue.U[N] := fun v => ok v

/-- Trusted. The values of the `Vec`, at most `N`. -/
def ssz_types.variable_list.VariableList.new.U[N] :=
  fun v => ok (if h : v.val.length ≤ N then .Ok ⟨v, h⟩ else .Err (.OutOfBounds v.len N#usize))

/-- Trusted. As `new`. -/
def ssz_types.variable_list.VariableList.U[N].Insts.CoreConvertTryFromVecError.try_from :=
  fun v => ok (if h : v.val.length ≤ N then .Ok ⟨v, h⟩ else .Err (.OutOfBounds v.len N#usize))

/-- Trusted. The number of values. -/
def ssz_types.variable_list.VariableList.len.U[N] := fun v => ok v.vec.len

/-- Trusted. Whether there are no values. -/
def ssz_types.variable_list.VariableList.is_empty.U[N] := fun v => ok v.vec.val.isEmpty

/-- Trusted. No values. -/
def ssz_types.variable_list.Default.default.U[N] := ok ⟨.new _, Nat.zero_le _⟩

/-- Trusted. The values. -/
def ssz_types.variable_list.Deref.deref.U[N] := fun v => ok (alloc.vec.Vec.deref v.vec)

/-- Trusted. An iterator over the values. -/
def ssz_types.variable_list.IntoIterator.into_iter.U[N] :=
  fun v => core.slice.Slice.iter (alloc.vec.Vec.deref v.vec)

open Classical in
/-- The value at an index. The code only asks for all values, `&list[..]`, and the type of `..` becomes `Unit`. -/
noncomputable def Model.index {T I O : Type} (vals : alloc.vec.Vec T) (_ : I) : Result O :=
  if h : I = Unit ∧ O = Slice T then ok (cast h.2.symm (alloc.vec.Vec.deref vals)) else fail .undef

/-- Trusted. See `Model.index`. -/
noncomputable def ssz_types.fixed_vector.Index.index.U[N] {T0 T1 : Type} (T2 : Type) :
    ssz_types.fixed_vector.FixedVector.U[N] T0 → T1 → Result T2 := fun v i => Model.index v.vec i

/-- Trusted. See `Model.index`. -/
noncomputable def ssz_types.progressive_variable_list.Index.index.U[N] {T0 T1 : Type} (T2 : Type) :
    ssz_types.progressive_variable_list.ProgressiveVariableList.U[N] T0 → T1 → Result T2 :=
  fun v i => Model.index v.vec i

/-- Trusted. See `Model.index`. -/
noncomputable def ssz_types.variable_list.Index.index.U[N] {T0 T1 : Type} (T2 : Type) :
    ssz_types.variable_list.VariableList.U[N] T0 → T1 → Result T2 := fun v i => Model.index v.vec i

/-- Trusted. The root of the spec state. The proof covers Fulu and Gloas. The caches do not show. -/
def types.state.beacon_state.BeaconState.update_tree_hash_cache :=
  fun state => match StateAbs.absState state with
    | some ⟨_, s⟩ => do let r ← StateAbs.treeRoot s; ok (.Ok r, state)
    | none => fail .undef

/-- Trusted. The root of the spec block. The proof covers Fulu and Gloas. -/
def types.block.beacon_block.BeaconBlockRef.Insts.Tree_hashTreeHash.tree_hash_root :=
  fun b => match b with
    | .Fulu b => StateAbs.treeRoot (StateAbs.messageFulu b)
    | .Gloas b => StateAbs.treeRoot (StateAbs.messageGloas b)
    | .Base _ | .Altair _ | .Bellatrix _ | .Capella _ | .Deneb _ | .Electra _ | .Heze _ | .Izar _ => fail .undef

/-- Trusted. The root of the spec body. -/
def types.block.beacon_block_body.TreeHash.tree_hash_root.BeaconBlockBodyFulu :=
  fun b => StateAbs.treeRoot (StateAbs.bodyFulu b)

/-- Trusted. The root of the spec body. -/
def types.block.beacon_block_body.TreeHash.tree_hash_root.BeaconBlockBodyGloas :=
  fun b => StateAbs.treeRoot (StateAbs.bodyGloas b)

/-- Trusted. The root of the spec container. -/
def types.block.beacon_block_header.BeaconBlockHeader.Insts.Tree_hashTreeHash.tree_hash_root :=
  fun h => StateAbs.treeRoot (StateAbs.header h)

/-- Trusted. The root of the spec container. -/
def types.core.signing_data.SigningData.Insts.Tree_hashTreeHash.tree_hash_root :=
  fun d => StateAbs.treeRoot (⟨StateAbs.root d.object_root, StateAbs.root d.domain⟩ : EthLib.Consensus.SigningData)

/-- Trusted. The root of the spec container. -/
def types.fork.fork_data.ForkData.Insts.Tree_hashTreeHash.tree_hash_root :=
  fun d => StateAbs.treeRoot (⟨StateAbs.bytes d.current_version, StateAbs.root d.genesis_validators_root⟩ :
    EthLib.Consensus.ForkData)

/-- Trusted. The root of the spec container. -/
def types.attestation.attestation_data.AttestationData.Insts.Tree_hashTreeHash.tree_hash_root :=
  fun d => StateAbs.treeRoot (StateAbs.attestationData d)

/-- Trusted. The root of the spec container. -/
def types.attestation.payload_attestation_data.PayloadAttestationData.Insts.Tree_hashTreeHash.tree_hash_root :=
  fun d => StateAbs.treeRoot (StateAbs.payloadAttestationData d)

/-- Trusted. The root of the spec container. -/
def types.attestation.payload_attestation.TreeHash.tree_hash_root :=
  fun a => StateAbs.treeRoot (StateAbs.payloadAttestation a)

/-- Trusted. The root of the spec container. -/
def types.attestation.attestation.TreeHash.tree_hash_root :=
  fun a => match a with
    | .Base _ => fail .undef
    | .Electra a => StateAbs.treeRoot (StateAbs.attestationFulu a)
    | .Gloas a => StateAbs.treeRoot (StateAbs.attestationGloas a)

/-- Trusted. The root of the spec container. -/
def types.deposit.deposit_data.DepositData.Insts.Tree_hashTreeHash.tree_hash_root :=
  fun d => StateAbs.treeRoot (StateAbs.depositData d)

/-- Trusted. The root of the spec container. -/
def types.deposit.deposit_message.DepositMessage.Insts.Tree_hashTreeHash.tree_hash_root :=
  fun d => StateAbs.treeRoot (StateAbs.depositMessage d)

/-- Trusted. The root of the spec container. -/
def types.execution.bls_to_execution_change.BlsToExecutionChange.Insts.Tree_hashTreeHash.tree_hash_root :=
  fun c => StateAbs.treeRoot (StateAbs.blsChange c)

/-- Trusted. The root of the spec container. -/
def types.exit.voluntary_exit.VoluntaryExit.Insts.Tree_hashTreeHash.tree_hash_root :=
  fun e => StateAbs.treeRoot (StateAbs.voluntaryExit e)

/-- Trusted. The root of the number. -/
def types.core.slot_epoch.Epoch.Insts.Tree_hashTreeHash.tree_hash_root :=
  fun e => StateAbs.treeRoot (StateAbs.u64 e)

/-- Trusted. The root of the spec container. -/
def types.execution.execution_payload_bid.ExecutionPayloadBid.Insts.Tree_hashTreeHash.tree_hash_root :=
  fun b => StateAbs.treeRoot (StateAbs.bid b)

/-- Trusted. The root of the spec container. -/
def types.execution.execution_requests.TreeHash.tree_hash_root :=
  fun r => StateAbs.treeRoot (StateAbs.requestsGloas r)

/-- Trusted. The root of the spec container. -/
def types.state.historical_batch.TreeHash.tree_hash_root :=
  fun b => StateAbs.treeRoot (⟨StateAbs.rooted StateAbs.root b.block_roots, StateAbs.rooted StateAbs.root b.state_roots⟩ :
    EthLib.Consensus.HistoricalBatch EthLib.Consensus.Preset.mainnet)

open Classical in
/-- Trusted. The root of a vector of roots, the only one that the code calls it with. -/
noncomputable def milhouse.vector.TreeHash.tree_hash_root.U[N] {T0 : Type} {T1 : Type _} :
    milhouse.vector.Vector.U[N] T0 T1 → Result (alloy_primitives.bits.fixed.FixedBytes 32#usize) :=
  fun v => if h : T0 = StateAbs.B256 then
      StateAbs.treeRoot (StateAbs.rooted StateAbs.root (cast (by rw [h]) v : Model.FixedList N StateAbs.B256))
    else fail .undef

open Classical in
/-- Trusted. The root of the transactions, the only list of this size. -/
noncomputable def ssz_types.variable_list.TreeHash.tree_hash_root.U1048576 {T0 : Type} :
    ssz_types.variable_list.VariableList.U1048576 T0 → Result (alloy_primitives.bits.fixed.FixedBytes 32#usize) :=
  fun v => if h : T0 = ssz_types.variable_list.VariableList.U1073741824 Std.U8 then
      StateAbs.treeRoot (StateAbs.transactions (cast (by rw [h]) v))
    else fail .undef

open Classical in
/-- Trusted. The root of the withdrawals, the only list of this size whose root the code takes. -/
noncomputable def ssz_types.variable_list.TreeHash.tree_hash_root.U16 {T0 : Type} :
    ssz_types.variable_list.VariableList.U16 T0 → Result (alloy_primitives.bits.fixed.FixedBytes 32#usize) :=
  fun v => if h : T0 = types.withdrawal.withdrawal.Withdrawal then
      StateAbs.treeRoot (StateAbs.withdrawals (cast (by rw [h]) v))
    else fail .undef

/-- Trusted. Whether the signature of the deposit is valid, as the spec checks it at the genesis fork
version of the chain. The cache only keeps answers of this check. -/
def state_processing.builder_deposits_cache.is_valid_deposit_signature_cached :=
  fun _ d spec => ok (match EthLib.Consensus.isValidDepositSignature
      { EthLib.Consensus.Config.mainnet with GENESIS_FORK_VERSION := StateAbs.bytes spec.genesis_fork_version }
      EthLib.Consensus.SignatureChecks.bls (StateAbs.pubkey d.pubkey) (StateAbs.root d.withdrawal_credentials)
      (StateAbs.u64 d.amount) (StateAbs.signature d.signature) with
    | .ok valid => valid && d.signature.bytes ≠ Model.noSignature
    | .error _ => false)

/-- Trusted. The default version: the standard library only overrides it to be faster. -/
def core.iter.adapters.enumerate.Enumerate.Insts.CoreIterTraitsIteratorIteratorPairUsizeClause0_Item.count :=
  fun it => Model.count traitsiteratorIteratorInst.next it.iter 0#usize

/-- Trusted. The number of values left. -/
def std.collections.hash.set.IntoIter.Insts.CoreIterTraitsIteratorIterator.count :=
  fun it => if h : it.rest.length ≤ Usize.max then ok (Model.usize it.rest.length h) else fail .panic

open Classical in
/-- Trusted. Compares the values. The code only compares plain data. -/
noncomputable def ssz_types.fixed_vector.FixedVector.U[N].Insts.CoreCmpPartialEqU[N].eq :=
  fun a b => ok (decide (a = b))

open Classical in
/-- Trusted. Compares the values. The code only compares plain data. -/
noncomputable def ssz_types.progressive_variable_list.ProgressiveVariableList.U[N].Insts.CoreCmpPartialEqU[N].eq :=
  fun a b => ok (decide (a = b))

open Classical in
/-- Trusted. Compares the values. The code only compares plain data. -/
noncomputable def ssz_types.variable_list.VariableList.U[N].Insts.CoreCmpPartialEqU[N].eq :=
  fun a b => ok (decide (a = b))

/-- Trusted. All zeros. -/
def alloy_primitives.bits.address.Address.ZERO := ok (Array.repeat 20#usize 0#u8)

/-- Trusted. All zeros. -/
def alloy_primitives.bits.fixed.FixedBytes.ZERO := ok (Array.repeat N 0#u8)

/-- Trusted. The number of items left, as the trait requires. -/
@[trait_default]
def core.iter.traits.exact_size.ExactSizeIterator.len.default :=
  fun it => Model.count ExactSizeIteratorInst.iteratorIteratorInst.next it 0#usize

/-- Trusted. No bytes. -/
def ethereum_hashing.DynamicContext.Insts.Ethereum_hashingSha256Context.new := ok ⟨[]⟩

/-- Trusted. Adds the bytes to the message. -/
def ethereum_hashing.DynamicContext.Insts.Ethereum_hashingSha256Context.update :=
  fun context bytes => ok ⟨context.message ++ bytes.val⟩

/-- Trusted. The SHA-256 hash of the message. -/
def ethereum_hashing.DynamicContext.Insts.Ethereum_hashingSha256Context.finalize :=
  fun context => ok (StateAbs.toRoot (Model.sha256 context.message))

/-- Trusted. The SHA-256 hash of the bytes. -/
def ethereum_hashing.hash_fixed := fun s => ok (StateAbs.toRoot (Model.sha256 s.val))

/-- Trusted. The SHA-256 hash of the two parts. -/
def ethereum_hashing.hash32_concat := fun a b => ok (StateAbs.toRoot (Model.sha256 (a.val ++ b.val)))

/-- Trusted. No bytes. -/
def bytes.bytes_mut.BytesMut.with_capacity := fun _ => ok ⟨[]⟩

/-- Trusted. The bytes. -/
def bytes.bytes_mut.BytesMut.Insts.CoreOpsDerefDerefSliceU8.deref := fun b => Model.slice b.bytes

open Classical in
/-- Trusted. Adds the bytes of the number, least significant first. The code only writes to a `BytesMut`. -/
noncomputable def bytes.buf.buf_mut.BufMut.put_u64_le {Self : Type}
    (BufMutInst : bytes.buf.buf_mut.BufMut Self) : Self → Std.U64 → Result Self :=
  fun b x => if h : Self = bytes.bytes_mut.BytesMut then
      ok (cast h.symm ⟨(cast h b).bytes ++ (core.num.U64.to_le_bytes x).val⟩)
    else fail .undef

open Classical in
/-- Trusted. The code only asks for the size of a `u64`. -/
noncomputable def core.mem.size_of := if T = Std.U64 then ok 8#usize else fail .undef

/-- Trusted. The power. Panics when it does not fit. -/
def core.num.Usize.pow :=
  fun x n => if h : x.val ^ n.val ≤ Usize.max then ok (Model.usize (x.val ^ n.val) h) else fail .panic

/-- Trusted. The length of time. It is in range for each number of milliseconds. -/
def core.time.Duration.from_millis := fun ms => ok ⟨ms.val * 10 ^ 6⟩

/-- Trusted. The whole seconds. Every `Duration` of the code comes from `from_millis`, so they fit. -/
def core.time.Duration.as_secs :=
  fun d => if h : d.nanos / 10 ^ 9 ≤ U64.max then ok (U64.ofNatCore (d.nanos / 10 ^ 9) (by simp [U64.max, U64.numBits] at h ⊢; omega))
    else fail .undef

/-- Trusted. The number 0: the type is `UTerm`, as the code only asks for the genesis epoch of the preset. -/
def typenum.uint.Unsigned.to_u64 := ok 0#u64

open Classical in
/-- Trusted. The bytes of the signature: the code only encodes signatures. -/
noncomputable def ssz.ssz_encode :=
  fun x => if h : T = bls.generic_signature.GenericSignature blst.min_pk.PublicKey blst.min_pk.Signature then
      ok (alloc.vec.Vec.from (cast h x).bytes.val (by simp [Usize.bounds_eq]; scalar_tac))
    else fail .undef

open Classical in
/-- Trusted. `None` for zero. The code only asks for `usize`. -/
noncomputable def core.num.nonzero.NonZero.new :=
  fun x => if h : T = Std.Usize then ok (if (cast h x : Std.Usize) = 0#usize then none else some ⟨x⟩) else fail .undef

open Classical in
/-- Trusted. Zeros: the code only takes the default of a vector of `u64`. -/
noncomputable def milhouse.vector.Vector.U64.Insts.CoreDefaultDefault.default :=
  if h : T0 = Std.U64 then
    ok (cast (by rw [h]) (⟨List.replicate 64 0#u64, by simp⟩ : Model.FixedList 64 Std.U64))
  else fail .undef

/-- Trusted. A borrowed closure is called as the closure. -/
def core.ops.function.FnOnce.Blanket.call_once := fun f x => FnInst.call f x

/-- Trusted. A borrowed closure is called as the closure, and does not change. -/
def core.ops.function.FnMut.Blanket.call_mut := fun f x => do
  let y ← FnInst.call f x
  ok (y, f)

/-- Trusted. A borrowed closure is called as the closure. -/
def core.ops.function.Fn.Blanket.call := fun f x => FnInst.call f x

/-- Trusted. The number of items that are left. -/
def core.slice.iter.Iter.Insts.CoreIterTraitsExact_sizeExactSizeIterator.len :=
  fun it => Model.count core.slice.iter.IteratorSliceIter.next it 0#usize

/-- Trusted. Only the capacity changes. -/
def alloc.vec.Vec.reserve := fun v _ => ok v

/-- Trusted. There is a set, and each set verifies.
`blst` checks all sets in one pairing, with a random weight of 64 bits for each. So it can accept a set that does not verify,
with a probability of about `2^-64`. The model leaves that out. -/
def bls.impls.blst.verify_signature_sets := fun it => do
  let sets ← Model.collect
    coreitertraitsexact_sizeExactSizeIteratorT1GenericSignatureSetPublicKeyBlstAggregatePublicKeySignatureBlstAggregateSignatureInst.iteratorIteratorInst
    it
  ok (!sets.isEmpty && sets.all fun s => Model.fastAggregateVerify s.signing_keys s.message s.signature)

/-- Trusted. A clone is equal. It is the derived one, field by field. -/
def types.state.beacon_state.Clone.clone := fun s => ok s

/-- Trusted. Calls the function. -/
def fixed_bytes.FixedBytes.zero.as_FnOnce.call_once := fun f _ => f
