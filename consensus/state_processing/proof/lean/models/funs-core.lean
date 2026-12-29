/-- Trusted. Missing from the Aeneas library. The bytes, least significant first. The proof is for 64
bits. -/
def core.num.Usize.to_le_bytes (x : Std.Usize) : Array Std.U8 8#usize :=
  core.num.U64.to_le_bytes (UScalar.cast .U64 x)

/-- The first entry whose key passes the test, and the entries around it. -/
def Model.splitAt {K : Type u} {V : Type v} (test : K → Result Bool) (before : List (K × V)) :
    List (K × V) → Result (Option (List (K × V) × K × V × List (K × V)))
  | [] => ok none
  | (k, v) :: rest => do
    let found ← test k
    if found then ok (some (before.reverse, k, v, rest))
    else Model.splitAt test ((k, v) :: before) rest

/-- Whether a value passes the test. The search stops at the first one. -/
def Model.any {T : Type u} (test : T → Result Bool) : List T → Result Bool
  | [] => ok false
  | x :: xs => do
    let found ← test x
    if found then ok true else Model.any test xs

/-- Inserts into a list in increasing order. `false` when the value is there already. -/
def Model.insertSorted {T : Type u} (cmp : T → T → Result Ordering) (x : T) :
    List T → Result (Bool × List T)
  | [] => ok (true, [x])
  | y :: ys => do
    let c ← cmp x y
    match c with
    | .lt => ok (true, x :: y :: ys)
    | .eq => ok (false, y :: ys)
    | .gt => do
      let (new, ys') ← Model.insertSorted cmp x ys
      ok (new, y :: ys')

/-- Inserts the values one by one. -/
def Model.insertAll {T : Type u} (cmp : T → T → Result Ordering) :
    List T → List T → Result (List T)
  | acc, [] => ok acc
  | acc, x :: xs => do
    let (_, acc') ← Model.insertSorted cmp x acc
    Model.insertAll cmp acc' xs

/-- The values that pass the test. The closure keeps its state from one call to the next. -/
def Model.retain {T : Type u} {F : Type v} (call : F → T → Result (Bool × F)) :
    F → List T → Result (List T)
  | _, [] => ok []
  | f, x :: xs => do
    let (keep, f') ← call f x
    let rest ← Model.retain call f' xs
    ok (if keep then x :: rest else rest)

/-- Trusted. Follows the standard library. -/
def core.bool.Bool.then_some {T : Type _} : Bool → T → Result (Option T) :=
  fun b v => ok (if b then some v else none)

/-- Trusted. Follows the standard library: the first iterator, dropped at its end, then the second. -/
def core.iter.adapters.chain.Chain.Insts.CoreIterTraitsIteratorIterator.next
  {A : Type _} {B : Type _} {Clause0_Item : Type _} (traitsiteratorIteratorInst
  : core.iter.traits.iterator.Iterator A Clause0_Item)
  (traitsiteratorIteratorInst1 : core.iter.traits.iterator.Iterator B
  Clause0_Item) :
  core.iter.adapters.chain.Chain A B → Result ((Option Clause0_Item) ×
    (core.iter.adapters.chain.Chain A B)) :=
  fun it => do
    match it.a with
    | some a => do
      let (x, a') ← traitsiteratorIteratorInst.next a
      match x with
      | some v => ok (some v, ⟨some a', it.b⟩)
      | none => do
        let (y, b') ← traitsiteratorIteratorInst1.next it.b
        ok (y, ⟨none, b'⟩)
    | none => do
      let (y, b') ← traitsiteratorIteratorInst1.next it.b
      ok (y, ⟨none, b'⟩)

/-- Trusted. Follows the standard library. -/
def core.iter.adapters.cloned.Cloned.Insts.CoreIterTraitsIteratorIterator.next
  {I : Type _} {T : Type _} (traitsiteratorIteratorInst :
  core.iter.traits.iterator.Iterator I T) (cloneCloneInst : core.clone.Clone T)
  :
  core.iter.adapters.cloned.Cloned I → Result ((Option T) ×
    (core.iter.adapters.cloned.Cloned I)) :=
  fun it => do
    let (x, iter') ← traitsiteratorIteratorInst.next it.iter
    match x with
    | some v => do
      let v' ← cloneCloneInst.clone v
      ok (some v', ⟨iter'⟩)
    | none => ok (none, ⟨iter'⟩)

/-- Trusted. Follows the standard library. -/
def core.iter.adapters.copied.Copied.Insts.CoreIterTraitsIteratorIterator.next
  {I : Type _} {T : Type _} (traitsiteratorIteratorInst :
  core.iter.traits.iterator.Iterator I T) (markerCopyInst : core.marker.Copy T)
  :
  core.iter.adapters.copied.Copied I → Result ((Option T) ×
    (core.iter.adapters.copied.Copied I)) :=
  fun it => do
    let (x, iter') ← traitsiteratorIteratorInst.next it.iter
    ok (x, ⟨iter'⟩)

/-- Trusted. Follows the standard library: skips the items that fail the predicate. -/
def core.iter.adapters.filter.Filter.Insts.CoreIterTraitsIteratorIterator.next
  {I : Type _} {P : Type _} {Clause0_Item : Type _} (traitsiteratorIteratorInst
  : core.iter.traits.iterator.Iterator I Clause0_Item)
  (opsfunctionFnMutPTupleClause0_ItemBoolInst : core.ops.function.FnMut P
  Clause0_Item Bool) (it : core.iter.adapters.filter.Filter I P) :
  Result ((Option Clause0_Item) × (core.iter.adapters.filter.Filter I P)) := do
  let (x, iter') ← traitsiteratorIteratorInst.next it.iter
  match x with
  | none => ok (none, ⟨iter', it.predicate⟩)
  | some v => do
    let (keep, predicate') ← opsfunctionFnMutPTupleClause0_ItemBoolInst.call_mut it.predicate v
    if keep then ok (some v, ⟨iter', predicate'⟩)
    else
      core.iter.adapters.filter.Filter.Insts.CoreIterTraitsIteratorIterator.next
        traitsiteratorIteratorInst opsfunctionFnMutPTupleClause0_ItemBoolInst ⟨iter', predicate'⟩
partial_fixpoint

/-- Trusted. Follows the standard library: skips the items that the closure maps to `None`. -/
def core.iter.adapters.filter_map.FilterMap.Insts.CoreIterTraitsIteratorIterator.next
  {B : Type _} {I : Type _} {F : Type _} {Clause0_Item : Type _}
  (traitsiteratorIteratorInst : core.iter.traits.iterator.Iterator I
  Clause0_Item) (opsfunctionFnMutFTupleClause0_ItemOptionInst :
  core.ops.function.FnMut F Clause0_Item (Option B))
  (it : core.iter.adapters.filter_map.FilterMap I F) :
  Result ((Option B) × (core.iter.adapters.filter_map.FilterMap I F)) := do
  let (x, iter') ← traitsiteratorIteratorInst.next it.iter
  match x with
  | none => ok (none, ⟨iter', it.f⟩)
  | some v => do
    let (y, f') ← opsfunctionFnMutFTupleClause0_ItemOptionInst.call_mut it.f v
    match y with
    | some w => ok (some w, ⟨iter', f'⟩)
    | none =>
      core.iter.adapters.filter_map.FilterMap.Insts.CoreIterTraitsIteratorIterator.next
        traitsiteratorIteratorInst opsfunctionFnMutFTupleClause0_ItemOptionInst ⟨iter', f'⟩
partial_fixpoint

/-- Trusted. Follows the standard library: runs the inner iterator to its end, then takes the next. -/
def core.iter.adapters.flatten.FlatMap.Insts.CoreIterTraitsIteratorIterator.next
  {I : Type _} {U : Type _} {F : Type _} {Clause0_Item : Type _} {Clause1_Item
  : Type _} {Clause1_IntoIter : Type _} (traitsiteratorIteratorInst :
  core.iter.traits.iterator.Iterator I Clause0_Item)
  (traitscollectIntoIteratorInst : core.iter.traits.collect.IntoIterator U
  Clause1_Item Clause1_IntoIter) (opsfunctionFnMutFTupleClause0_ItemUInst :
  core.ops.function.FnMut F Clause0_Item U)
  (it : core.iter.adapters.flatten.FlatMap I U F Clause1_Item Clause1_IntoIter) :
    Result ((Option Clause1_Item) × (core.iter.adapters.flatten.FlatMap I U F
    Clause1_Item Clause1_IntoIter)) := do
  let (found, front) ← (match it.front with
    | some inner => do
      let (x, inner') ← traitscollectIntoIteratorInst.iteratorInst.next inner
      match x with
      | some v => ok (some v, some inner')
      | none => ok (none, none)
    | none => ok (none, none))
  match found with
  | some v => ok (some v, ⟨it.iter, it.f, front⟩)
  | none => do
    let (x, iter') ← traitsiteratorIteratorInst.next it.iter
    match x with
    | none => ok (none, ⟨iter', it.f, none⟩)
    | some v => do
      let (u, f') ← opsfunctionFnMutFTupleClause0_ItemUInst.call_mut it.f v
      let inner ← traitscollectIntoIteratorInst.into_iter u
      core.iter.adapters.flatten.FlatMap.Insts.CoreIterTraitsIteratorIterator.next
        traitsiteratorIteratorInst traitscollectIntoIteratorInst
        opsfunctionFnMutFTupleClause0_ItemUInst ⟨iter', f', some inner⟩
partial_fixpoint

/-- Trusted. Follows the standard library. -/
def core.iter.adapters.map.Map.Insts.CoreIterTraitsIteratorIterator.next
  {B : Type _} {I : Type _} {F : Type _} {Clause0_Item : Type _}
  (traitsiteratorIteratorInst : core.iter.traits.iterator.Iterator I
  Clause0_Item) (opsfunctionFnMutFTupleClause0_ItemBInst :
  core.ops.function.FnMut F Clause0_Item B) :
  core.iter.adapters.map.Map I F → Result ((Option B) ×
    (core.iter.adapters.map.Map I F)) :=
  fun it => do
    let (x, iter') ← traitsiteratorIteratorInst.next it.iter
    match x with
    | none => ok (none, ⟨iter', it.f⟩)
    | some v => do
      let (y, f') ← opsfunctionFnMutFTupleClause0_ItemBInst.call_mut it.f v
      ok (some y, ⟨iter', f'⟩)

/-- Trusted. `next` on an iterator that skips its first `n` items. -/
def Model.skipNext {I : Type u} {T : Type v} (inst : core.iter.traits.iterator.Iterator I T) :
    Nat → I → Result ((Option T) × I)
  | 0, it => inst.next it
  | n + 1, it => do
    let (x, it') ← inst.next it
    match x with
    | none => ok (none, it')
    | some _ => Model.skipNext inst n it'

/-- Trusted. Follows the standard library: the first call drops `n` items. -/
def core.iter.adapters.skip.Skip.Insts.CoreIterTraitsIteratorIterator.next
  {I : Type _} {Clause0_Item : Type _} (traitsiteratorIteratorInst :
  core.iter.traits.iterator.Iterator I Clause0_Item) :
  core.iter.adapters.skip.Skip I → Result ((Option Clause0_Item) ×
    (core.iter.adapters.skip.Skip I)) :=
  fun it => do
    let (x, iter') ← Model.skipNext traitsiteratorIteratorInst it.n.val it.iter
    ok (x, ⟨iter', 0#usize⟩)

/-- Trusted. `n` copies. -/
def core.iter.sources.repeat_n.repeat_n
  {T : Type _} (cloneCloneInst : core.clone.Clone T) :
  T → Std.Usize → Result (core.iter.sources.repeat_n.RepeatN T) :=
  fun x n => ok ⟨x, n⟩

/-- Trusted. Follows the standard library. -/
def core.iter.traits.iterator.Iterator.chain
  {Self : Type _} {U : Type _} {Clause0_Item : Type _} {Clause1_IntoIter :
  Type _} (IteratorInst : core.iter.traits.iterator.Iterator Self Clause0_Item)
  (collectIntoIteratorInst : core.iter.traits.collect.IntoIterator U
  Clause0_Item Clause1_IntoIter) :
  Self → U → Result (core.iter.adapters.chain.Chain Self Clause1_IntoIter) :=
  fun a u => do
    let b ← collectIntoIteratorInst.into_iter u
    ok ⟨some a, b⟩

/-- Trusted. Follows the standard library. -/
def core.iter.traits.iterator.Iterator.map
  {Self : Type _} {B : Type _} {F : Type _} {Clause0_Item : Type _}
  (IteratorInst : core.iter.traits.iterator.Iterator Self Clause0_Item)
  (opsfunctionFnMutFTupleClause0_ItemBInst : core.ops.function.FnMut F
  Clause0_Item B) :
  Self → F → Result (core.iter.adapters.map.Map Self F) :=
  fun it f => ok ⟨it, f⟩

/-- Trusted. Follows the standard library. -/
def core.iter.traits.iterator.Iterator.filter
  {Self : Type _} {P : Type _} {Clause0_Item : Type _} (IteratorInst :
  core.iter.traits.iterator.Iterator Self Clause0_Item)
  (opsfunctionFnMutPTupleClause0_ItemBoolInst : core.ops.function.FnMut P
  Clause0_Item Bool) :
  Self → P → Result (core.iter.adapters.filter.Filter Self P) :=
  fun it p => ok ⟨it, p⟩

/-- Trusted. Follows the standard library. -/
def core.iter.traits.iterator.Iterator.filter_map
  {Self : Type _} {B : Type _} {F : Type _} {Clause0_Item : Type _}
  (IteratorInst : core.iter.traits.iterator.Iterator Self Clause0_Item)
  (opsfunctionFnMutFTupleClause0_ItemOptionInst : core.ops.function.FnMut F
  Clause0_Item (Option B)) :
  Self → F → Result (core.iter.adapters.filter_map.FilterMap Self F) :=
  fun it f => ok ⟨it, f⟩

/-- Trusted. Follows the standard library. -/
def core.iter.traits.iterator.Iterator.skip
  {Self : Type _} {Clause0_Item : Type _} (IteratorInst :
  core.iter.traits.iterator.Iterator Self Clause0_Item) :
  Self → Std.Usize → Result (core.iter.adapters.skip.Skip Self) :=
  fun it n => ok ⟨it, n⟩

/-- Trusted. Follows the standard library. -/
def core.iter.traits.iterator.Iterator.flat_map
  {Self : Type _} {U : Type _} {F : Type _} {Clause0_Item : Type _}
  {Clause1_Item : Type _} {Clause1_IntoIter : Type _} (IteratorInst :
  core.iter.traits.iterator.Iterator Self Clause0_Item)
  (collectIntoIteratorInst : core.iter.traits.collect.IntoIterator U
  Clause1_Item Clause1_IntoIter) (opsfunctionFnMutFTupleClause0_ItemUInst :
  core.ops.function.FnMut F Clause0_Item U) :
  Self → F → Result (core.iter.adapters.flatten.FlatMap Self U F
    Clause1_Item Clause1_IntoIter) :=
  fun it f => ok ⟨it, f, none⟩

/-- Trusted. Follows the standard library: stops at the first item whose result breaks. -/
def core.iter.traits.iterator.Iterator.try_fold
  {Self : Type _} {B : Type _} {F : Type _} {R : Type _} {Clause0_Item :
  Type _} {Clause3_Residual : Type _} (IteratorInst :
  core.iter.traits.iterator.Iterator Self Clause0_Item)
  (opsfunctionFnMutFPairRInst : core.ops.function.FnMut F (B × Clause0_Item)
  R) (opstry_traitTryInst : core.ops.try_trait.Try R B Clause3_Residual)
  (it : Self) (acc : B) (f : F) : Result (R × Self) := do
  let (x, it') ← IteratorInst.next it
  match x with
  | none => do
    let r ← opstry_traitTryInst.from_output acc
    ok (r, it')
  | some v => do
    let (r, f') ← opsfunctionFnMutFPairRInst.call_mut f (acc, v)
    let c ← opstry_traitTryInst.branch r
    match c with
    | .Continue acc' =>
      core.iter.traits.iterator.Iterator.try_fold IteratorInst opsfunctionFnMutFPairRInst
        opstry_traitTryInst it' acc' f'
    | .Break residual => do
      let r' ← opstry_traitTryInst.FromResidualInst.from_residual residual
      ok (r', it')
partial_fixpoint

/-- Trusted. Follows the standard library: stops at the first item whose result breaks. -/
def core.iter.traits.iterator.Iterator.try_for_each
  {Self : Type _} {F : Type _} {R : Type _} {Clause0_Item : Type _}
  {Clause2_Residual : Type _} (IteratorInst :
  core.iter.traits.iterator.Iterator Self Clause0_Item)
  (opsfunctionFnMutFTupleClause0_ItemRInst : core.ops.function.FnMut F
  Clause0_Item R) (opstry_traitTryRTupleClause2_ResidualInst :
  core.ops.try_trait.Try R Unit Clause2_Residual) (it : Self) (f : F) :
  Result (R × Self) := do
  let (x, it') ← IteratorInst.next it
  match x with
  | none => do
    let r ← opstry_traitTryRTupleClause2_ResidualInst.from_output ()
    ok (r, it')
  | some v => do
    let (r, f') ← opsfunctionFnMutFTupleClause0_ItemRInst.call_mut f v
    let c ← opstry_traitTryRTupleClause2_ResidualInst.branch r
    match c with
    | .Continue _ =>
      core.iter.traits.iterator.Iterator.try_for_each IteratorInst
        opsfunctionFnMutFTupleClause0_ItemRInst opstry_traitTryRTupleClause2_ResidualInst it' f'
    | .Break residual => do
      let r' ← opstry_traitTryRTupleClause2_ResidualInst.FromResidualInst.from_residual residual
      ok (r', it')
partial_fixpoint

/-- Trusted. Follows the standard library. -/
def core.iter.traits.iterator.Iterator.copied
  {Self : Type _} {T : Type _} {Clause2_Item : Type _} (IteratorInst :
  core.iter.traits.iterator.Iterator Self T) (markerCopyInst : core.marker.Copy
  T) (IteratorInst1 : core.iter.traits.iterator.Iterator Self Clause2_Item) :
  Self → Result (core.iter.adapters.copied.Copied Self) :=
  fun it => ok ⟨it⟩

/-- Trusted. Follows the standard library. -/
def core.iter.traits.iterator.Iterator.cloned
  {Self : Type _} {T : Type _} {Clause2_Item : Type _} (IteratorInst :
  core.iter.traits.iterator.Iterator Self T) (cloneCloneInst : core.clone.Clone
  T) (IteratorInst1 : core.iter.traits.iterator.Iterator Self Clause2_Item) :
  Self → Result (core.iter.adapters.cloned.Cloned Self) :=
  fun it => ok ⟨it⟩

/-- Trusted. The old value, with the default left in its place. -/
def core.mem.take
  {T : Type _} (defaultDefaultInst : core.default.Default T) :
  T → Result (T × T) :=
  fun x => do
    let d ← defaultDefaultInst.default
    ok (x, d)

/-- Trusted. `None` when the shift reaches the width of the type. -/
def core.num.U8.checked_shl : Std.U8 → Std.U32 → Result (Option Std.U8) :=
  fun x n => ok (if n.val < 8 then some ⟨x.bv <<< n.val⟩ else none)

/-- Trusted. `None` when the shift reaches the width of the type. -/
def core.num.U64.checked_shl : Std.U64 → Std.U32 → Result (Option Std.U64) :=
  fun x n => ok (if n.val < 64 then some ⟨x.bv <<< n.val⟩ else none)

/-- Trusted. `None` when the shift reaches the width of the type. -/
def core.num.U64.checked_shr : Std.U64 → Std.U32 → Result (Option Std.U64) :=
  fun x n => ok (if n.val < 64 then some ⟨x.bv >>> n.val⟩ else none)

/-- Trusted. The product, or the largest value when it does not fit. -/
def core.num.U64.saturating_mul : Std.U64 → Std.U64 → Result Std.U64 :=
  fun x y => ok (Std.U64.ofNatCore (min (x.val * y.val) (2 ^ 64 - 1))
    (Nat.lt_of_le_of_lt (Nat.min_le_right _ _) (by decide)))

/-- Trusted. `None` when the shift reaches the width of the type. -/
def core.num.Usize.checked_shl : Std.Usize → Std.U32 → Result (Option Std.Usize) :=
  fun x n => ok (if n.val < System.Platform.numBits then some ⟨x.bv <<< n.val⟩ else none)

/-- Trusted. `None` when the shift reaches the width of the type. -/
def core.num.Usize.checked_shr : Std.Usize → Std.U32 → Result (Option Std.Usize) :=
  fun x n => ok (if n.val < System.Platform.numBits then some ⟨x.bv >>> n.val⟩ else none)

/-- Trusted. Follows the standard library. -/
def core.ops.range.RangeFrom.Insts.CoreOpsRangeRangeBounds.end_bound
  {T : Type _} : core.ops.range.RangeFrom T → Result (core.ops.range.Bound T) :=
  fun _ => ok .Unbounded

/-- Trusted. Follows the standard library. -/
def core.ops.range.RangeFrom.Insts.CoreOpsRangeRangeBounds.start_bound
  {T : Type _} : core.ops.range.RangeFrom T → Result (core.ops.range.Bound T) :=
  fun r => ok (.Included r.start)

/-- Trusted. A borrow of the content. -/
def core.option.Option.as_ref {T : Type _} : Option T → Result (Option T) :=
  fun o => ok o

/-- Trusted. A mutable borrow of the content; the backward function stores its final value. -/
def core.option.Option.as_mut
  {T : Type _} : Option T → Result ((Option T) × (Option T → Option T)) :=
  fun o => ok (o, fun o' => match o, o' with
    | some _, some v => some v
    | some v, none => some v
    | none, _ => none)

/-- Trusted. Follows the standard library. -/
def core.option.Option.map_or
  {T : Type _} {U : Type _} {F : Type _} (opsfunctionFnOnceFTupleTUInst :
  core.ops.function.FnOnce F T U) :
  Option T → U → F → Result U :=
  fun o u f => match o with
    | some v => opsfunctionFnOnceFTupleTUInst.call_once f v
    | none => ok u

/-- Trusted. Follows the standard library. -/
def core.option.Option.map_or_else
  {T : Type _} {U : Type _} {D : Type _} {F : Type _}
  (opsfunctionFnOnceDTupleUInst : core.ops.function.FnOnce D Unit U)
  (opsfunctionFnOnceFTupleTUInst : core.ops.function.FnOnce F T U) :
  Option T → D → F → Result U :=
  fun o d f => match o with
    | some v => opsfunctionFnOnceFTupleTUInst.call_once f v
    | none => opsfunctionFnOnceDTupleUInst.call_once d ()

/-- Trusted. Follows the standard library. -/
def core.option.Option.ok_or_else
  {T : Type _} {E : Type _} {F : Type _} (opsfunctionFnOnceFTupleEInst :
  core.ops.function.FnOnce F Unit E) :
  Option T → F → Result (core.result.Result T E) :=
  fun o f => match o with
    | some v => ok (.Ok v)
    | none => do
      let e ← opsfunctionFnOnceFTupleEInst.call_once f ()
      ok (.Err e)

/-- Trusted. Follows the standard library. -/
def core.option.OptionShared0T.copied
  {T : Type _} (markerCopyInst : core.marker.Copy T) :
  Option T → Result (Option T) :=
  fun o => ok o

/-- Trusted. Follows the standard library. -/
def core.option.Option.Insts.CoreCloneClone.clone
  {T : Type _} (cloneCloneInst : core.clone.Clone T) :
  Option T → Result (Option T) :=
  fun o => match o with
    | some v => do
      let v' ← cloneCloneInst.clone v
      ok (some v')
    | none => ok none

/-- Trusted. Follows the standard library. -/
def core.option.Option.Insts.CoreDefaultDefault.default
  (T : Type _) : Result (Option T) :=
  ok none

/-- Trusted. Follows the standard library. -/
def core.option.Option.Insts.CoreCmpPartialEqOption.eq
  {T : Type _} (cmpPartialEqInst : core.cmp.PartialEq T T) :
  Option T → Option T → Result Bool :=
  fun a b => match a, b with
    | some x, some y => cmpPartialEqInst.eq x y
    | none, none => ok true
    | some _, none => ok false
    | none, some _ => ok false

/-- Trusted. `?` on an `Option`. -/
def core.option.Option.Insts.CoreOpsTry_traitTryTOptionNever.branch
  {T : Type _} :
  Option T → Result (core.ops.control_flow.ControlFlow (Option Never) T) :=
  fun o => match o with
    | some v => ok (.Continue v)
    | none => ok (.Break none)

/-- Trusted. `?` on an `Option`. -/
def core.option.Option.Insts.CoreOpsTry_traitFromResidualOptionNever.from_residual
  (T : Type _) : Option Never → Result (Option T) :=
  fun _ => ok none

/-- Trusted. Dropping a value has no effect that the caller can see. -/
def core.result.Result.Destruct.drop_glue
  {T0 : Type _} {T1 : Type _} :
  core.result.Result T0 T1 → Result ((core.result.Result T0 T1) ×
    (core.result.Result T0 T1 → core.result.Result T0 T1)) :=
  fun r => .ok (r, fun r' => r')

/-- Trusted. Follows the standard library. -/
def core.result.Result.is_err
  {T : Type _} {E : Type _} : core.result.Result T E → Result Bool :=
  fun r => match r with
    | .Ok _ => .ok false
    | .Err _ => .ok true

/-- Trusted. Follows the standard library. -/
def core.result.Result.ok
  {T : Type _} {E : Type _} : core.result.Result T E → Result (Option T) :=
  fun r => match r with
    | .Ok v => .ok (some v)
    | .Err _ => .ok none

/-- Trusted. Follows the standard library. -/
def core.result.ResultShared0TE.copied
  {T : Type _} {E : Type _} (markerCopyInst : core.marker.Copy T) :
  core.result.Result T E → Result (core.result.Result T E) :=
  fun r => ok r

/-- Trusted. Follows the standard library. -/
def core.result.Result.Insts.CoreCloneClone.clone
  {T : Type _} {E : Type _} (cloneCloneInst : core.clone.Clone T)
  (cloneCloneInst1 : core.clone.Clone E) :
  core.result.Result T E → Result (core.result.Result T E) :=
  fun r => match r with
    | .Ok v => do let v' ← cloneCloneInst.clone v; .ok (.Ok v')
    | .Err e => do let e' ← cloneCloneInst1.clone e; .ok (.Err e')

/-- The values until the first error, and that error. -/
def Model.collectOk {I : Type u} {T : Type v} {E : Type w}
    (inst : core.iter.traits.iterator.Iterator I (core.result.Result T E)) (it : I) (acc : List T) :
    Result (List T × Option E) := do
  let (x, it') ← inst.next it
  match x with
  | none => ok (acc.reverse, none)
  | some (.Ok v) => Model.collectOk inst it' (v :: acc)
  | some (.Err e) => ok (acc.reverse, some e)
partial_fixpoint

/-- An iterator over a list, for `from_iter`. -/
def Model.listIterator (T : Type) :
    core.iter.traits.collect.IntoIterator (List T) T (List T) where
  iteratorInst := { next := fun l => match l with
    | [] => ok (none, [])
    | x :: xs => ok (some x, xs) }
  into_iter := fun l => ok l

/-- Trusted. Follows the standard library: collects up to the first error, and returns that error. -/
def core.result.Result.Insts.CoreIterTraitsCollectFromIteratorResult.from_iter
  {T : Type} {E : Type _} {V : Type _} {I : Type _} {Clause1_IntoIter :
  Type _} (itertraitscollectFromIteratorInst :
  core.iter.traits.collect.FromIterator V T)
  (itertraitscollectIntoIteratorIResultClause1_IntoIterInst :
  core.iter.traits.collect.IntoIterator I (core.result.Result T E)
  Clause1_IntoIter) :
  I → Result (core.result.Result V E) :=
  fun i => do
    let it ← itertraitscollectIntoIteratorIResultClause1_IntoIterInst.into_iter i
    let (vals, err) ← Model.collectOk
      itertraitscollectIntoIteratorIResultClause1_IntoIterInst.iteratorInst it []
    let v ← itertraitscollectFromIteratorInst.from_iter (Model.listIterator T) vals
    match err with
    | none => .ok (.Ok v)
    | some e => .ok (.Err e)

/-- Trusted. `?` on a `Result`. -/
def core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch
  {T : Type _} {E : Type _} :
  core.result.Result T E → Result (core.ops.control_flow.ControlFlow
    (core.result.Result Never E) T) :=
  fun r => match r with
    | .Ok v => .ok (.Continue v)
    | .Err e => .ok (.Break (.Err e))

/-- Trusted. Follows the standard library. -/
def core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.from_output
  {T : Type _} (E : Type _) : T → Result (core.result.Result T E) :=
  fun v => .ok (.Ok v)

/-- Trusted. Follows the standard library. -/
def core.slice.Slice.first {T : Type _} : Slice T → Result (Option T) :=
  fun s => ok s.val.head?

/-- Trusted. Moves the first `n` values to the end. Panics when there are fewer. -/
def core.slice.Slice.rotate_left
  {T : Type _} : Slice T → Std.Usize → Result (Slice T) :=
  fun s n =>
    if n.val ≤ s.val.length then
      ok (Slice.from (s.val.drop n.val ++ s.val.take n.val) (by have := s.property; simp; omega))
    else fail .panic

/-- Trusted. Follows the standard library. -/
def std.collections.hash.map.HashMapKVRandomStateGlobal.new
  (K : Type _) (V : Type _) :
  Result (std.collections.hash.map.HashMap K V std.hash.random.RandomState
    alloc.alloc.Global) :=
  ok ⟨[]⟩

/-- Trusted. The entry of the key; the backward function writes the entry into the map. -/
def std.collections.hash.map.HashMap.entry
  {K : Type _} {V : Type _} {S : Type _} {A : Type _} {Clause2_Hasher : Type _}
  (corecmpEqInst : core.cmp.Eq K) (corehashHashInst : core.hash.Hash K)
  (corehashBuildHasherInst : core.hash.BuildHasher S Clause2_Hasher) :
  std.collections.hash.map.HashMap K V S A → K → Result
    ((std.collections.hash.map.Entry K V A) × (std.collections.hash.map.Entry
    K V A → std.collections.hash.map.HashMap K V S A)) :=
  fun m key => do
    let found ← Model.splitAt (corecmpEqInst.partialEqInst.eq key) [] m.entries
    let entry := match found with
      | some (before, k, v, after) => .Occupied ⟨before, k, v, after⟩
      | none => .Vacant ⟨m.entries, key⟩
    ok (entry, fun e => match e with
      | .Occupied e => ⟨e.before ++ (e.key, e.value) :: e.after⟩
      | .Vacant e => ⟨e.entries⟩)

/-- Trusted. The value of the key. -/
def std.collections.hash.map.HashMap.get
  {K : Type _} {V : Type _} {S : Type _} {A : Type _} {Q : Type _}
  {Clause2_Hasher : Type _} (corecmpEqInst : core.cmp.Eq K) (corehashHashInst :
  core.hash.Hash K) (corehashBuildHasherInst : core.hash.BuildHasher S
  Clause2_Hasher) (coreborrowBorrowInst : core.borrow.Borrow K Q)
  (corehashHashInst1 : core.hash.Hash Q) (corecmpEqInst1 : core.cmp.Eq Q) :
  std.collections.hash.map.HashMap K V S A → Q → Result (Option V) :=
  fun m key => do
    let found ← Model.splitAt (fun k => do
      let q ← coreborrowBorrowInst.borrow k
      corecmpEqInst1.partialEqInst.eq key q) [] m.entries
    ok (found.map (·.2.2.1))

/-- Trusted. The value of the entry, or the new one; the backward function stores its final value. -/
def std.collections.hash.map.Entry.or_insert
  {K : Type _} {V : Type _} {A : Type _} :
  std.collections.hash.map.Entry K V A → V → Result (V × (V →
    std.collections.hash.map.Entry K V A)) :=
  fun e default => match e with
    | .Occupied e => ok (e.value, fun v => .Occupied { e with value := v })
    | .Vacant e => ok (default, fun v => .Occupied ⟨e.entries, e.key, v, []⟩)

/-- Trusted. Follows the standard library. -/
def alloc.collections.btree.set.BTreeSetTGlobal.new
  (T : Type _) :
  Result (alloc.collections.btree.set.BTreeSet T alloc.alloc.Global) :=
  ok ⟨[]⟩

/-- Trusted. Whether the set has the value. -/
def alloc.collections.btree.set.BTreeSet.contains
  {T : Type _} {A : Type _} {Q : Type _} (coreallocAllocatorCloneInst :
  core.alloc.AllocatorClone A) (coreborrowBorrowInst : core.borrow.Borrow T Q)
  (corecmpOrdInst : core.cmp.Ord T) (corecmpOrdInst1 : core.cmp.Ord Q) :
  alloc.collections.btree.set.BTreeSet T A → Q → Result Bool :=
  fun s x => Model.any (fun y => do
    let q ← coreborrowBorrowInst.borrow y
    let c ← corecmpOrdInst1.cmp x q
    match c with
    | .lt => ok false
    | .eq => ok true
    | .gt => ok false) s.vals

/-- Trusted. Whether the value is new, and the set with it. -/
def alloc.collections.btree.set.BTreeSet.insert
  {T : Type _} {A : Type _} (coreallocAllocatorCloneInst :
  core.alloc.AllocatorClone A) (corecmpOrdInst : core.cmp.Ord T) :
  alloc.collections.btree.set.BTreeSet T A → T → Result (Bool ×
    (alloc.collections.btree.set.BTreeSet T A)) :=
  fun s x => do
    let (new, vals) ← Model.insertSorted corecmpOrdInst.cmp x s.vals
    ok (new, ⟨vals⟩)

/-- Trusted. The values in increasing order. -/
def alloc.collections.btree.set.BTreeSet.iter
  {T : Type _} {A : Type _} (coreallocAllocatorCloneInst :
  core.alloc.AllocatorClone A) :
  alloc.collections.btree.set.BTreeSet T A → Result
    (alloc.collections.btree.set.Iter T) :=
  fun s => ok ⟨s.vals⟩

/-- Trusted. The set of the items. -/
def alloc.collections.btree.set.BTreeSetTGlobal.Insts.CoreIterTraitsCollectFromIterator.from_iter
  {T : Type _} {I : Type _} {Clause1_IntoIter : Type _} (corecmpOrdInst :
  core.cmp.Ord T) (coreitertraitscollectIntoIteratorInst :
  core.iter.traits.collect.IntoIterator I T Clause1_IntoIter) :
  I → Result (alloc.collections.btree.set.BTreeSet T alloc.alloc.Global) :=
  fun i => do
    let it ← coreitertraitscollectIntoIteratorInst.into_iter i
    let items ← alloc.vec.FromIteratorVec.iterToList
      coreitertraitscollectIntoIteratorInst.iteratorInst it []
    let vals ← Model.insertAll corecmpOrdInst.cmp [] items
    ok ⟨vals⟩

/-- Trusted. The values in increasing order. -/
def alloc.collections.btree.set.BTreeSet.Insts.CoreIterTraitsCollectIntoIteratorTIter.into_iter
  {T : Type _} {A : Type _} (coreallocAllocatorCloneInst :
  core.alloc.AllocatorClone A) :
  alloc.collections.btree.set.BTreeSet T A → Result
    (alloc.collections.btree.set.Iter T) :=
  fun s => ok ⟨s.vals⟩

/-- Trusted. Follows the standard library. -/
def alloc.collections.btree.set.BTreeSetTGlobal.Insts.CoreDefaultDefault.default
  (T : Type _) :
  Result (alloc.collections.btree.set.BTreeSet T alloc.alloc.Global) :=
  ok ⟨[]⟩

/-- Trusted. The next value. -/
def alloc.collections.btree.set.Iter.Insts.CoreIterTraitsIteratorIterator.next
  {T : Type _} :
  alloc.collections.btree.set.Iter T → Result ((Option T) ×
    (alloc.collections.btree.set.Iter T)) :=
  fun it => match it.rest with
    | [] => ok (none, it)
    | x :: xs => ok (some x, ⟨xs⟩)

/-- Trusted. An `Arc` is the value it shares. -/
def alloc.rcs.arc.Arc.new {T : Type _} : T → Result (alloc.rcs.arc.Arc T) :=
  fun x => ok ⟨x⟩

/-- Trusted. Shares the same value. -/
def alloc.rcs.arc.Arc.Insts.CoreCloneClone.clone
  {T : Type _} {A : Type _} (coreallocAllocatorCloneInst :
  core.alloc.AllocatorClone A) :
  alloc.rcs.arc.Arc T → Result (alloc.rcs.arc.Arc T) :=
  fun a => ok a

/-- Trusted. The shared value. -/
def alloc.rcs.arc.Arc.Insts.CoreOpsDerefDeref.deref
  {T : Type _} (A : Type _) : alloc.rcs.arc.Arc T → Result T :=
  fun a => ok a.value

/-- Trusted. The values that pass the test, in order. -/
def alloc.vec.Vec.retain
  {T : Type _} (A : Type _) {F : Type _} (coreopsfunctionFnMutFTupleTBoolInst :
  core.ops.function.FnMut F T Bool) :
  alloc.vec.Vec T → F → Result (alloc.vec.Vec T) :=
  fun v f => do
    let vals ← Model.retain coreopsfunctionFnMutFTupleTBoolInst.call_mut f v.val
    if h : vals.length ≤ Usize.max then ok (.from vals h) else fail .panic

/-- Trusted. The values of both, and an empty `Vec`. Panics when they do not fit in memory. -/
def alloc.vec.Vec.append
  {T : Type _} (A : Type _) :
  alloc.vec.Vec T → alloc.vec.Vec T → Result ((alloc.vec.Vec T) ×
    (alloc.vec.Vec T)) :=
  fun v w =>
    if h : (v.val ++ w.val).length ≤ Usize.max then ok (.from (v.val ++ w.val) h, .new T)
    else fail .panic

/-- Trusted. Follows the standard library. -/
def alloc.vec.Vec.Insts.CoreDefaultDefault.default
  (T : Type _) : Result (alloc.vec.Vec T) :=
  ok (.new T)
