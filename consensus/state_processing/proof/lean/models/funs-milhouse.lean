/-- The number of values of a list that fits in memory. -/
def Model.usize (n : Nat) (h : n ≤ Usize.max) : Std.Usize :=
  Usize.ofNatCore n (by simp [Usize.max, Usize.numBits] at h ⊢; have := Nat.two_pow_pos System.Platform.numBits; omega)

/-- The number of values. -/
def Model.BoundedList.len {N : Nat} {T : Type u} (l : Model.BoundedList N T) : Std.Usize :=
  Model.usize l.vals.length l.len_le_max

/-- The empty list. -/
def Model.BoundedList.empty (N : Nat) (T : Type u) : Model.BoundedList N T :=
  ⟨[], Nat.zero_le _, Nat.zero_le _⟩

/-- The list of these values, if it is short enough. -/
def Model.BoundedList.ofList? (N : Nat) {T : Type u} (vals : List T) : Option (Model.BoundedList N T) :=
  if h : vals.length ≤ N ∧ vals.length ≤ Usize.max then some ⟨vals, h.1, h.2⟩ else none

/-- The list with other values, if there are not too many of them. -/
def Model.BoundedList.setVals {N : Nat} {T : Type u} (l : Model.BoundedList N T) (vals : List T) :
    Model.BoundedList N T :=
  (Model.BoundedList.ofList? N vals).getD l

/-- One value more, or `ListFull` when the list is full. -/
def Model.BoundedList.push {N : Nat} {T : Type u} (l : Model.BoundedList N T) (x : T) :
    (core.result.Result Unit milhouse.error.Error) × Model.BoundedList N T :=
  match Model.BoundedList.ofList? N (l.vals ++ [x]) with
  | some l' => (.Ok (), l')
  | none => (.Err (.ListFull l.len), l)

/-- Drops the first `n` values, or returns an error when there are fewer. -/
def Model.BoundedList.popFront {N : Nat} {T : Type u} (l : Model.BoundedList N T) (n : Std.Usize) :
    (core.result.Result Unit milhouse.error.Error) × Model.BoundedList N T :=
  if n.val ≤ l.vals.length then (.Ok (), l.setVals (l.vals.drop n.val))
  else (.Err (.OutOfBoundsIterFrom n l.len), l)

/-- The iterator from index `n` on, or an error when the list is shorter. -/
def Model.iterFrom {T : Type u} (vals : List T) (len : Std.Usize) (n : Std.Usize) :
    core.result.Result (Model.Iter T) milhouse.error.Error :=
  if n.val ≤ vals.length then .Ok ⟨vals.drop n.val⟩ else .Err (.OutOfBoundsIterFrom n len)

/-- One step of the iterator. -/
def Model.Iter.next {T : Type u} (it : Model.Iter T) : (Option T) × Model.Iter T :=
  match it.rest with
  | [] => (none, it)
  | x :: xs => (some x, ⟨xs⟩)

/-- Writes a value that was borrowed at index `i`. -/
def Model.writeBack {T : Type u} (vals : List T) (i : Nat) (v : Option T) : List T :=
  match v with
  | some v => vals.set i v
  | none => vals

/-- The copy-on-write iterator over the whole list. -/
def Model.BoundedList.iterCow {N : Nat} {T : Type u} (l : Model.BoundedList N T) :
    Model.IterCow T × (Model.IterCow T → Model.BoundedList N T) :=
  (⟨[], l.vals, by simpa using l.len_le_max⟩, fun it => l.setVals (it.done ++ it.rest))

/-- One step of the copy-on-write iterator. The caller gives the value back as it leaves it. -/
def Model.IterCow.next {T : Type u} (it : Model.IterCow T) :
    (Option (Std.Usize × T)) × (Option T → Model.IterCow T) :=
  match h : it.rest with
  | [] => (none, fun _ => it)
  | x :: xs =>
    (some (Model.usize it.done.length (by have := it.len_le_max; omega), x),
      fun v => ⟨it.done ++ [v.getD x], xs, by
        have := it.len_le_max
        simp only [h, List.length_cons, List.length_append, List.length_nil] at this ⊢
        omega⟩)

/-- The values that an iterator returns. An iterator that never ends has no value here. -/
def Model.collect {I : Type u} {T : Type v} (inst : core.iter.traits.iterator.Iterator I T) (it : I) :
    Result (List T) :=
  alloc.vec.FromIteratorVec.iterToList inst it []

/-- Trusted. The number of values, pending ones included. -/
def milhouse.any_list.AnyListRef.len.U[N] {T0 : Type _} {T1 : Type _} :
    milhouse.any_list.AnyListRef.U[N] T0 T1 → Result Std.Usize
  | .Basic l => ok l.len
  | .Progressive l => ok l.len

/-- Trusted. The value at an index, or `None` out of bounds. -/
def milhouse.any_list.AnyListRef.get.U[N] {T0 : Type _} {T1 : Type _} :
    milhouse.any_list.AnyListRef.U[N] T0 T1 → Std.Usize → Result (Option T0)
  | .Basic l, i => ok l.vals[i.val]?
  | .Progressive l, i => ok l.vals[i.val]?

/-- Trusted. An iterator over the values. -/
def milhouse.any_list.AnyListRef.iter.U[N] {T0 : Type _} {T1 : Type _} :
    milhouse.any_list.AnyListRef.U[N] T0 T1 → Result (milhouse.any_list.AnyListIter T0 T1)
  | .Basic l => ok (.Basic ⟨l.vals⟩)
  | .Progressive l => ok (.Progressive ⟨l.vals⟩)

/-- Trusted. An iterator over the values from an index on. The index can be the length. -/
def milhouse.any_list.AnyListRef.iter_from.U[N] {T0 : Type _} {T1 : Type _} :
    milhouse.any_list.AnyListRef.U[N] T0 T1 → Std.Usize → Result
      (core.result.Result (milhouse.any_list.AnyListIter T0 T1) milhouse.error.Error)
  | .Basic l, i => ok (match Model.iterFrom l.vals l.len i with
    | .Ok it => .Ok (.Basic it)
    | .Err e => .Err e)
  | .Progressive l, i => ok (match Model.iterFrom l.vals l.len i with
    | .Ok it => .Ok (.Progressive it)
    | .Err e => .Err e)

/-- Trusted. A clone of the borrowed list. -/
def milhouse.any_list.AnyListRef.to_owned_list.U[N] {T0 : Type _} {T1 : Type _} :
    milhouse.any_list.AnyListRef.U[N] T0 T1 → Result (milhouse.any_list.AnyList.U[N] T0 T1)
  | .Basic l => ok (.Basic l)
  | .Progressive l => ok (.Progressive l)

/-- Trusted. The next value. -/
def milhouse.any_list.AnyListIter.Insts.CoreIterTraitsIteratorIterator.next
    {T : Type _} {U : Type _} :
    milhouse.any_list.AnyListIter T U → Result ((Option T) × (milhouse.any_list.AnyListIter T U))
  | .Basic it => ok (it.next.1, .Basic it.next.2)
  | .Progressive it => ok (it.next.1, .Progressive it.next.2)

/-- Trusted. As `iter`. -/
def milhouse.any_list.AnyListRef.U[N].Insts.CoreIterTraitsCollectIntoIteratorT0AnyListIter.into_iter
    {T0 : Type _} {T1 : Type _} :
    milhouse.any_list.AnyListRef.U[N] T0 T1 → Result (milhouse.any_list.AnyListIter T0 T1)
  | .Basic l => ok (.Basic ⟨l.vals⟩)
  | .Progressive l => ok (.Progressive ⟨l.vals⟩)

/-- Trusted. As `iter`. -/
def milhouse.any_list.IntoIterator.into_iter.U[N] {T0 : Type _} {T1 : Type _} :
    milhouse.any_list.AnyListRef.U[N] T0 T1 → Result (milhouse.any_list.AnyListIter T0 T1)
  | .Basic l => ok (.Basic ⟨l.vals⟩)
  | .Progressive l => ok (.Progressive ⟨l.vals⟩)

/-- Trusted. The constructor: a view that borrows the list. -/
def milhouse.any_list.AnyListMut.Basic.U[N] {T0 : Type _} {T1 : Type _} :
    milhouse.list.List.U[N] T0 T1 → Result ((milhouse.any_list.AnyListMut.U[N] T0 T1) ×
      (milhouse.any_list.AnyListMut.U[N] T0 T1 → milhouse.list.List.U[N] T0 T1)) :=
  fun l => ok (.Basic l, fun view => match view with
    | .Basic l' => l'
    | .Progressive _ => l)

/-- Trusted. The constructor: a view that borrows the list. -/
def milhouse.any_list.AnyListMut.Progressive.U[N] {T0 : Type _} {T1 : Type _} :
    milhouse.progressive_list.ProgressiveList T0 T1 → Result
      ((milhouse.any_list.AnyListMut.U[N] T0 T1) ×
      (milhouse.any_list.AnyListMut.U[N] T0 T1 → milhouse.progressive_list.ProgressiveList T0 T1)) :=
  fun l => ok (.Progressive l, fun view => match view with
    | .Progressive l' => l'
    | .Basic _ => l)

/-- Trusted. The same list, borrowed to read. -/
def milhouse.any_list.AnyListMut.as_ref.U[N] {T0 : Type _} {T1 : Type _} :
    milhouse.any_list.AnyListMut.U[N] T0 T1 → Result (milhouse.any_list.AnyListRef.U[N] T0 T1)
  | .Basic l => ok (.Basic l)
  | .Progressive l => ok (.Progressive l)

/-- Trusted. The number of values, pending ones included. -/
def milhouse.any_list.AnyListMut.len.U[N] {T0 : Type _} {T1 : Type _} :
    milhouse.any_list.AnyListMut.U[N] T0 T1 → Result Std.Usize
  | .Basic l => ok l.len
  | .Progressive l => ok l.len

/-- Trusted. The value at an index, or `None` out of bounds. -/
def milhouse.any_list.AnyListMut.get.U[N] {T0 : Type _} {T1 : Type _} :
    milhouse.any_list.AnyListMut.U[N] T0 T1 → Std.Usize → Result (Option T0)
  | .Basic l, i => ok l.vals[i.val]?
  | .Progressive l, i => ok l.vals[i.val]?

/-- Trusted. The value at an index to write; the caller gives it back as it leaves it. -/
def milhouse.any_list.AnyListMut.into_get_mut.U[N] {T0 : Type _} {T1 : Type _} :
    milhouse.any_list.AnyListMut.U[N] T0 T1 → Std.Usize → Result
      ((Option T0) × (Option T0 → milhouse.any_list.AnyListMut.U[N] T0 T1))
  | .Basic l, i => ok (l.vals[i.val]?, fun v => .Basic (l.setVals (Model.writeBack l.vals i.val v)))
  | .Progressive l, i =>
    ok (l.vals[i.val]?, fun v => .Progressive (l.setVals (Model.writeBack l.vals i.val v)))

/-- Trusted. As `into_get_mut`. -/
def milhouse.any_list.AnyListMut.get_mut.U[N] {T0 : Type _} {T1 : Type _} :
    milhouse.any_list.AnyListMut.U[N] T0 T1 → Std.Usize → Result
      ((Option T0) × (Option T0 → milhouse.any_list.AnyListMut.U[N] T0 T1))
  | .Basic l, i => ok (l.vals[i.val]?, fun v => .Basic (l.setVals (Model.writeBack l.vals i.val v)))
  | .Progressive l, i =>
    ok (l.vals[i.val]?, fun v => .Progressive (l.setVals (Model.writeBack l.vals i.val v)))

/-- Trusted. As `into_get_mut`, through a `Cow`. -/
def milhouse.any_list.AnyListMut.get_cow.U[N] {T0 : Type _} {T1 : Type _} :
    milhouse.any_list.AnyListMut.U[N] T0 T1 → Std.Usize → Result
      ((Option (milhouse.cow.Cow T0)) ×
      (Option (milhouse.cow.Cow T0) → milhouse.any_list.AnyListMut.U[N] T0 T1))
  | .Basic l, i => ok (l.vals[i.val]?.map (⟨·⟩),
      fun v => .Basic (l.setVals (Model.writeBack l.vals i.val (v.map (·.value)))))
  | .Progressive l, i => ok (l.vals[i.val]?.map (⟨·⟩),
      fun v => .Progressive (l.setVals (Model.writeBack l.vals i.val (v.map (·.value)))))

/-- Trusted. One value more, or `ListFull`. -/
def milhouse.any_list.AnyListMut.push.U[N] {T0 : Type _} {T1 : Type _} :
    milhouse.any_list.AnyListMut.U[N] T0 T1 → T0 → Result
      ((core.result.Result Unit milhouse.error.Error) × (milhouse.any_list.AnyListMut.U[N] T0 T1))
  | .Basic l, x => ok ((l.push x).1, .Basic (l.push x).2)
  | .Progressive l, x => ok ((l.push x).1, .Progressive (l.push x).2)

/-- Trusted. Drops the first values, or returns an error when there are fewer. -/
def milhouse.any_list.AnyListMut.pop_front.U[N] {T0 : Type _} {T1 : Type _} :
    milhouse.any_list.AnyListMut.U[N] T0 T1 → Std.Usize → Result
      ((core.result.Result Unit milhouse.error.Error) × (milhouse.any_list.AnyListMut.U[N] T0 T1))
  | .Basic l, n => ok ((l.popFront n).1, .Basic (l.popFront n).2)
  | .Progressive l, n => ok ((l.popFront n).1, .Progressive (l.popFront n).2)

/-- Trusted. The copy-on-write iterator over the whole list. -/
def milhouse.any_list.AnyListMut.iter_cow.U[N] {T0 : Type _} {T1 : Type _} :
    milhouse.any_list.AnyListMut.U[N] T0 T1 → Result ((milhouse.any_list.AnyListIterCow T0 T1) ×
      (milhouse.any_list.AnyListIterCow T0 T1 → milhouse.any_list.AnyListMut.U[N] T0 T1))
  | .Basic l => ok (l.iterCow.1, fun it => .Basic (l.iterCow.2 it))
  | .Progressive l => ok (l.iterCow.1, fun it => .Progressive (l.iterCow.2 it))

/-- Trusted. An iterator over the values. -/
def milhouse.any_list.AnyList.iter.U[N] {T0 : Type _} {T1 : Type _} :
    milhouse.any_list.AnyList.U[N] T0 T1 → Result (milhouse.any_list.AnyListIter T0 T1)
  | .Basic l => ok (.Basic ⟨l.vals⟩)
  | .Progressive l => ok (.Progressive ⟨l.vals⟩)

/-- Trusted. Dropping a list has no effect that the caller can see. -/
def milhouse.any_list.AnyList.Destruct.drop_glue.U[N] {T0 : Type _} {T1 : Type _} :
    milhouse.any_list.AnyList.U[N] T0 T1 → Result (milhouse.any_list.AnyList.U[N] T0 T1) :=
  fun l => ok l

/-- Trusted. The next index and value; the caller gives the value back as it leaves it. -/
def milhouse.any_list.AnyListIterCow.next_cow {T : Type _} {U : Type _} :
    milhouse.any_list.AnyListIterCow T U → Result ((Option (Std.Usize × (milhouse.cow.Cow T))) ×
      (Option (Std.Usize × (milhouse.cow.Cow T)) → milhouse.any_list.AnyListIterCow T U)) :=
  fun it => ok (it.next.1.map (fun p => (p.1, ⟨p.2⟩)), fun v => it.next.2 (v.map (·.2.value)))

/-- Trusted. As `AnyListIterCow::next_cow`. The call does not change the borrow that the iterator holds, so
the second backward function is the identity. -/
def milhouse.interface_iter.InterfaceIterCow.next_cow :=
  fun it => ok (it.next.1.map (fun p => (p.1, ⟨p.2⟩)), fun v => it.next.2 (v.map (·.2.value)), id)

/-- Trusted. Follows the `Deref` impl of `Cow`. -/
def milhouse.cow.Cow.Insts.CoreOpsDerefDeref.deref {T : Type _} : milhouse.cow.Cow T → Result T :=
  fun c => ok c.value

/-- Trusted. The value to write; the caller gives it back as it leaves it. -/
def milhouse.cow.Cow.make_mut {T : Type _} :
    milhouse.cow.Cow T → Result ((core.result.Result T milhouse.error.Error) ×
      (core.result.Result T milhouse.error.Error → milhouse.cow.Cow T)) :=
  fun c => ok (.Ok c.value, fun r => match r with
    | .Ok v => ⟨v⟩
    | .Err _ => c)

/-- Trusted. Derived `Clone`. -/
def milhouse.error.Error.Insts.CoreCloneClone.clone :
    milhouse.error.Error → Result milhouse.error.Error :=
  fun e => ok e

/-- Trusted. The next value. -/
def milhouse.interface_iter.InterfaceIter.Insts.CoreIterTraitsIteratorIterator.next
    {T : Type _} {U : Type _} : milhouse.interface_iter.InterfaceIter T U → Result ((Option T) ×
      (milhouse.interface_iter.InterfaceIter T U)) :=
  fun it => ok it.next

/-- Trusted. No values. -/
def milhouse.list.List.empty.U[N] (T0 : Type _) (T1 : Type _) :
    Result (milhouse.list.List.U[N] T0 T1) :=
  ok (Model.BoundedList.empty N T0)

/-- Trusted. No values. -/
def milhouse.list.List.U[N].Insts.CoreDefaultDefault.default (T0 : Type _) (T1 : Type _) :
    Result (milhouse.list.List.U[N] T0 T1) :=
  ok (Model.BoundedList.empty N T0)

/-- Trusted. `n` copies of the value. For a power of two `N` with at least as many values as one
leaf packs, the tree holds `N` values, and the loop over the levels leaves more than one node when
`n` is larger. -/
def milhouse.list.List.repeat.U[N] {T0 : Type _} (T1 : Type _) :
    T0 → Std.Usize → Result (core.result.Result (milhouse.list.List.U[N] T0 T1) milhouse.error.Error) :=
  fun x n => ok (match Model.BoundedList.ofList? N (List.replicate n.val x) with
    | some l => .Ok l
    | none => .Err .BuilderStackLeftover)

/-- Trusted. One value more, or `ListFull`. -/
def milhouse.list.List.push.U[N] {T0 : Type _} {T1 : Type _} :
    milhouse.list.List.U[N] T0 T1 → T0 → Result ((core.result.Result Unit milhouse.error.Error) ×
      (milhouse.list.List.U[N] T0 T1)) :=
  fun l x => ok (Model.BoundedList.push l x)

/-- Trusted. Drops the first values, or returns an error when there are fewer. -/
def milhouse.list.List.pop_front.U[N] {T0 : Type _} {T1 : Type _} :
    milhouse.list.List.U[N] T0 T1 → Std.Usize → Result
      ((core.result.Result Unit milhouse.error.Error) × (milhouse.list.List.U[N] T0 T1)) :=
  fun l n => ok (Model.BoundedList.popFront l n)

/-- Trusted. One value more, or `ListFull` at the largest `usize`. -/
def milhouse.progressive_list.ProgressiveList.push {T : Type _} {U : Type _} :
    milhouse.progressive_list.ProgressiveList T U → T → Result
      ((core.result.Result Unit milhouse.error.Error) ×
      (milhouse.progressive_list.ProgressiveList T U)) :=
  fun l x => ok (Model.BoundedList.push l x)

/-- Trusted. No values. -/
def milhouse.progressive_list.ProgressiveList.Insts.CoreDefaultDefault.default
    (T : Type _) (U : Type _) : Result (milhouse.progressive_list.ProgressiveList T U) :=
  ok (Model.BoundedList.empty Usize.max T)

/-- Trusted. Derived `Clone`; the values are clones, so equal. -/
def milhouse.vector.Clone.clone.U[N] {T0 : Type _} {T1 : Type _} :
    milhouse.vector.Vector.U[N] T0 T1 → Result (milhouse.vector.Vector.U[N] T0 T1) :=
  fun v => ok v

/-- Trusted. Dropping a vector has no effect that the caller can see. -/
def milhouse.vector.Vector.Destruct.drop_glue.U[N] {T0 : Type _} {T1 : Type _} :
    milhouse.vector.Vector.U[N] T0 T1 → Result (milhouse.vector.Vector.U[N] T0 T1) :=
  fun v => ok v

/-- Trusted. The values of the `Vec`, which must be `N`. -/
def milhouse.vector.Vector.new.U[N] {T0 : Type _} (T1 : Type _) :
    alloc.vec.Vec T0 → Result
      (core.result.Result (milhouse.vector.Vector.U[N] T0 T1) milhouse.error.Error) :=
  fun v => ok (if h : v.val.length = N then .Ok ⟨v.val, h⟩
    else .Err (.WrongVectorLength v.len N#usize))

/-- Trusted. The values. -/
def milhouse.vector.Vector.to_vec.U[N] {T0 : Type _} {T1 : Type _} :
    milhouse.vector.Vector.U[N] T0 T1 → Result (alloc.vec.Vec T0) :=
  fun v => ok (.from v.vals (by have := v.len_eq; scalar_tac))

/-- Trusted. An iterator over the values. -/
def milhouse.vector.Vector.iter.U[N] {T0 : Type _} {T1 : Type _} :
    milhouse.vector.Vector.U[N] T0 T1 → Result (milhouse.interface_iter.InterfaceIter T0 T1) :=
  fun v => ok ⟨v.vals⟩

/-- Trusted. An iterator over the values from an index on. The index can be the length. -/
def milhouse.vector.Vector.iter_from.U[N] {T0 : Type _} {T1 : Type _} :
    milhouse.vector.Vector.U[N] T0 T1 → Std.Usize → Result
      (core.result.Result (milhouse.interface_iter.InterfaceIter T0 T1) milhouse.error.Error) :=
  fun v i => ok (Model.iterFrom v.vals N#usize i)

/-- Trusted. The value at an index, or `None` out of bounds. -/
def milhouse.vector.Vector.get.U[N] {T0 : Type _} {T1 : Type _} :
    milhouse.vector.Vector.U[N] T0 T1 → Std.Usize → Result (Option T0) :=
  fun v i => ok v.vals[i.val]?

/-- Trusted. The value at an index to write; the caller gives it back as it leaves it. -/
def milhouse.vector.Vector.get_mut.U[N] {T0 : Type _} {T1 : Type _} :
    milhouse.vector.Vector.U[N] T0 T1 → Std.Usize → Result
      ((Option T0) × (Option T0 → milhouse.vector.Vector.U[N] T0 T1)) :=
  fun v i => ok (v.vals[i.val]?, fun x => ⟨Model.writeBack v.vals i.val x, by
    have := v.len_eq
    cases x <;> simp_all [Model.writeBack]⟩)

/-- Trusted. `N`. -/
def milhouse.vector.Vector.len.U[N] {T0 : Type _} {T1 : Type _} :
    milhouse.vector.Vector.U[N] T0 T1 → Result Std.Usize :=
  fun _ => ok N#usize

/-- Trusted. Writes the pending updates into the tree. The model holds the updated values already.
Its errors need an update out of bounds, which the methods never store. -/
def milhouse.vector.Vector.apply_updates.U[N] {T0 : Type _} {T1 : Type _} :
    milhouse.vector.Vector.U[N] T0 T1 → Result ((core.result.Result Unit milhouse.error.Error) ×
      (milhouse.vector.Vector.U[N] T0 T1)) :=
  fun v => ok (.Ok (), v)

/-- Trusted. The values of the list, which must be `N`. -/
def milhouse.vector.TryFrom.try_from.U[N] {T0 : Type _} {T1 : Type _} :
    milhouse.list.List.U[N] T0 T1 → Result
      (core.result.Result (milhouse.vector.Vector.U[N] T0 T1) milhouse.error.Error) :=
  fun l => ok (if h : l.vals.length = N then .Ok ⟨l.vals, h⟩
    else .Err (.WrongVectorLength l.len N#usize))

/-- Trusted. The same values. -/
def milhouse.vector.From.from.U[N] {T0 : Type _} {T1 : Type _} :
    milhouse.vector.Vector.U[N] T0 T1 → Result (milhouse.list.List.U[N] T0 T1) :=
  fun v => ok ⟨v.vals, by have := v.len_eq; omega, by have := v.len_eq; scalar_tac⟩
