module

public import LeanLh.Refines.ShuffleBuf
public import LeanLh.Refines.ShuffleIndex

/-!
# The loops of `shuffle_list`

A round has two loops. The first swaps the pairs up to the pivot, the second the pairs above it. Both
walk the greater index `j` down, hash a new bucket when `j` ends one, and read a new byte when `j` ends
one. `Cached` says what `source` and `byte_v` hold before the step at `j`.
-/

@[expose] public section

namespace LeanLh.Refines.ListShuffle

open Aeneas Aeneas.Std Result core.ops.range core.iter.range
open EthLib EthLib.Base EthLib.Consensus
open lean_entry LeanLh.StateAbs Hashing
open swap_or_not_shuffle

/-- The hash and the byte are those of position `j`, unless the step at `j` reads them again. -/
def Cached (seed : Root) (r j : Nat) (source : B256) (byte_v : U8) : Prop :=
  (j % 256 ≠ 255 → source = toRoot (Shuffle.bucketBits seed r (j / 256))) ∧
    (j % 8 ≠ 7 → byte_v = bucketByte seed r j)

theorem Cached.here (seed : Root) (r j : Nat) :
    Cached seed r j (toRoot (Shuffle.bucketBits seed r (j / 256))) (bucketByte seed r j) :=
  ⟨fun _ => rfl, fun _ => rfl⟩

theorem Cached.next (seed : Root) (r j : Nat) :
    Cached seed r (j - 1) (toRoot (Shuffle.bucketBits seed r (j / 256))) (bucketByte seed r j) := by
  constructor
  · intro h
    rw [show j / 256 = (j - 1) / 256 by omega]
  · intro h
    unfold bucketByte
    simp only [show j / 256 = (j - 1) / 256 by omega, show j % 256 / 8 = (j - 1) % 256 / 8 by omega]

/-- The byte of position `j`, as both loops read it. -/
theorem read_byte (h64 : System.Platform.numBits = 64) (seed : Root) (r : Nat) (j : Usize) :
    ∃ i, (j &&& 255#usize) >>> 3#i32 = ok i ∧
      alloy_primitives.bits.fixed.FixedBytes.Insts.CoreOpsIndexIndex.index
        (core.ops.index.IndexArray (core.ops.index.IndexSlice (core.slice.index.SliceIndexUsizeSlice U8)))
        (toRoot (Shuffle.bucketBits seed r (j.val / 256))) i = ok (bucketByte seed r j.val) := by
  obtain ⟨i, hi, hiv⟩ := usize_shr_i32 h64 (j &&& 255#usize) 3#i32 3 rfl (by decide)
  have same : i.val = j.val % 256 / 8 := by rw [hiv, uscalar_and_mask j 255#usize 8 rfl]; rfl
  refine ⟨i, hi, ?_⟩
  rw [fixed_index_ok _ _ (by omega), ← bucketByte_getElem]
  simp only [same]

/-- What a step at `j` does, as both loops have it: read the bit of `j`, then swap `i` and `j`. -/
theorem pair_step {ι : Type} (h64 : System.Platform.numBits = 64) (seed : B256) (round : U8)
    (input : alloc.vec.Vec Usize) (i j : Usize) (hij : i.val < j.val) (hj : j.val < input.val.length)
    (buf : shuffle_list.Buf) (hbuf : RoundIn seed round buf) (source : B256) (byte_v : U8)
    (cached : Cached (root seed) round.val j.val source byte_v) (iter : ι) :
    ∃ input' buf' source' byte_v', (do
        let i1 ← lift (j &&& 255#usize)
        let (buf1, source1) ←
          if i1 = 255#usize
          then do
               let i2 ← j >>> 8#i32
               let buf2 ← shuffle_list.Buf.mix_in_position buf i2
               let source2 ← shuffle_list.Buf.hash buf2
               ok (buf2, source2)
          else ok (buf, source)
        let i2 ← lift (j &&& 7#usize)
        let byte_v1 ←
          if i2 = 7#usize
          then
            do
            let i3 ← lift (j &&& 255#usize)
            let i4 ← i3 >>> 3#i32
            alloy_primitives.bits.fixed.FixedBytes.Insts.CoreOpsIndexIndex.index (core.ops.index.IndexArray (core.ops.index.IndexSlice (core.slice.index.SliceIndexUsizeSlice Std.U8))) source1 i4
          else ok byte_v
        let i3 ← lift (j &&& 7#usize)
        let i4 ← byte_v1 >>> i3
        let bit_v ← lift (i4 &&& 1#u8)
        let (s, deref_mut_back) ← lift (alloc.vec.Vec.deref_mut input)
        let s1 ← shuffle_list.masked_swap s i j bit_v
        let input1 := deref_mut_back s1
        (ok (ControlFlow.cont (iter, input1, buf1, source1, byte_v1)) : Result (ControlFlow
          (ι × alloc.vec.Vec Usize × shuffle_list.Buf × B256 × U8) (alloc.vec.Vec Usize × shuffle_list.Buf)))) =
        ok (.cont (iter, input', buf', source', byte_v')) ∧
      input'.val.length = input.val.length ∧
      (∀ x, input'.val[x]? =
        input.val[if roundBit (root seed) round.val j.val then swapPos i.val j.val x else x]?) ∧
      RoundIn seed round buf' ∧ Cached (root seed) round.val (j.val - 1) source' byte_v' := by
  have h255 : (j &&& 255#usize).val = j.val % 256 := uscalar_and_mask j 255#usize 8 rfl
  have h7 : (j &&& 7#usize).val = j.val % 8 := uscalar_and_mask j 7#usize 3 rfl
  set src := toRoot (Shuffle.bucketBits (root seed) round.val (j.val / 256)) with hsrc
  -- The hash of the bucket of `j`.
  obtain ⟨buf', refresh, hbuf'⟩ : ∃ buf', (if (j &&& 255#usize) = 255#usize then (do
      let i2 ← j >>> 8#i32
      let buf2 ← shuffle_list.Buf.mix_in_position buf i2
      let source2 ← shuffle_list.Buf.hash buf2
      ok (buf2, source2)) else ok (buf, source)) = ok (buf', src) ∧ RoundIn seed round buf' := by
    by_cases ends : (j &&& 255#usize) = 255#usize
    · obtain ⟨bucket, hb, hbv⟩ := usize_shr_i32 h64 j 8#i32 8 rfl (by decide)
      obtain ⟨buf', mix, hbuf', hash⟩ := refresh_ok h64 seed round buf hbuf bucket
      refine ⟨buf', ?_, hbuf'⟩
      rw [ite_eq_left ends, hb, bind_ok, mix, bind_ok, hash, bind_ok, hbv]
      rfl
    · refine ⟨buf, ?_, hbuf⟩
      rw [ite_eq_right ends, cached.1 fun e => ends (UScalar.eq_of_val_eq (by rw [h255, e]; rfl))]
  -- The byte of `j`.
  have byte : (if (j &&& 7#usize) = 7#usize then (do
      let i4 ← (j &&& 255#usize) >>> 3#i32
      alloy_primitives.bits.fixed.FixedBytes.Insts.CoreOpsIndexIndex.index (core.ops.index.IndexArray (core.ops.index.IndexSlice (core.slice.index.SliceIndexUsizeSlice Std.U8))) src i4)
      else ok byte_v) = ok (bucketByte (root seed) round.val j.val) := by
    by_cases ends : (j &&& 7#usize) = 7#usize
    · obtain ⟨i4, hi4, read⟩ := read_byte h64 (root seed) round.val j
      rw [ite_eq_left ends, hi4, bind_ok, read]
    · rw [ite_eq_right ends, cached.2 fun e => ends (UScalar.eq_of_val_eq (by rw [h7, e]; rfl))]
  -- The bit of `j`.
  obtain ⟨y, shr, bit⟩ := bucketByte_shr (root seed) round.val j.val (j &&& 7#usize) h7
  have hbit : (y &&& 1#u8).val = y.val % 2 := by rw [uscalar_and_mask y 1#u8 1 rfl, Nat.pow_one]
  obtain ⟨s', swap, len, same⟩ := masked_swap_ok input.slice i j hij hj (y &&& 1#u8) (by omega)
  refine ⟨⟨s'⟩, buf', src, bucketByte (root seed) round.val j.val, ?_, len, ?_, hbuf', Cached.next _ _ _⟩
  · simp only [lift, bind_ok]
    rw [refresh]
    simp only [bind_ok, uncurry_apply_pair]
    rw [byte]
    simp only [bind_ok, shr, alloc.vec.Vec.deref_mut, uncurry_apply_pair, swap]
  · intro x
    refine (same x).trans ?_
    simp only [hbit, bit]
    rfl

/-! ## The pairs up to the pivot -/

theorem first_done (pivot : Usize) (iter : Range Usize) (last : iter.end.val ≤ iter.start.val)
    (input : alloc.vec.Vec Usize) (buf : shuffle_list.Buf) (source : B256) (byte_v : U8) :
    shuffle_list.shuffle_list_loop0_loop0.body pivot iter input buf source byte_v = ok (.done (input, buf)) := by
  unfold shuffle_list.shuffle_list_loop0_loop0.body
  rw [next_ge_usize iter last, bind_ok]
  rfl

theorem first_loop (h64 : System.Platform.numBits = 64) (seed : B256) (round : U8) (n : Nat) (pivot : Usize)
    (hp : pivot.val < n) (a : List Usize) (mirror : Usize) (hm : mirror.val = (pivot.val + 1) / 2) :
    ∀ m (iter : Range Usize) (input : alloc.vec.Vec Usize) (buf : shuffle_list.Buf) (source : B256) (byte_v : U8),
      mirror.val - iter.start.val = m → iter.end = mirror → iter.start.val ≤ mirror.val →
      input.val.length = n →
      (∀ x, input.val[x]? = a[passed (roundBit (root seed) round.val) 0 pivot.val iter.start.val x]?) →
      RoundIn seed round buf → Cached (root seed) round.val (pivot.val - iter.start.val) source byte_v →
      ∃ input' buf', shuffle_list.shuffle_list_loop0_loop0 iter input buf pivot source byte_v =
          ok (input', buf') ∧ input'.val.length = n ∧
        (∀ x, input'.val[x]? = a[passed (roundBit (root seed) round.val) 0 pivot.val mirror.val x]?) ∧
        RoundIn seed round buf' := by
  intro m
  induction m with
  | zero =>
    intro iter input buf source byte_v hm0 he hs hlen same hbuf cached
    refine ⟨input, buf, ?_, hlen, by rw [show mirror.val = iter.start.val by omega]; exact same, hbuf⟩
    unfold shuffle_list.shuffle_list_loop0_loop0
    rw [loop.eq_1]
    dsimp only
    rw [first_done pivot iter (by rw [he]; omega), bind_ok]
  | succ m ih =>
    intro iter input buf source byte_v hm0 he hs hlen same hbuf cached
    obtain ⟨iter', hs', he', hnext⟩ := next_lt_usize iter (by rw [he]; omega)
    obtain ⟨j, hj, hjv⟩ := uscalar_sub_ok pivot iter.start (by omega)
    rw [← hjv] at cached
    obtain ⟨input', buf', source', byte_v', step, len, moved, hbuf', cached'⟩ :=
      pair_step h64 seed round input iter.start j (by omega) (by omega) buf hbuf source byte_v cached iter'
    have body : shuffle_list.shuffle_list_loop0_loop0.body pivot iter input buf source byte_v =
        ok (.cont (iter', input', buf', source', byte_v')) := by
      unfold shuffle_list.shuffle_list_loop0_loop0.body
      rw [hnext, bind_ok]
      simp only [uncurry_apply_pair]
      rw [hj, bind_ok]
      exact step
    unfold shuffle_list.shuffle_list_loop0_loop0
    rw [loop.eq_1]
    dsimp only
    rw [body, bind_ok]
    refine ih iter' input' buf' source' byte_v' (by omega) (by rw [he']; exact he) (by omega) (by omega) ?_ hbuf'
      (by rwa [hs', show pivot.val - (iter.start.val + 1) = j.val - 1 by omega])
    intro x
    rw [moved, same, hs', hjv, passed_succ _ _ _ _ (by omega) (by omega)]

/-! ## The pairs above the pivot -/

abbrev EnumRange := core.iter.adapters.enumerate.Enumerate (Range Usize)

theorem enum_next_lt (h64 : System.Platform.numBits = 64) (e : EnumRange)
    (h : e.iter.start.val < e.iter.end.val) (hc : e.count.val + 1 < 2 ^ 64) :
    ∃ e' : EnumRange, e'.iter.start.val = e.iter.start.val + 1 ∧ e'.iter.end = e.iter.end ∧
      e'.count.val = e.count.val + 1 ∧
      core.iter.adapters.enumerate.IteratorEnumerate.next
        (core.iter.traits.iterator.IteratorRange StepUsize) e = ok (some (e.count, e.iter.start), e') := by
  obtain ⟨r', hs', he', hnext⟩ := next_lt_usize e.iter h
  obtain ⟨c, hc', hcv⟩ := usize_add_ok h64 e.count 1#usize (by simpa using hc)
  refine ⟨{ iter := r', count := c }, hs', he', by rw [hcv]; rfl, ?_⟩
  unfold core.iter.adapters.enumerate.IteratorEnumerate.next
  dsimp only
  rw [hnext, bind_ok]
  simp only [uncurry_apply_pair, hc', bind_ok]

theorem second_done (last : Usize) (e : EnumRange) (stop : e.iter.end.val ≤ e.iter.start.val)
    (input : alloc.vec.Vec Usize) (buf : shuffle_list.Buf) (source : B256) (byte_v : U8) :
    shuffle_list.shuffle_list_loop0_loop1.body last e input buf source byte_v = ok (.done (input, buf)) := by
  unfold shuffle_list.shuffle_list_loop0_loop1.body core.iter.adapters.enumerate.IteratorEnumerate.next
  dsimp only
  rw [next_ge_usize e.iter stop, bind_ok]
  simp only [uncurry_apply_pair, bind_ok]

theorem second_loop (h64 : System.Platform.numBits = 64) (seed : B256) (round : U8) (n : Nat)
    (hn : n < 2 ^ 63) (pivot last : Usize) (hp : pivot.val < n) (hlast : last.val = n - 1) (a : List Usize)
    (mirror : Usize) (hm : mirror.val = (pivot.val + n + 1) / 2) :
    ∀ m (e : EnumRange) (input : alloc.vec.Vec Usize) (buf : shuffle_list.Buf) (source : B256) (byte_v : U8),
      mirror.val - e.iter.start.val = m → e.iter.end = mirror → e.iter.start.val ≤ mirror.val →
      e.iter.start.val = pivot.val + 1 + e.count.val → input.val.length = n →
      (∀ x, input.val[x]? =
        a[passed (roundBit (root seed) round.val) (pivot.val + 1) (pivot.val + n) e.iter.start.val x]?) →
      RoundIn seed round buf → Cached (root seed) round.val (last.val - e.count.val) source byte_v →
      ∃ input' buf', shuffle_list.shuffle_list_loop0_loop1 e input buf last source byte_v =
          ok (input', buf') ∧ input'.val.length = n ∧
        (∀ x, input'.val[x]? =
          a[passed (roundBit (root seed) round.val) (pivot.val + 1) (pivot.val + n) mirror.val x]?) ∧
        RoundIn seed round buf' := by
  intro m
  induction m with
  | zero =>
    intro e input buf source byte_v hm0 he hs hc hlen same hbuf cached
    refine ⟨input, buf, ?_, hlen, by rw [show mirror.val = e.iter.start.val by omega]; exact same, hbuf⟩
    unfold shuffle_list.shuffle_list_loop0_loop1
    rw [loop.eq_1]
    dsimp only
    rw [second_done last e (by rw [he]; omega), bind_ok]
  | succ m ih =>
    intro e input buf source byte_v hm0 he hs hc hlen same hbuf cached
    obtain ⟨e', hs', he', hc', hnext⟩ := enum_next_lt h64 e (by rw [he]; omega) (by omega)
    obtain ⟨j, hj, hjv⟩ := uscalar_sub_ok last e.count (by omega)
    rw [← hjv] at cached
    obtain ⟨input', buf', source', byte_v', step, len, moved, hbuf', cached'⟩ :=
      pair_step h64 seed round input e.iter.start j (by omega) (by omega) buf hbuf source byte_v cached e'
    have body : shuffle_list.shuffle_list_loop0_loop1.body last e input buf source byte_v =
        ok (.cont (e', input', buf', source', byte_v')) := by
      unfold shuffle_list.shuffle_list_loop0_loop1.body
      rw [hnext, bind_ok]
      simp only [uncurry_apply_pair]
      rw [hj, bind_ok]
      exact step
    unfold shuffle_list.shuffle_list_loop0_loop1
    rw [loop.eq_1]
    dsimp only
    rw [body, bind_ok]
    refine ih e' input' buf' source' byte_v' (by omega) (by rw [he']; exact he) (by omega) (by omega) (by omega)
      ?_ hbuf' (by rwa [hc', show last.val - (e.count.val + 1) = j.val - 1 by omega])
    intro x
    rw [moved, same, hs', show j.val = pivot.val + n - e.iter.start.val by omega,
      passed_succ _ _ _ _ (by omega) (by omega)]

/-! ## A round -/

/-- What a round does after its swaps: it picks the next round, or stops. -/
def nextRound (rounds : U8) (forwards : Bool) (input : alloc.vec.Vec Usize) (buf : shuffle_list.Buf) (r : U8) :
    Result (ControlFlow (alloc.vec.Vec Usize × shuffle_list.Buf × U8) (alloc.vec.Vec Usize)) :=
  if forwards
  then do
    let r1 ← r + 1#u8
    if r1 = rounds
    then ok (.done input)
    else ok (.cont (input, buf, r1))
  else if r = 0#u8
    then ok (.done input)
    else do
      let r1 ← r - 1#u8
      ok (.cont (input, buf, r1))

/-- The swaps of a round move the entries as `Shuffle.indexRound` moves the positions. -/
theorem round_body (h64 : System.Platform.numBits = 64) (seed : B256) (size : Usize) (pos : 0 < size.val)
    (small : size.val ≤ 2 ^ 24) (rounds : U8) (forwards : Bool) (r : U8) (input : alloc.vec.Vec Usize)
    (hlen : input.val.length = size.val) (buf : shuffle_list.Buf) (hbuf : SeedIn seed buf) :
    ∃ input' buf', shuffle_list.shuffle_list_loop0.body rounds forwards size input buf r =
        nextRound rounds forwards input' buf' r ∧ input'.val.length = size.val ∧
      (∀ x < size.val, input'.val[x]? =
        input.val[Shuffle.indexRound (root seed) size.val r.val x]?) ∧ SeedIn seed buf' := by
  have hone : (1#usize).val = 1 := rfl
  obtain ⟨buf1, h1, hbuf1⟩ := set_round_ok seed buf hbuf r
  obtain ⟨raw, h2, hraw⟩ := raw_pivot_ok seed r buf1 hbuf1
  obtain ⟨p64, h3, hp64⟩ := uscalar_rem_ok raw (UScalar.cast .U64 size) (by rw [cast_u64_val h64]; omega)
  have hpivot : (UScalar.cast .Usize p64).val = Shuffle.pivot (root seed) r.val size.val := by
    rw [cast_usize_val h64, hp64, cast_u64_val h64, hraw, pivot_eq]
  generalize hcast : UScalar.cast .Usize p64 = pivot at hpivot
  have hp : pivot.val < size.val := by rw [hpivot]; exact Nat.mod_lt _ pos
  -- The pairs up to the pivot.
  obtain ⟨i3, h4, h4v⟩ := usize_add_ok h64 pivot 1#usize (by omega)
  obtain ⟨mirror, h5, h5v⟩ := usize_shr_i32 h64 i3 1#i32 1 rfl (by decide)
  obtain ⟨bucket, h6, h6v⟩ := usize_shr_i32 h64 pivot 8#i32 8 rfl (by decide)
  obtain ⟨buf2, h7, hbuf2, h8⟩ := refresh_ok h64 seed r buf1 hbuf1 bucket
  rw [h6v] at h8
  obtain ⟨i6, h9, h10⟩ := read_byte h64 (root seed) r.val pivot
  obtain ⟨input1, buf3, h11, len1, same1, hbuf3⟩ := first_loop h64 seed r size.val pivot hp input.val mirror
    (by rw [h5v, h4v]; rfl) _ { start := 0#usize, «end» := mirror } input buf2 _ _ rfl rfl (Nat.zero_le _) hlen
    (fun x => by rw [show (0#usize).val = 0 from rfl, passed_empty_low]) hbuf2 (Cached.here _ _ pivot.val)
  -- The pairs above the pivot.
  obtain ⟨i7, h12, h12v⟩ := usize_add_ok h64 pivot size (by omega)
  obtain ⟨i8, h13, h13v⟩ := usize_add_ok h64 i7 1#usize (by omega)
  obtain ⟨mirror1, h14, h14v⟩ := usize_shr_i32 h64 i8 1#i32 1 rfl (by decide)
  obtain ⟨last, h15, h15v⟩ := uscalar_sub_ok size 1#usize (by omega)
  obtain ⟨bucket1, h16, h16v⟩ := usize_shr_i32 h64 last 8#i32 8 rfl (by decide)
  obtain ⟨buf4, h17, hbuf4, h18⟩ := refresh_ok h64 seed r buf3 hbuf3 bucket1
  rw [h16v] at h18
  obtain ⟨i11, h19, h20⟩ := read_byte h64 (root seed) r.val last
  obtain ⟨input2, buf5, h21, len2, same2, hbuf5⟩ := second_loop h64 seed r size.val (by omega) pivot last hp
    h15v input1.val mirror1 (by rw [h14v, h13v, h12v]; rfl) _
    { iter := { start := i3, «end» := mirror1 }, count := 0#usize } input1 buf4 _ _ rfl rfl
    (by dsimp only; omega) (by dsimp only; rw [h4v]; rfl) len1
    (fun x => by dsimp only; rw [h4v, hone, passed_empty_high]) hbuf4 (Cached.here _ _ last.val)
  refine ⟨input2, buf5, ?_, len2, fun x hx => ?_, hbuf5.seedIn⟩
  · unfold shuffle_list.shuffle_list_loop0.body
    simp only [Nat.reducePow] at h8 h18
    simp only [h1, h2, lift, bind_ok, h3, hcast, h4, h5, h6, h7, h8, h9, h10, h11, uncurry_apply_pair, h12,
      h13, h14, h15, h16, h17, h18, h19, h20, core.iter.traits.iterator.Iterator.enumerate.trait_default,
      core.iter.traits.iterator.Iterator.enumerate.default, h21]
    rfl
  · rw [same2, same1, show mirror.val = (pivot.val + 1) / 2 by rw [h5v, h4v]; rfl,
      show mirror1.val = (pivot.val + size.val + 1) / 2 by rw [h14v, h13v, h12v]; rfl,
      round_passes size.val pivot.val _ hp x hx, hpivot]
    rfl

/-! ## Every round -/

/-- The rounds in `done`, the last one first, on a position. -/
abbrev positionAfter (seed : Root) (n : Nat) (done : List Nat) (x : Nat) : Nat :=
  done.foldl (fun x r => Shuffle.indexRound seed n r x) x

/-- From round `r` down to round 0. -/
theorem backward_loop (h64 : System.Platform.numBits = 64) (seed : B256) (size : Usize) (pos : 0 < size.val)
    (small : size.val ≤ 2 ^ 24) (rounds : U8) (a : List Usize) :
    ∀ (m : Nat) (r : U8) (input : alloc.vec.Vec Usize) (buf : shuffle_list.Buf), r.val = m → m < rounds.val →
      input.val.length = size.val →
      (∀ x < size.val, input.val[x]? =
        a[positionAfter (root seed) size.val (List.range' (m + 1) (rounds.val - (m + 1))) x]?) →
      SeedIn seed buf →
      ∃ out, shuffle_list.shuffle_list_loop0 input rounds false size buf r = ok out ∧
        out.val.length = size.val ∧
        ∀ x < size.val, out.val[x]? = a[positionAfter (root seed) size.val (List.range' 0 rounds.val) x]? := by
  intro m
  induction m with
  | zero =>
    intro r input buf hr hm hlen same hbuf
    obtain ⟨input', buf', body, len, moved, -⟩ := round_body h64 seed size pos small rounds false r input hlen buf hbuf
    refine ⟨input', ?_, len, fun x hx => ?_⟩
    · unfold shuffle_list.shuffle_list_loop0
      rw [loop.eq_1]
      dsimp only
      rw [body, nextRound, ite_eq_right (by simp), ite_eq_left (UScalar.eq_of_val_eq (by rw [hr]; rfl)), bind_ok]
    · rw [moved x hx, same _ (Shuffle.indexRound_lt hx), hr,
        show rounds.val = rounds.val - (0 + 1) + 1 by omega, List.range'_succ]
      rfl
  | succ m ih =>
    intro r input buf hr hm hlen same hbuf
    obtain ⟨input', buf', body, len, moved, hbuf'⟩ :=
      round_body h64 seed size pos small rounds false r input hlen buf hbuf
    obtain ⟨r1, sub, hr1⟩ := uscalar_sub_ok r 1#u8 (by rw [hr]; simp)
    have hr1' : r1.val = m := by rw [hr1, hr]; rfl
    obtain ⟨out, run, hout⟩ := ih r1 input' buf' hr1' (by omega) len (fun x hx => by
      rw [moved x hx, same _ (Shuffle.indexRound_lt hx), hr,
        show rounds.val - (m + 1) = rounds.val - (m + 1 + 1) + 1 by omega, List.range'_succ]
      rfl) hbuf'
    refine ⟨out, ?_, hout⟩
    unfold shuffle_list.shuffle_list_loop0
    rw [loop.eq_1]
    dsimp only
    rw [body, nextRound, ite_eq_right (by simp), ite_eq_right (fun e => by rw [e] at hr; simp at hr), sub,
      bind_ok, bind_ok]
    exact run

/-- From round `r` up to the last round. -/
theorem forward_loop (h64 : System.Platform.numBits = 64) (seed : B256) (size : Usize) (pos : 0 < size.val)
    (small : size.val ≤ 2 ^ 24) (rounds : U8) (a : List Usize) :
    ∀ (m : Nat) (r : U8) (input : alloc.vec.Vec Usize) (buf : shuffle_list.Buf), r.val + m + 1 = rounds.val →
      input.val.length = size.val →
      (∀ x < size.val, input.val[x]? =
        a[positionAfter (root seed) size.val (List.range r.val).reverse x]?) →
      SeedIn seed buf →
      ∃ out, shuffle_list.shuffle_list_loop0 input rounds true size buf r = ok out ∧
        out.val.length = size.val ∧
        ∀ x < size.val, out.val[x]? =
          a[positionAfter (root seed) size.val (List.range rounds.val).reverse x]? := by
  intro m
  induction m with
  | zero =>
    intro r input buf hr hlen same hbuf
    obtain ⟨input', buf', body, len, moved, -⟩ := round_body h64 seed size pos small rounds true r input hlen buf hbuf
    obtain ⟨r1, add, hr1⟩ := spec_imp_exists (UScalar.add_spec (x := r) (y := 1#u8) (by scalar_tac))
    have last : r1 = rounds := UScalar.eq_of_val_eq (by rw [hr1, ← hr]; rfl)
    refine ⟨input', ?_, len, fun x hx => ?_⟩
    · unfold shuffle_list.shuffle_list_loop0
      rw [loop.eq_1]
      dsimp only
      rw [body, nextRound, ite_eq_left rfl, add, bind_ok, ite_eq_left last, bind_ok]
    · rw [moved x hx, same _ (Shuffle.indexRound_lt hx), ← hr, List.range_succ, List.reverse_append]
      rfl
  | succ m ih =>
    intro r input buf hr hlen same hbuf
    obtain ⟨input', buf', body, len, moved, hbuf'⟩ :=
      round_body h64 seed size pos small rounds true r input hlen buf hbuf
    obtain ⟨r1, add, hr1⟩ := spec_imp_exists (UScalar.add_spec (x := r) (y := 1#u8) (by scalar_tac))
    have hr1' : r1.val = r.val + 1 := hr1
    obtain ⟨out, run, hout⟩ := ih r1 input' buf' (by omega) len (fun x hx => by
      rw [moved x hx, same _ (Shuffle.indexRound_lt hx), hr1', List.range_succ, List.reverse_append]
      rfl) hbuf'
    refine ⟨out, ?_, hout⟩
    unfold shuffle_list.shuffle_list_loop0
    rw [loop.eq_1]
    dsimp only
    rw [body, nextRound, ite_eq_left rfl, add, bind_ok, ite_eq_right (fun e => by rw [e] at hr1'; omega), bind_ok]
    exact run

end LeanLh.Refines.ListShuffle
