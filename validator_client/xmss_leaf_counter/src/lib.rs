//! Allocates XMSS leaves.
//!
//! Each XMSS leaf is a one-time key. If a leaf signs two different messages, anyone can
//! forge signatures with it.
//!
//! The counter tracks the next unreserved leaf and is stored on disk. We reserve leaves in
//! batches: write the new counter to disk first, then allocate the batch's leaves from
//! memory. A crash loses the rest of the batch, but those leaves are never reused.
//!
//! When the batch runs out, call [`reserve_batch`] and write the new counter to disk inside
//! [`commit`], then give the [`Committed`] it returns to [`load_batch`]. On restore or import,
//! call [`raise_counter`] to move the counter past any used leaves, then start from an
//! [`empty_batch`].
//!
//! Written in a subset of Rust that Aeneas supports, except for [`commit`].

#![forbid(unsafe_code)]

use std::cmp::{max, min};

pub type LeafIndex = u32;

/// Number of leaves in a full key.
const LEAVES: u64 = 1 << 32;

/// Leaves `first..limit` this key can use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Window {
    pub first: u64,
    pub limit: u64,
}

/// Reserved leaves `next..end` that haven't been allocated yet.
#[derive(Debug, PartialEq, Eq)]
pub struct Batch {
    next: u64,
    end: u64,
}

impl Batch {
    pub fn remaining(&self) -> u64 {
        self.end - self.next
    }
}

/// The new counter from [`reserve_batch`].
#[derive(Debug, PartialEq, Eq)]
pub struct Reservation(u64);

impl Reservation {
    pub fn counter(&self) -> u64 {
        self.0
    }
}

/// A [`Reservation`] whose counter is on disk. Only [`commit`] makes one, so a batch cannot be
/// loaded before its write:
///
/// ```compile_fail,E0308
/// use xmss_leaf_counter::*;
/// let window = Window { first: 1, limit: 8 };
/// let reservation = reserve_batch(1, 4, &window).unwrap();
/// load_batch(&empty_batch(1), 1, reservation, &window);
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct Committed(Reservation);

/// Runs `transaction`, which writes the counter of every reservation it returns, and returns `Ok`
/// only once its commit has. If it fails, the reservations are gone and their leaves are never
/// allocated. Each reservation comes with what the caller needs to load it.
pub fn commit<T, E>(
    transaction: impl FnOnce() -> Result<Vec<(T, Reservation)>, E>,
) -> Result<Vec<(T, Committed)>, E> {
    let reservations = transaction()?;
    Ok(reservations
        .into_iter()
        .map(|(context, reservation)| (context, Committed(reservation)))
        .collect())
}

/// An empty batch, used on startup.
pub fn empty_batch(counter: u64) -> Batch {
    Batch {
        next: counter,
        end: counter,
    }
}

/// Reserves the next `size` leaves and returns the new counter, or `None` if the key is out
/// of leaves. Stops at `window.limit` or 2^32.
pub fn reserve_batch(counter: u64, size: u64, window: &Window) -> Option<Reservation> {
    let limit = min(window.limit, LEAVES);
    let from = max(counter, window.first);
    if from >= limit {
        return None;
    }
    let room = limit - from;
    if size <= room {
        Some(Reservation(from + size))
    } else {
        Some(Reservation(limit))
    }
}

/// Loads the batch from [`reserve_batch`], once [`commit`] has written it to disk.
pub fn load_batch(batch: &Batch, counter: u64, committed: Committed, window: &Window) -> Batch {
    let next = max(max(batch.next, counter), window.first);
    let end = max(committed.0.0, next);
    Batch { next, end }
}

/// Allocates the next leaf, or `None` if the batch is empty.
pub fn next_leaf(batch: &mut Batch) -> Option<LeafIndex> {
    if batch.next < batch.end && batch.next <= LeafIndex::MAX as u64 {
        let leaf = batch.next as LeafIndex;
        batch.next += 1;
        return Some(leaf);
    }
    None
}

/// Moves the counter up to `floor` on restore or import. `floor` must be past any used leaves.
pub fn raise_counter(counter: u64, floor: u64) -> u64 {
    max(counter, floor)
}

#[cfg(test)]
mod tests;
