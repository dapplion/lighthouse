//! The conditions of the theorem on the state before a block, and a step that makes a changed state fulfil them.
//!
//! Each check has the name that the condition has in Lean (`ChainSpecState` and `SlotsNeeds` in `Refines/Final/Defs.lean`).
//! A difference between Lighthouse and EthLib on a state with all of them contradicts the theorem.
//! `Supplies` speaks of each epoch end before the block. It is checked here with the values of the first state only.
use std::collections::{HashMap, HashSet};
use types::*;

type E = MainnetEthSpec;
const ETH: u64 = 1_000_000_000;
const FAR: u64 = u64::MAX;

macro_rules! live {
    ($state:expr, $s:ident => $e:expr, $other:expr) => {
        match $state {
            BeaconState::Fulu($s) => $e,
            BeaconState::Gloas($s) => $e,
            BeaconState::Base(_)
            | BeaconState::Altair(_)
            | BeaconState::Bellatrix(_)
            | BeaconState::Capella(_)
            | BeaconState::Deneb(_)
            | BeaconState::Electra(_)
            | BeaconState::Heze(_)
            | BeaconState::Izar(_) => $other,
        }
    };
}
pub(crate) use live;

fn cap(validator: &Validator) -> u64 {
    match validator.withdrawal_credentials[0] == 2 {
        true => 2048 * ETH,
        false => 32 * ETH,
    }
}

/// The position of the payment of the latest block, if that payment is still in the window.
fn parent_position(slot: Slot, header: Slot) -> Option<usize> {
    let (now, then) = (slot.as_u64() / 32, header.as_u64() / 32);
    let index = header.as_usize() % 32;
    if then == now {
        Some(32 + index)
    } else if then + 1 == now {
        Some(index)
    } else {
        None
    }
}

/// What each builder is owed by the payments and withdrawals that wait.
fn debts(state: &BeaconStateGloas<E>) -> HashMap<u64, u64> {
    let mut debts: HashMap<u64, u64> = HashMap::new();
    let waiting = state
        .builder_pending_payments
        .iter()
        .map(|p| &p.withdrawal)
        .chain(state.builder_pending_withdrawals.iter());
    for withdrawal in waiting {
        let debt = debts.entry(withdrawal.builder_index).or_default();
        *debt = debt.saturating_add(withdrawal.amount);
    }
    let bid = &state.latest_execution_payload_bid;
    let open = match parent_position(state.slot, state.latest_block_header.slot) {
        None => true,
        Some(position) => state
            .builder_pending_payments
            .get(position)
            .is_none_or(|p| p.withdrawal.amount == 0),
    };
    if open && bid.builder_index != FAR {
        let debt = debts.entry(bid.builder_index).or_default();
        *debt = debt.saturating_add(bid.value);
    }
    debts
}

/// The least balance that `BalanceFloor` allows for a validator.
fn least_balance(state: &BeaconState<E>) -> impl Fn(&Validator) -> u64 + use<> {
    let now = state.current_epoch();
    let active = state
        .validators()
        .iter()
        .filter(|v| v.is_active_at(now))
        .map(|v| v.effective_balance)
        .fold(0u64, u64::saturating_add)
        .max(ETH);
    // What a validator with all the seats of the sync committee pays for one block.
    let seats = 512 * (64 * ETH / active.isqrt() * (active / ETH) * 2 / 64 / 32 / 512);
    let header = state.latest_block_header().slot.as_u64();
    let blocks = (header + 1).saturating_sub(32 * now.as_u64());
    move |v| {
        if v.withdrawable_epoch <= now {
            return 0;
        }
        let slashed = if v.slashed {
            v.effective_balance / 4096
        } else {
            0
        };
        v.effective_balance
            .min(32 * ETH)
            .saturating_sub(ETH / 4 + slashed + blocks * seats)
    }
}

/// The first epoch in which a validator with this exit can withdraw in full.
fn first_withdrawable(exit: Epoch, spec: &ChainSpec) -> Epoch {
    if exit == spec.far_future_epoch {
        exit
    } else {
        exit + spec.min_validator_withdrawability_delay
    }
}

/// The names of the conditions that this state does not have.
pub fn broken(state: &BeaconState<E>, spec: &ChainSpec) -> Vec<&'static str> {
    let mut broken = vec![];
    let mut check = |name: &'static str, good: bool| {
        if !good {
            broken.push(name);
        }
    };
    let (now, before) = (state.current_epoch(), state.previous_epoch());
    let epoch = |e: Option<Epoch>| e.map_or(FAR, |e| e.as_u64());
    let (electra, fulu, gloas) = (
        epoch(spec.electra_fork_epoch),
        epoch(spec.fulu_fork_epoch),
        epoch(spec.gloas_fork_epoch),
    );
    check("ConfigReady.electra", electra < fulu);
    check("ConfigReady.apart", fulu < gloas);
    check("started", fulu <= now.as_u64());
    let least = least_balance(state);
    live!(state, s => {
        let count = s.validators.len();
        let all = || s.validators.iter();
        check("PreviousActive", all().any(|v| v.is_active_at(before)));
        check("Shaped", [s.balances.len(), s.inactivity_scores.len(), s.previous_epoch_participation.len(), s.current_epoch_participation.len()]
            .iter().all(|n| *n == count));
        check("Shaped.keys", all().map(|v| v.pubkey).collect::<HashSet<_>>().len() == count);
        check("ExitsOrdered", all().all(|v| v.exit_epoch <= v.withdrawable_epoch));
        let (finalized, previous, current) = (s.finalized_checkpoint.epoch, s.previous_justified_checkpoint.epoch, s.current_justified_checkpoint.epoch);
        check("CheckpointsOrdered", finalized <= previous && previous <= current);
        check("JustifiedSettled", current <= before);
        check("EffectiveBalancesAligned", all().all(|v| v.effective_balance % ETH == 0));
        check("EffectiveBalancesCapped", all().all(|v| v.effective_balance <= cap(v)));
        check("SweepStartInside", s.next_withdrawal_validator_index == 0 || (s.next_withdrawal_validator_index as usize) < count);
        let partials = || s.pending_partial_withdrawals.iter().map(|p| s.validators.get(p.validator_index as usize));
        check("PartialWithdrawalsInside", partials().all(|v| v.is_some()));
        check("PartialsCompound", partials().flatten().all(|v| v.withdrawal_credentials[0] == 2));
        check("PendingFits", s.pending_partial_withdrawals.iter().try_fold(32 * ETH, |sum, p| sum.checked_add(p.amount)).is_some());
        let active_at = |k: usize, i: u64| s.validators.get(i as usize).is_some_and(|v| v.is_active_at(now + (k / 32) as u64));
        check("LookaheadActive", s.proposer_lookahead.iter().enumerate().all(|(k, i)| active_at(k, *i)));
        check("header", s.latest_block_header.slot <= s.slot);
        let votes = s.eth1_data_votes.len() + (s.latest_block_header.slot < s.slot) as usize;
        check("VotesFit", votes <= s.slot.as_usize() % 2048 + 1);
        check("WithdrawalsCounted", s.next_withdrawal_index <= 16 * s.latest_block_header.slot.as_u64());
        let flagged = |list: Vec<ParticipationFlags>, epoch: Epoch| all().zip(list).all(|(v, f)| f == ParticipationFlags::default() || v.is_active_at(epoch));
        check("FlagsActive.current", flagged(s.current_epoch_participation.iter().copied().collect(), now));
        check("FlagsActive.previous", flagged(s.previous_epoch_participation.iter().copied().collect(), before));
        check("SlashedWereActive", all().all(|v| !v.slashed || v.activation_epoch <= now));
        check("DepositsEnded", s.deposit_requests_start_index <= s.eth1_deposit_index);
        check("VersionsKept.since", s.fork.epoch <= now);
        check("BalanceFloor.exits", all().all(|v| first_withdrawable(v.exit_epoch, spec) <= v.withdrawable_epoch));
        check("BalanceFloor.floor", all().zip(s.balances.iter()).all(|(v, b)| least(v) <= *b));
        check("summed", all().try_fold(0u64, |sum, v| sum.checked_add(v.effective_balance)).is_some_and(|x| x <= 140_000_000 * ETH));
        check("slashed", s.slashings.iter().try_fold(0u64, |sum, x| sum.checked_add(*x)).is_some_and(|x| x.checked_mul(3).is_some()));
        check("scored", s.inactivity_scores.iter().all(|x| *x < 1 << 23));
        check("supplied", s.balances.iter().chain(s.pending_deposits.iter().map(|d| &d.amount)).try_fold(0u64, |sum, x| sum.checked_add(*x)).is_some_and(|x| x < 1 << 61));
    }, check("NotFuluOrGloas", false));
    let versions = |fork: &Fork, previous, current, since| {
        fork.previous_version == previous
            && fork.current_version == current
            && fork.epoch.as_u64() == since
    };
    if let BeaconState::Fulu(s) = state {
        check("ForkTracks", now.as_u64() < gloas);
        check(
            "VersionsKept",
            versions(
                &s.fork,
                spec.electra_fork_version,
                spec.fulu_fork_version,
                fulu,
            ),
        );
    }
    if let BeaconState::Gloas(s) = state {
        check("ForkTracks", gloas <= now.as_u64());
        check("BitsShaped", s.payload_expected_withdrawals.len() <= 16);
        check(
            "VersionsKept",
            versions(
                &s.fork,
                spec.fulu_fork_version,
                spec.gloas_fork_version,
                gloas,
            ),
        );
        let bid = &s.latest_execution_payload_bid;
        check("BidAtHeader", bid.slot == s.latest_block_header.slot);
        check(
            "QueuedPositive",
            s.builder_pending_withdrawals.iter().all(|w| w.amount > 0),
        );
        let queue = 32 * now.as_usize() + s.latest_block_header.slot.as_usize();
        check(
            "BuilderQueueBound",
            s.builder_pending_withdrawals.len() <= queue,
        );
        let start = s.next_withdrawal_builder_index as usize;
        check(
            "BuilderSweepStartInside",
            start == 0 || start < s.builders.len(),
        );
        check(
            "EnvelopeOk",
            s.payload_expected_withdrawals.len() <= 16 && bid.blob_kzg_commitments.len() <= 4096,
        );
        check(
            "WindowOk",
            s.ptc_window
                .iter()
                .all(|c| c.iter().all(|i| (*i as usize) < s.validators.len())),
        );
        let debts = debts(s);
        check(
            "BuilderDebtCovered",
            debts
                .iter()
                .all(|(i, debt)| match s.builders.get(*i as usize) {
                    Some(builder) => *debt <= builder.balance,
                    None => *debt == 0,
                }),
        );
        let left = |i: u64| {
            s.builders
                .get(i as usize)
                .is_some_and(|b| b.withdrawable_epoch.as_u64() != FAR)
        };
        check(
            "BuilderDebtCovered.exitedClear",
            debts.iter().all(|(i, debt)| *debt == 0 || !left(*i)),
        );
        let parent = parent_position(s.slot, s.latest_block_header.slot);
        let empty = BuilderPendingPayment::default();
        check(
            "BuilderDebtCovered.laterEmpty",
            s.builder_pending_payments
                .iter()
                .enumerate()
                .all(|(k, p)| parent.is_some_and(|parent| k <= parent) || *p == empty),
        );
        let fresh = |p: &BuilderPendingPayment| {
            p.weight == 0
                && (p.withdrawal.amount == 0
                    || (p.withdrawal.amount == bid.value
                        && p.withdrawal.builder_index == bid.builder_index
                        && p.withdrawal.fee_recipient == bid.fee_recipient))
        };
        check(
            "BuilderDebtCovered.parentFresh",
            parent
                .and_then(|k| s.builder_pending_payments.get(k))
                .is_none_or(fresh),
        );
        check(
            "WeightedPaymentsFunded",
            s.builder_pending_payments
                .iter()
                .all(|p| p.weight == 0 || p.withdrawal.amount > 0),
        );
        check(
            "GenesisFirstHalfEmpty",
            now != 0
                || s.builder_pending_payments
                    .iter()
                    .take(32)
                    .all(|p| *p == empty),
        );
    }
    broken
}

/// Repair what the random changes broke, so that the state has the conditions above.
pub fn tidy(state: &mut BeaconState<E>, spec: &ChainSpec) {
    let (now, before) = (state.current_epoch(), state.previous_epoch());
    let least_balance = least_balance(state);
    live!(state, s => {
        for i in 0..s.validators.len() {
            let Some(v) = s.validators.get(i).cloned() else { continue };
            let mut new = v.clone();
            new.withdrawable_epoch = v.withdrawable_epoch.max(first_withdrawable(v.exit_epoch, spec));
            new.slashed = v.slashed && v.activation_epoch <= now;
            if s.pending_partial_withdrawals.iter().any(|p| p.validator_index as usize == i) {
                new.withdrawal_credentials.0[0] = 2;
            }
            new.effective_balance = v.effective_balance.min(cap(&new));
            let least = least_balance(&new);
            if s.balances.get(i).is_some_and(|b| *b < least) {
                s.balances.get_mut(i).into_iter().for_each(|b| *b = least);
            }
            if !new.is_active_at(before) && s.previous_epoch_participation.get(i).is_some_and(|f| *f != ParticipationFlags::default()) {
                s.previous_epoch_participation.get_mut(i).into_iter().for_each(|f| *f = ParticipationFlags::default());
            }
            if !new.is_active_at(now) && s.current_epoch_participation.get(i).is_some_and(|f| *f != ParticipationFlags::default()) {
                s.current_epoch_participation.get_mut(i).into_iter().for_each(|f| *f = ParticipationFlags::default());
            }
            if new != v {
                s.validators.get_mut(i).into_iter().for_each(|v| *v = new.clone());
            }
        }
        s.current_justified_checkpoint.epoch = s.current_justified_checkpoint.epoch.min(before);
        s.previous_justified_checkpoint.epoch = s.previous_justified_checkpoint.epoch.min(s.current_justified_checkpoint.epoch);
        s.finalized_checkpoint.epoch = s.finalized_checkpoint.epoch.min(s.previous_justified_checkpoint.epoch);
        for k in 0..s.proposer_lookahead.len() {
            let epoch = now + (k / 32) as u64;
            let active = |i: usize| s.validators.get(i).is_some_and(|v| v.is_active_at(epoch));
            let Some(i) = s.proposer_lookahead.get(k).copied() else { continue };
            let count = s.validators.len();
            if !active(i as usize) && let Some(new) = (0..count).map(|d| (i as usize + d) % count).find(|i| active(*i)) {
                s.proposer_lookahead.get_mut(k).into_iter().for_each(|x| *x = new as u64);
            }
        }
        let room = s.slot.as_usize() % 2048 + 1 - (s.latest_block_header.slot < s.slot) as usize;
        if s.eth1_data_votes.len() > room {
            let votes = s.eth1_data_votes.iter().take(room).cloned().collect::<Vec<_>>();
            s.eth1_data_votes = milhouse::List::new(votes).expect("shorter than before");
        }
        s.next_withdrawal_index = s.next_withdrawal_index.min(16 * s.latest_block_header.slot.as_u64());
        s.deposit_requests_start_index = s.deposit_requests_start_index.min(s.eth1_deposit_index);
    }, ());
    if let BeaconState::Gloas(s) = state {
        s.latest_execution_payload_bid.slot = s.latest_block_header.slot;
        let empty = BuilderPendingPayment::default();
        let parent = parent_position(s.slot, s.latest_block_header.slot);
        let left = |s: &BeaconStateGloas<E>, i: u64| {
            s.builders
                .get(i as usize)
                .is_none_or(|b| b.withdrawable_epoch.as_u64() != FAR)
        };
        for k in 0..s.builder_pending_payments.len() {
            let Some(payment) = s.builder_pending_payments.get(k).cloned() else {
                continue;
            };
            let kept = parent.is_some_and(|parent| k < parent)
                && !left(s, payment.withdrawal.builder_index)
                && !(now == 0 && k < 32);
            let of_parent = parent == Some(k)
                && payment.weight == 0
                && payment.withdrawal.amount == s.latest_execution_payload_bid.value
                && payment.withdrawal.builder_index == s.latest_execution_payload_bid.builder_index
                && !left(s, payment.withdrawal.builder_index);
            if payment != empty && !kept && !of_parent {
                s.builder_pending_payments
                    .get_mut(k)
                    .into_iter()
                    .for_each(|p| *p = empty.clone());
            }
        }
        let withdrawals = s
            .builder_pending_withdrawals
            .iter()
            .filter(|w| w.amount > 0 && !left(s, w.builder_index))
            .cloned()
            .collect::<Vec<_>>();
        s.builder_pending_withdrawals =
            milhouse::ProgressiveList::try_from_iter(withdrawals).expect("shorter than before");
        if s.latest_execution_payload_bid.value > 0
            && left(s, s.latest_execution_payload_bid.builder_index)
        {
            s.latest_execution_payload_bid.value = 0;
        }
        for (i, debt) in debts(s) {
            if s.builders.get(i as usize).is_some_and(|b| b.balance < debt) {
                s.builders
                    .get_mut(i as usize)
                    .into_iter()
                    .for_each(|b| b.balance = debt + debt % 7);
            }
        }
        if s.next_withdrawal_builder_index as usize >= s.builders.len() {
            s.next_withdrawal_builder_index = 0;
        }
    }
}
