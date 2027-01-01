"""Checks the conditions of the theorem (ChainSpecState, SlotsNeeds, EpochSupply) on a real Fulu state of mainnet."""
import struct, sys, math
import numpy as np
b = open(sys.argv[1], 'rb').read()
u64 = lambda o: struct.unpack_from('<Q', b, o)[0]
u32 = lambda o: struct.unpack_from('<I', b, o)[0]
off = {n: u32(o) for n, o in dict(historical_roots=524464, eth1_votes=524540, validators=524552, balances=524556, prev=2687248,
    cur=2687252, scores=2687377, header=2736629, summaries=2736649, deposits=2736701, partials=2736705, consolidations=2736709).items()}
order = sorted(off, key=off.get); ends = {n: (off[order[i+1]] if i + 1 < len(order) else len(b)) for i, n in enumerate(order)}
assert off['historical_roots'] == 2737225, off
sect = lambda n: b[off[n]:ends[n]]
V = np.dtype([('key', 'V48'), ('wc', 'V32'), ('eb', '<u8'), ('sl', 'u1'), ('elig', '<u8'), ('act', '<u8'), ('exit', '<u8'), ('wd', '<u8')])
assert V.itemsize == 121
v = np.frombuffer(sect('validators'), V); bal = np.frombuffer(sect('balances'), '<u8'); n = len(v)
prev = np.frombuffer(sect('prev'), 'u1'); cur = np.frombuffer(sect('cur'), 'u1'); scores = np.frombuffer(sect('scores'), '<u8')
slot = u64(40); epoch = slot // 32; pe = max(epoch - 1, 0); hslot = u64(64)
fail = 0
def check(name, good, note=''):
    global fail
    fail += not good
    print(('ok   ' if good else 'FAIL ') + name + (f'  ({note})' if note != '' else ''))
active = lambda e: (v['act'] <= e) & (e < v['exit'])
eb = int(v['eb'].sum(dtype=np.uint64)); wc0 = np.frombuffer(v['wc'].tobytes(), 'u1').reshape(n, 32)[:, 0]
print(f'slot {slot}, epoch {epoch}, {n} validators, {int(active(epoch).sum())} active')
FULU, GLOAS = 411392, 505600
check('started', epoch >= FULU)
check('PreviousActive', bool(active(pe).any()))
check('Shaped: one balance, flag and score each', len(bal) == len(prev) == len(cur) == len(scores) == n)
check('no key twice', len(np.unique(v['key'])) == n)
check('ExitsOrdered', bool((v['exit'] <= v['wd']).all()))
pj, cj, fin = u64(2687257), u64(2687297), u64(2687337)
check('CheckpointsOrdered', fin <= pj <= cj, (fin, pj, cj)); check('JustifiedSettled', cj <= pe)
check('EffectiveBalancesAligned', bool((v['eb'] % 10**9 == 0).all()))
check('SweepStartInside', u64(2736641) < n)
D = np.dtype([('key', 'V48'), ('wc', 'V32'), ('amount', '<u8'), ('sig', 'V96'), ('slot', '<u8')]); dep = np.frombuffer(sect('deposits'), D)
W = np.dtype([('i', '<u8'), ('amount', '<u8'), ('wd', '<u8')]); pw = np.frombuffer(sect('partials'), W)
C = np.dtype([('s', '<u8'), ('t', '<u8')]); pc = np.frombuffer(sect('consolidations'), C)
check('PartialWithdrawalsInside', bool((pw['i'] < n).all()), len(pw)); check('ConsolidationsInside', bool((pc['s'] < n).all() and (pc['t'] < n).all()), len(pc))
check('EffectiveFits', 3 * eb < 2**64, eb); check('QueuesFit', len(pw) <= 2**27 and len(pc) <= 2**18)
look = struct.unpack_from('<64Q', b, 2736713)
check('LookaheadActive', all(bool(active(epoch + k // 32)[p]) for k, p in enumerate(look)))
check('header not after the slot', hslot <= slot, (hslot, slot))
sums = {}
for i, a in zip(pw['i'].tolist(), pw['amount'].tolist()): sums[i] = sums.get(i, 0) + a
check('PendingFits', max(sums.values(), default=0) + 32 * 10**9 < 2**64)
votes = len(sect('eth1_votes')) // 72
check('VotesFit', votes + (hslot < slot) <= slot % 2048 + 1, votes)
check('WithdrawalsCounted', u64(2736633) <= 16 * hslot, u64(2736633))
check('ForkTracks: before Gloas', slot // 32 < GLOAS)
check('FlagsActive', bool((active(pe) | (prev == 0)).all() and (active(epoch) | (cur == 0)).all()))
check('VersionsKept', b[48:56].hex() == '0500000006000000' and u64(56) == FULU, b[48:56].hex())
cap = np.where(wc0 == 2, 2048 * 10**9, 32 * 10**9)
check('EffectiveBalancesCapped', bool((v['eb'] <= cap).all()))
check('PartialsCompound', bool((wc0[pw['i']] == 2).all()))
check('SlashedWereActive', bool(((v['sl'] == 0) | (v['act'] <= epoch)).all()), int(v['sl'].sum()))
check('ActivatedWereQueued', bool(((v['act'] == 2**64 - 1) | (v['elig'] != 2**64 - 1)).all()))
# BalanceFloor: `delay` is MIN_VALIDATOR_WITHDRAWABILITY_DELAY, `seats` what all 512 seats of a sync committee pay for one block.
total = max(10**9, int(v['eb'][active(epoch)].sum(dtype=np.uint64))); per = 10**9 * 64 // math.isqrt(total)
seats = 512 * (per * (total // 10**9) * 2 // 64 // 32 // 512); blocks = max(0, hslot + 1 - epoch * 32); delay, far = 256, 2**64 - 1
leaves = v['exit'] != far
check('BalanceFloor: exits', bool((v['wd'][leaves] >= v['exit'][leaves] + np.uint64(delay)).all()), int(leaves.sum()))
room = bal + np.uint64(25 * 10**7 + blocks * seats) + np.where(v['sl'] == 1, v['eb'] // 4096, 0).astype(np.uint64)
low = np.nonzero((np.minimum(v['eb'], 32 * 10**9) > room) & (epoch < v['wd']))[0]
check('BalanceFloor: floor', len(low) == 0, f'{len(low)} below, first {low[:5].tolist()}')
check('DepositsEnded', u64(2736653) <= u64(524544), (u64(2736653), u64(524544)))
check('few: registryLoad <= 2^24', n + len(dep) <= 2**24, n + len(dep))
# EpochSupply at the end of this epoch, on the values of today
check('slashed', 3 * sum(struct.unpack_from('<8192Q', b, 2621712)) < 2**64)
check('history', len(sect('summaries')) // 64 < 2**24)
check('summed <= 140 million ETH', eb <= 140 * 10**15, eb); check('balances <= 2^57', int(bal.max()) <= 2**57)
check('scored', int(scores.max()) + 4 <= 2**23, int(scores.max()))
bs, ds = int(bal.sum(dtype=np.uint64)), int(dep['amount'].sum(dtype=np.uint64))
# issuanceBound of Spec/Issuance.lean: what the rewards add at most, for any participation.
issued = max(1, eb // 10**9)**2 * per // (total // 10**9)
check('supplied', bs + eb + 2 * ds + issued < 2**62, f'{bs + eb + 2 * ds} and at most {issued} of rewards')
gt = u64(0); check('time', 1000 * gt + (slot + 1) * 12000 < 2**64)
print('failed', fail)
