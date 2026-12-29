"""KeysValid and SyncCommitteesOk on a real Fulu state of mainnet."""
import struct, sys
from multiprocessing import Pool
import milagro_bls_binding as bls
from py_arkworks_bls12381 import G1Point
b = open(sys.argv[1], 'rb').read()
at = struct.unpack_from('<I', b, 524552)[0]; end = struct.unpack_from('<I', b, 524556)[0]; n = (end - at) // 121
def valid(key):
    """On the curve, in the subgroup, and not the point at infinity."""
    try:
        return G1Point.from_compressed_bytes(key) != G1Point.identity()
    except ValueError:
        return False
def part(k):
    lo, hi = k
    return sum(not valid(b[at + 121 * i: at + 121 * i + 48]) for i in range(lo, hi))
if __name__ == '__main__':
    for name, o in (('current', 2687381), ('next', 2712005)):
        keys = [b[o + 48 * i: o + 48 * i + 48] for i in range(512)]
        print('sync committee', name, bls._AggregatePKs(keys) == b[o + 512 * 48: o + 513 * 48])
    step = 5000
    with Pool(8) as p:
        bad = sum(p.imap_unordered(part, [(i, min(i + step, n)) for i in range(0, n, step)]))
    print('keys', n, 'not valid', bad)
