#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see COPYING.
"""GF(2^64) known-answer generator A, written from contract v5.27 §§2, 4.1, 4.2 and 4.4 only.

Algorithms, chosen to differ from generator B (gen_gf64_b.c) and from the core:
- multiply: full 127-bit carry-less product, then reduction from the top bit down;
- inverse: Fermat, x^(2^64-2) by square and multiply;
- trace: the sum of x^(2^i) for i in 0..63;
- solve: Gaussian elimination over GF(2) on the linear map u -> u^2+u;
- schedule: the next index from an integer square root, then exact adjustment;
- peel: repeated ascending scans, singles before pairs within a scan.

Prints the canonical vector lines on stdout. With --header, prints the C++ header instead.
Input rules are in gf64_inputs.txt.
"""
import sys

MASK = (1 << 64) - 1
POLY = (1 << 64) | 0x1B
GOLDEN = 0x9E3779B97F4A7C15
SEED = 0x6766363476656374
THETA = 1 << 61


def clmul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a <<= 1
        b >>= 1
    return r


def reduce(p):
    for bit in range(126, 63, -1):
        if p >> bit & 1:
            p ^= POLY << (bit - 64)
    return p


def mul(a, b):
    return reduce(clmul(a, b))


def power(x, e):
    r = 1
    while e:
        if e & 1:
            r = mul(r, x)
        x = mul(x, x)
        e >>= 1
    return r


def inv(x):
    return None if x == 0 else power(x, (1 << 64) - 2)


def trace(x):
    t, y = 0, x
    for _ in range(64):
        t ^= y
        y = mul(y, y)
    assert t in (0, 1)
    return t


def solve(d):
    """Least root u of u^2+u=d, or None. Elimination on the 64x64 matrix of u -> u^2+u."""
    cols = [mul(1 << j, 1 << j) ^ (1 << j) for j in range(64)]
    # rows[i]: bit j is bit i of cols[j]; augmented with bit 64 = bit i of d.
    rows = []
    for i in range(64):
        r = 0
        for j in range(64):
            r |= (cols[j] >> i & 1) << j
        rows.append(r | (d >> i & 1) << 64)
    pivots = []
    rank = 0
    for col in range(64):
        sel = next((k for k in range(rank, 64) if rows[k] >> col & 1), None)
        if sel is None:
            continue
        rows[rank], rows[sel] = rows[sel], rows[rank]
        for k in range(64):
            if k != rank and rows[k] >> col & 1:
                rows[k] ^= rows[rank]
        pivots.append(col)
        rank += 1
    for k in range(rank, 64):
        if rows[k] >> 64 & 1:
            return None
    u = 0
    for k, col in enumerate(pivots):
        if rows[k] >> 64 & 1:
            u |= 1 << col
    assert mul(u, u) ^ u == d
    return min(u, u ^ 1)


class Rng:
    def __init__(self, state):
        self.state = state

    def next(self):
        self.state = (self.state + GOLDEN) & MASK
        z = self.state
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & MASK
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & MASK
        return z ^ (z >> 31)

    def nonzero(self):
        while True:
            v = self.next()
            if v:
                return v


def isqrt(n):
    if n == 0:
        return 0
    x = 1 << ((n.bit_length() + 1) // 2)
    while True:
        y = (x + n // x) // 2
        if y >= x:
            return x
        x = y


def schedule(x, limit):
    """Included indices of x below limit."""
    out = [0]
    rng = Rng(x)
    i = 0
    while True:
        s = (1 << 32) - (rng.next() & 0xFFFFFFFF)
        target = (1 << 32) * (i + 1) * (i + 2)
        need = -(-target // s)  # (j+1)(j+2) >= need
        t = max((isqrt(4 * need + 1) - 3) // 2, 0)  # j estimate
        while (t + 1) * (t + 2) < need:
            t += 1
        while t > 0 and t * (t + 1) >= need:
            t -= 1
        j = max(t, i + 1)
        if j >= limit:
            return out
        out.append(j)
        i = j


def includes(x, idx):
    return idx in schedule(x, idx + 1)


def cube(x):
    return mul(mul(x, x), x)


def fifth(x):
    x2 = mul(x, x)
    return mul(mul(x2, x2), x)


def add(cell, x, sign):
    c, s1, s3, s5 = cell
    return (c + sign, s1 ^ x, s3 ^ cube(x), s5 ^ fifth(x))


def decode(cell, idx, ref):
    """§4.1. Returns ('zero',), ('one', (x, sign)), ('two', (x1, s1), (x2, s2)) or ('undecodable',)."""
    c, s1, s3, s5 = cell
    if c == 0 and s1 == 0 and s3 == 0 and s5 == 0:
        return ('zero',)
    if abs(c) == 1 and s1 != 0 and s3 == cube(s1) and s5 == fifth(s1) and includes(s1, idx):
        if c == (-1 if s1 in ref else 1):
            return ('one', (s1, c))
    if c in (-2, 0, 2) and s1 != 0:
        dd = 1 ^ mul(s3, inv(cube(s1)))
        u = solve(dd)
        if u is not None:
            x1 = mul(s1, u)
            x2 = x1 ^ s1
            if x1 != x2 and x1 and x2 and s5 == fifth(x1) ^ fifth(x2) and includes(x1, idx) and includes(x2, idx):
                g1 = -1 if x1 in ref else 1
                g2 = -1 if x2 in ref else 1
                if g1 + g2 == c:
                    a, b = sorted([(x1, g1), (x2, g2)])
                    return ('two', a, b)
    return ('undecodable',)


def solve_pair(s1, s3):
    if s1 == 0:
        return None
    u = solve(1 ^ mul(s3, inv(cube(s1))))
    if u is None:
        return None
    x1 = mul(s1, u)
    x2 = x1 ^ s1
    if x1 == x2 or not x1 or not x2:
        return None
    return tuple(sorted((x1, x2)))


EDGE = [0, 1, 2, 0x1B, 1 << 58, 1 << 61, 1 << 63, MASK, 0x8000000000000001]
CASES = [(1, 1, 0), (1, 4, 3), (2, 1, 0), (2, 8, 4), (3, 8, 5), (5, 16, 6), (8, 32, 8), (12, 48, 10),
         (20, 96, 12), (8, 8, 8), (12, 12, 4), (3, 1, 2), (30, 24, 6), (6, 6, 0)]


def h(v):
    return '%016x' % v


def sgn(s):
    return '+' if s > 0 else '-'


def fmt_decode(r):
    if r[0] in ('zero', 'undecodable'):
        return r[0]
    return r[0] + ' ' + ' '.join(h(x) + sgn(s) for x, s in r[1:])


def peel(ref, cells):
    """Ascending scans, singles first. Returns (done, sorted signed items)."""
    ref = set(ref)
    cells = dict(cells)
    m = len(cells)
    found = []

    def remove(x, sign):
        for idx in schedule(x, m):
            cells[idx] = add(cells[idx], x, -sign)
        if sign > 0:
            ref.add(x)
        else:
            ref.discard(x)
        found.append((x, sign))

    progress = True
    while progress:
        progress = False
        for want in ('one', 'two'):
            for idx in range(m):
                r = decode(cells[idx], idx, ref)
                if r[0] == want:
                    for x, s in r[1:]:
                        remove(x, s)
                    progress = True
            if progress:
                break
    done = all(c == (0, 0, 0, 0) for c in cells.values())
    return done, sorted(found)


def lines():
    out = []
    rng = Rng(SEED)
    for i in range(len(EDGE)):
        for j in range(i, len(EDGE)):
            a, b = EDGE[i], EDGE[j]
            out.append('MUL %s %s %s' % (h(a), h(b), h(mul(a, b))))
    for _ in range(24):
        a = rng.next()
        b = rng.next()
        out.append('MUL %s %s %s' % (h(a), h(b), h(mul(a, b))))
    invs = [e for e in EDGE if e] + [rng.nonzero() for _ in range(16)]
    for a in invs:
        r = inv(a)
        assert mul(a, r) == 1
        out.append('INV %s %s' % (h(a), h(r)))
    out.append('INV %s none' % h(0))
    ds = [0] + [1 << i for i in range(64)] + [THETA ^ 5, MASK]
    for _ in range(32):
        r = rng.nonzero()
        ds.append(mul(r, r) ^ r)
    for _ in range(8):
        r = rng.nonzero()
        ds.append(mul(r, r) ^ r ^ THETA)
    for d in ds:
        u = solve(d)
        t = trace(d)
        assert (u is None) == (t == 1)
        out.append('SOLVE %s %d %s' % (h(d), t, 'none' if u is None else h(u)))
    pairs = []
    for _ in range(12):
        x1 = rng.nonzero()
        x2 = rng.nonzero()
        while x2 == x1:
            x2 = rng.nonzero()
        pairs.append((x1 ^ x2, cube(x1) ^ cube(x2)))
    for _ in range(4):
        s1 = rng.nonzero()
        pairs.append((s1, mul(cube(s1), 1 ^ THETA)))
    for s1, s3 in pairs:
        r = solve_pair(s1, s3)
        out.append('PAIR %s %s %s' % (h(s1), h(s3), 'none' if r is None else h(r[0]) + ' ' + h(r[1])))
    for idx, cell, ref in decode_cases(rng):
        out.append('DEC %d %d %s %s %s %d%s %s' % (idx, cell[0], h(cell[1]), h(cell[2]), h(cell[3]), len(ref),
                                                     ''.join(' ' + h(x) for x in sorted(ref)),
                                                     fmt_decode(decode(cell, idx, set(ref)))))
    for d, m, r in CASES:
        ref = [rng.nonzero() for _ in range(r)]
        diff = []
        for k in range(d):
            diff.append((rng.nonzero(), 1 if k % 2 == 0 else -1))
        local = set(ref) | {x for x, s in diff if s < 0}
        remote = set(ref) | {x for x, s in diff if s > 0}
        cells = {}
        for idx in range(m):
            cells[idx] = (0, 0, 0, 0)
        for x in remote:
            for idx in schedule(x, m):
                cells[idx] = add(cells[idx], x, 1)
        for x in local:
            for idx in schedule(x, m):
                cells[idx] = add(cells[idx], x, -1)
        done, found = peel(local, cells)
        out.append('PEEL %d %d L%s R%s %s %d%s' % (
            d, m, ''.join(' ' + h(x) for x in sorted(local)), ''.join(' ' + h(x) for x in sorted(remote)),
            'done' if done else 'stuck', len(found), ''.join(' ' + h(x) + sgn(s) for x, s in found)))
    return out


def decode_cases(rng):
    cases = [(0, (0, 0, 0, 0), [])]
    x = rng.nonzero()
    one = add((0, 0, 0, 0), x, 1)
    neg = add((0, 0, 0, 0), x, -1)
    cases += [(0, one, []), (0, neg, [x]), (0, one, [x]),
              (0, (one[0], one[1], one[2], one[3] ^ 1), [])]
    # Schedule singles: the first included index above 0, and the first index below it that isn't included.
    y = rng.nonzero()
    sched = schedule(y, 1 << 12)
    inc = sched[1]
    exc = next(k for k in range(1, 1 << 12) if k not in sched)
    single = add((0, 0, 0, 0), y, 1)
    cases += [(inc, single, []), (exc, single, [])]
    for _ in range(8):
        a = rng.nonzero()
        b = rng.nonzero()
        while b == a:
            b = rng.nonzero()
        lo, hi = min(a, b), max(a, b)
        both = add(add((0, 0, 0, 0), lo, 1), hi, 1)
        cases.append((0, both, []))
        cases.append((0, add(add((0, 0, 0, 0), lo, -1), hi, 1), [lo]))
        cases.append((0, add(add((0, 0, 0, 0), lo, 1), hi, -1), [hi]))
        cases.append((0, add(add((0, 0, 0, 0), lo, -1), hi, -1), [lo, hi]))
    a, b = rng.nonzero(), rng.nonzero()
    cases.append((0, add(add((0, 0, 0, 0), a, 1), b, 1), [a]))
    for _ in range(6):
        a, b = rng.nonzero(), rng.nonzero()
        s1 = a ^ b
        s3 = cube(a) ^ cube(b)
        legacy = mul(mul(s1, s1), s3)
        cases.append((0, (0, s1, s3, legacy), [a]))
    s1 = rng.nonzero()
    s3 = mul(cube(s1), 1 ^ THETA)
    cases.append((0, (2, s1, s3, rng.next()), []))
    # A pair at the first index that includes exactly one of its roots.
    a, b = rng.nonzero(), rng.nonzero()
    sa, sb = set(schedule(a, 1 << 12)), set(schedule(b, 1 << 12))
    idx = min(sa ^ sb)
    cases.append((idx, add(add((0, 0, 0, 0), a, 1), b, 1), []))
    return cases


def header(ls):
    out = ['// Copyright (c) 2026 The Lotus developers',
           '// Distributed under the MIT software license, see COPYING.',
           '// Generated by test/v2/vectors/gen_gf64_a.py --header; gen_gf64_b.c computes the same lines',
           '// independently, and check_gf64_vectors.sh compares them. Do not edit by hand.',
           '#pragma once',
           '#include <cstdint>',
           '#include <string_view>',
           'namespace snowstorm::v2::test::gf64_vectors {',
           '/** One canonical line per vector, as gf64_inputs.txt describes. */',
           'inline constexpr std::string_view LINES[] = {']
    out += ['    "%s",' % line for line in ls]
    out += ['};', '} // namespace snowstorm::v2::test::gf64_vectors', '']
    return '\n'.join(out)


if __name__ == '__main__':
    ls = lines()
    if '--header' in sys.argv:
        sys.stdout.write(header(ls))
    else:
        sys.stdout.write('\n'.join(ls) + '\n')
