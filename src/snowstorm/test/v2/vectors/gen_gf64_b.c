/* Copyright (c) 2026 The Lotus developers
 * Distributed under the MIT software license, see COPYING.
 *
 * GF(2^64) known-answer generator B, written from contract v5.27 §§2, 4.1, 4.2 and 4.4 only.
 * Algorithms, chosen to differ from generator A (gen_gf64_a.py) and from the core:
 * - multiply: shift-and-add with the reduction interleaved at every shift;
 * - inverse: the extended Euclidean algorithm on polynomials over GF(2);
 * - trace: a linear mask built from the traces of the 64 basis elements;
 * - solve: the even-degree formula of §2 with theta = x^61, computed directly, no tables;
 * - schedule: the next index by doubling and binary search on the exact inequality;
 * - peel: a worklist of dirty cells, popped from the highest index, pairs tried as found.
 * Prints the same canonical lines as generator A. Input rules are in gf64_inputs.txt.
 * Build: cc -O2 -std=c11 -o gen_gf64_b gen_gf64_b.c
 */
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint64_t u64;
typedef unsigned __int128 u128;

#define GOLDEN 0x9e3779b97f4a7c15ULL
#define SEED 0x6766363476656374ULL
#define THETA (1ULL << 61)

static u64 mul(u64 a, u64 b) {
    u64 r = 0;
    for (int i = 0; i < 64; ++i) {
        if (b & 1) r ^= a;
        b >>= 1;
        u64 carry = a >> 63;
        a <<= 1;
        if (carry) a ^= 0x1bULL;
    }
    return r;
}

static u64 sq(u64 a) { return mul(a, a); }

/* Polynomials up to degree 64 as (hi bit, lo 64 bits). */
typedef struct { u64 hi, lo; } poly;
static int deg(poly p) {
    if (p.hi) return 64;
    for (int i = 63; i >= 0; --i)
        if (p.lo >> i & 1) return i;
    return -1;
}
static poly pshl(poly p, int n) {
    poly r = {0, 0};
    if (n == 0) return p;
    r.lo = p.lo << n;
    r.hi = (p.lo >> (64 - n)) & 1; /* only bit 64 is ever used */
    return r;
}
static poly pxor(poly a, poly b) { poly r = {a.hi ^ b.hi, a.lo ^ b.lo}; return r; }

/* Extended Euclid: returns s with s*a = 1 mod P, for a != 0. */
static u64 inv(u64 a) {
    poly r0 = {1, 0x1bULL}, r1 = {0, a};
    u64 s0 = 0, s1 = 1;
    while (deg(r1) > 0) {
        int shift = deg(r0) - deg(r1);
        if (shift < 0) {
            poly t = r0; r0 = r1; r1 = t;
            u64 ts = s0; s0 = s1; s1 = ts;
            continue;
        }
        r0 = pxor(r0, pshl(r1, shift));
        s0 ^= mul(s1, 1ULL << shift); /* shift <= 63 here, since deg(r1) >= 1 */
    }
    return s1;
}

static u64 trace_mask;
static void init_trace(void) {
    trace_mask = 0;
    for (int j = 0; j < 64; ++j) {
        u64 e = 1ULL << j, t = 0, y = e;
        for (int k = 0; k < 64; ++k) { t ^= y; y = sq(y); }
        if (t != 0 && t != 1) { fprintf(stderr, "trace not in GF(2)\n"); exit(1); }
        trace_mask |= t << j;
    }
}
static int trace(u64 x) { return __builtin_parityll(x & trace_mask); }

/* §2: u = sum_{i=0}^{62} (sum_{j=i+1}^{63} theta^{2^j}) * d^{2^i}, valid when Tr(d)=0. */
static int solve(u64 d, u64 *root) {
    u64 tp[64], dp[64];
    tp[0] = THETA; dp[0] = d;
    for (int i = 1; i < 64; ++i) { tp[i] = sq(tp[i - 1]); dp[i] = sq(dp[i - 1]); }
    u64 u = 0;
    for (int i = 0; i < 63; ++i) {
        u64 a = 0;
        for (int j = i + 1; j < 64; ++j) a ^= tp[j];
        u ^= mul(a, dp[i]);
    }
    if ((sq(u) ^ u) != d) return 0;
    *root = (u & 1) ? u ^ 1 : u;
    return 1;
}

static u64 rng_state;
static u64 splitmix(u64 *state) {
    *state += GOLDEN;
    u64 z = *state;
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}
static u64 rnext(void) { return splitmix(&rng_state); }
static u64 rnonzero(void) { u64 v; do v = rnext(); while (!v); return v; }

/* Included indices of x below limit, into out; returns the count. */
static int reaches(u64 s, u64 i, u64 j) {
    return (u128)s * (j + 1) * (j + 2) >= ((u128)1 << 32) * (i + 1) * (i + 2);
}
static size_t schedule(u64 x, u64 limit, u64 *out, size_t cap) {
    size_t n = 0;
    u64 state = x, i = 0;
    if (limit == 0) return 0;
    out[n++] = 0;
    for (;;) {
        u64 s = (1ULL << 32) - (splitmix(&state) & 0xffffffffULL);
        u64 hi = i + 1;
        while (!reaches(s, i, hi)) hi = hi * 2 + 1;
        u64 lo = i + 1;
        while (lo < hi) {
            u64 mid = lo + (hi - lo) / 2;
            if (reaches(s, i, mid)) hi = mid; else lo = mid + 1;
        }
        if (lo >= limit) return n;
        if (n == cap) { fprintf(stderr, "schedule cap\n"); exit(1); }
        out[n++] = lo;
        i = lo;
    }
}
static int includes(u64 x, u64 idx) {
    static u64 buf[1 << 13];
    size_t n = schedule(x, idx + 1, buf, sizeof buf / sizeof buf[0]);
    return buf[n - 1] == idx;
}

typedef struct { long long c; u64 s1, s3, s5; } cell;
static u64 cube(u64 x) { return mul(sq(x), x); }
static u64 fifth(u64 x) { return mul(sq(sq(x)), x); }
static void cadd(cell *c, u64 x, int sign) { c->c += sign; c->s1 ^= x; c->s3 ^= cube(x); c->s5 ^= fifth(x); }

/* A reference set as a small sorted array. */
typedef struct { u64 v[256]; int n; } set;
static int has(const set *s, u64 x) { for (int i = 0; i < s->n; ++i) if (s->v[i] == x) return 1; return 0; }
static void sadd(set *s, u64 x) { if (!has(s, x)) s->v[s->n++] = x; }
static void sdel(set *s, u64 x) { for (int i = 0; i < s->n; ++i) if (s->v[i] == x) { s->v[i] = s->v[--s->n]; return; } }
static int cmpu(const void *a, const void *b) { u64 x = *(const u64 *)a, y = *(const u64 *)b; return x < y ? -1 : x > y; }
static void ssort(set *s) { qsort(s->v, (size_t)s->n, sizeof(u64), cmpu); }

typedef struct { int kind; u64 x[2]; int g[2]; } dres; /* 0 zero, 1 one, 2 two, 3 undecodable */
static dres decode(cell c, u64 idx, const set *ref) {
    dres r; memset(&r, 0, sizeof r); r.kind = 3;
    if (c.c == 0 && !c.s1 && !c.s3 && !c.s5) { r.kind = 0; return r; }
    if ((c.c == 1 || c.c == -1) && c.s1 && c.s3 == cube(c.s1) && c.s5 == fifth(c.s1) && includes(c.s1, idx)) {
        int g = has(ref, c.s1) ? -1 : 1;
        if (g == c.c) { r.kind = 1; r.x[0] = c.s1; r.g[0] = g; return r; }
    }
    if ((c.c == 2 || c.c == 0 || c.c == -2) && c.s1) {
        u64 d = 1 ^ mul(c.s3, inv(cube(c.s1))), u;
        if (solve(d, &u)) {
            u64 x1 = mul(c.s1, u), x2 = x1 ^ c.s1;
            if (x1 != x2 && x1 && x2 && c.s5 == (fifth(x1) ^ fifth(x2)) && includes(x1, idx) && includes(x2, idx)) {
                int g1 = has(ref, x1) ? -1 : 1, g2 = has(ref, x2) ? -1 : 1;
                if (g1 + g2 == c.c) {
                    r.kind = 2;
                    if (x1 > x2) { u64 t = x1; x1 = x2; x2 = t; int tg = g1; g1 = g2; g2 = tg; }
                    r.x[0] = x1; r.g[0] = g1; r.x[1] = x2; r.g[1] = g2;
                }
            }
        }
    }
    return r;
}

static void pdec(dres r) {
    static const char *names[] = {"zero", "one", "two", "undecodable"};
    printf("%s", names[r.kind]);
    for (int i = 0; r.kind != 3 && i < r.kind; ++i) printf(" %016" PRIx64 "%c", r.x[i], r.g[i] > 0 ? '+' : '-');
    printf("\n");
}

static void pdecline(u64 idx, cell c, u64 *ref, int nref) {
    set s; s.n = 0;
    for (int i = 0; i < nref; ++i) sadd(&s, ref[i]);
    set sorted = s; ssort(&sorted);
    printf("DEC %" PRIu64 " %lld %016" PRIx64 " %016" PRIx64 " %016" PRIx64 " %d", idx, c.c, c.s1, c.s3, c.s5, nref);
    for (int i = 0; i < sorted.n; ++i) printf(" %016" PRIx64, sorted.v[i]);
    printf(" ");
    pdec(decode(c, idx, &s));
}

static cell pair_cell(u64 a, int ga, u64 b, int gb) { cell c = {0, 0, 0, 0}; cadd(&c, a, ga); cadd(&c, b, gb); return c; }

typedef struct { u64 x; int g; } item;
static int cmpitem(const void *a, const void *b) {
    const item *p = a, *q = b;
    return p->x < q->x ? -1 : p->x > q->x;
}

int main(void) {
    init_trace();
    rng_state = SEED;
    const u64 edge[] = {0, 1, 2, 0x1b, 1ULL << 58, 1ULL << 61, 1ULL << 63, ~0ULL, 0x8000000000000001ULL};
    const int ne = (int)(sizeof edge / sizeof edge[0]);
    for (int i = 0; i < ne; ++i)
        for (int j = i; j < ne; ++j)
            printf("MUL %016" PRIx64 " %016" PRIx64 " %016" PRIx64 "\n", edge[i], edge[j], mul(edge[i], edge[j]));
    for (int k = 0; k < 24; ++k) {
        u64 a = rnext(), b = rnext();
        printf("MUL %016" PRIx64 " %016" PRIx64 " %016" PRIx64 "\n", a, b, mul(a, b));
    }
    u64 invs[32]; int ni = 0;
    for (int i = 0; i < ne; ++i) if (edge[i]) invs[ni++] = edge[i];
    for (int k = 0; k < 16; ++k) invs[ni++] = rnonzero();
    for (int i = 0; i < ni; ++i) {
        u64 r = inv(invs[i]);
        if (mul(r, invs[i]) != 1) { fprintf(stderr, "inverse failed\n"); return 1; }
        printf("INV %016" PRIx64 " %016" PRIx64 "\n", invs[i], r);
    }
    printf("INV %016" PRIx64 " none\n", (u64)0);
    u64 ds[128]; int nd = 0;
    ds[nd++] = 0;
    for (int i = 0; i < 64; ++i) ds[nd++] = 1ULL << i;
    ds[nd++] = THETA ^ 5; ds[nd++] = ~0ULL;
    for (int k = 0; k < 32; ++k) { u64 r = rnonzero(); ds[nd++] = sq(r) ^ r; }
    for (int k = 0; k < 8; ++k) { u64 r = rnonzero(); ds[nd++] = sq(r) ^ r ^ THETA; }
    for (int i = 0; i < nd; ++i) {
        u64 u; int ok = solve(ds[i], &u), t = trace(ds[i]);
        if (ok == t) { fprintf(stderr, "solve and trace disagree\n"); return 1; }
        if (ok) printf("SOLVE %016" PRIx64 " %d %016" PRIx64 "\n", ds[i], t, u);
        else printf("SOLVE %016" PRIx64 " %d none\n", ds[i], t);
    }
    u64 ps1[16], ps3[16]; int np = 0;
    for (int k = 0; k < 12; ++k) {
        u64 x1 = rnonzero(), x2 = rnonzero();
        while (x2 == x1) x2 = rnonzero();
        ps1[np] = x1 ^ x2; ps3[np] = cube(x1) ^ cube(x2); ++np;
    }
    for (int k = 0; k < 4; ++k) { u64 s1 = rnonzero(); ps1[np] = s1; ps3[np] = mul(cube(s1), 1 ^ THETA); ++np; }
    for (int i = 0; i < np; ++i) {
        u64 u, d = 1 ^ mul(ps3[i], inv(cube(ps1[i])));
        printf("PAIR %016" PRIx64 " %016" PRIx64 " ", ps1[i], ps3[i]);
        if (!solve(d, &u)) { printf("none\n"); continue; }
        u64 x1 = mul(ps1[i], u), x2 = x1 ^ ps1[i];
        if (x1 == x2 || !x1 || !x2) { printf("none\n"); continue; }
        if (x1 > x2) { u64 t = x1; x1 = x2; x2 = t; }
        printf("%016" PRIx64 " %016" PRIx64 "\n", x1, x2);
    }
    /* Decode cases, in the order of gf64_inputs.txt. */
    {
        cell z = {0, 0, 0, 0};
        pdecline(0, z, NULL, 0);
        u64 x = rnonzero();
        cell one = z, neg = z; cadd(&one, x, 1); cadd(&neg, x, -1);
        pdecline(0, one, NULL, 0);
        pdecline(0, neg, &x, 1);
        pdecline(0, one, &x, 1);
        cell bad = one; bad.s5 ^= 1;
        pdecline(0, bad, NULL, 0);
        u64 y = rnonzero();
        static u64 sch[1 << 13];
        size_t ns = schedule(y, 1 << 12, sch, sizeof sch / sizeof sch[0]);
        u64 inc = sch[1], exc = 0;
        for (u64 k = 1; k < (1u << 12); ++k) {
            int found = 0;
            for (size_t t = 0; t < ns; ++t) if (sch[t] == k) found = 1;
            if (!found) { exc = k; break; }
        }
        cell single = z; cadd(&single, y, 1);
        pdecline(inc, single, NULL, 0);
        pdecline(exc, single, NULL, 0);
        for (int k = 0; k < 8; ++k) {
            u64 a = rnonzero(), b = rnonzero();
            while (b == a) b = rnonzero();
            u64 lo = a < b ? a : b, hi = a < b ? b : a, both[2] = {lo, hi};
            pdecline(0, pair_cell(lo, 1, hi, 1), NULL, 0);
            pdecline(0, pair_cell(lo, -1, hi, 1), &lo, 1);
            pdecline(0, pair_cell(lo, 1, hi, -1), &hi, 1);
            pdecline(0, pair_cell(lo, -1, hi, -1), both, 2);
        }
        u64 a = rnonzero(), b = rnonzero();
        pdecline(0, pair_cell(a, 1, b, 1), &a, 1);
        for (int k = 0; k < 6; ++k) {
            a = rnonzero(); b = rnonzero();
            cell c = {0, a ^ b, cube(a) ^ cube(b), 0};
            c.s5 = mul(sq(c.s1), c.s3);
            pdecline(0, c, &a, 1);
        }
        u64 s1 = rnonzero();
        u64 s3 = mul(cube(s1), 1 ^ THETA);
        cell t1 = {2, s1, s3, 0};
        t1.s5 = rnext();
        pdecline(0, t1, NULL, 0);
        a = rnonzero(); b = rnonzero();
        static u64 sa[1 << 13], sb[1 << 13];
        size_t na = schedule(a, 1 << 12, sa, 1 << 13), nb = schedule(b, 1 << 12, sb, 1 << 13);
        u64 best = ~0ULL;
        for (size_t i = 0; i < na; ++i) {
            int in_b = 0;
            for (size_t j = 0; j < nb; ++j) if (sb[j] == sa[i]) in_b = 1;
            if (!in_b && sa[i] < best) best = sa[i];
        }
        for (size_t j = 0; j < nb; ++j) {
            int in_a = 0;
            for (size_t i = 0; i < na; ++i) if (sa[i] == sb[j]) in_a = 1;
            if (!in_a && sb[j] < best) best = sb[j];
        }
        pdecline(best, pair_cell(a, 1, b, 1), NULL, 0);
    }
    /* Peel cases. */
    static const int cases[][3] = {{1, 1, 0}, {1, 4, 3}, {2, 1, 0}, {2, 8, 4}, {3, 8, 5}, {5, 16, 6}, {8, 32, 8},
                                   {12, 48, 10}, {20, 96, 12}, {8, 8, 8}, {12, 12, 4}, {3, 1, 2}, {30, 24, 6}, {6, 6, 0}};
    for (size_t ci = 0; ci < sizeof cases / sizeof cases[0]; ++ci) {
        int d = cases[ci][0], m = cases[ci][1], r = cases[ci][2];
        set local, remote; local.n = remote.n = 0;
        for (int k = 0; k < r; ++k) { u64 v = rnonzero(); sadd(&local, v); sadd(&remote, v); }
        for (int k = 0; k < d; ++k) { u64 v = rnonzero(); if (k % 2 == 0) sadd(&remote, v); else sadd(&local, v); }
        cell cells[128];
        memset(cells, 0, sizeof cells);
        static u64 sch[1 << 13];
        for (int i = 0; i < remote.n; ++i) {
            size_t n = schedule(remote.v[i], (u64)m, sch, 1 << 13);
            for (size_t t = 0; t < n; ++t) cadd(&cells[sch[t]], remote.v[i], 1);
        }
        for (int i = 0; i < local.n; ++i) {
            size_t n = schedule(local.v[i], (u64)m, sch, 1 << 13);
            for (size_t t = 0; t < n; ++t) cadd(&cells[sch[t]], local.v[i], -1);
        }
        set ref = local;
        item found[256]; int nf = 0;
        int dirty[128], nwork = 0, queued[128];
        memset(queued, 0, sizeof queued);
        for (int i = 0; i < m; ++i) { dirty[nwork++] = i; queued[i] = 1; }
        while (nwork) {
            /* Pop the highest dirty index. */
            int best = 0;
            for (int i = 1; i < nwork; ++i) if (dirty[i] > dirty[best]) best = i;
            int idx = dirty[best];
            dirty[best] = dirty[--nwork];
            queued[idx] = 0;
            dres res = decode(cells[idx], (u64)idx, &ref);
            if (res.kind != 1 && res.kind != 2) continue;
            for (int k = 0; k < res.kind; ++k) {
                u64 x = res.x[k]; int g = res.g[k];
                size_t n = schedule(x, (u64)m, sch, 1 << 13);
                for (size_t t = 0; t < n; ++t) {
                    cadd(&cells[sch[t]], x, -g);
                    if (!queued[sch[t]]) { queued[sch[t]] = 1; dirty[nwork++] = (int)sch[t]; }
                }
                if (g > 0) sadd(&ref, x); else sdel(&ref, x);
                found[nf].x = x; found[nf].g = g; ++nf;
            }
        }
        int done = 1;
        for (int i = 0; i < m; ++i) if (cells[i].c || cells[i].s1 || cells[i].s3 || cells[i].s5) done = 0;
        qsort(found, (size_t)nf, sizeof(item), cmpitem);
        ssort(&local); ssort(&remote);
        printf("PEEL %d %d L", d, m);
        for (int i = 0; i < local.n; ++i) printf(" %016" PRIx64, local.v[i]);
        printf(" R");
        for (int i = 0; i < remote.n; ++i) printf(" %016" PRIx64, remote.v[i]);
        printf(" %s %d", done ? "done" : "stuck", nf);
        for (int i = 0; i < nf; ++i) printf(" %016" PRIx64 "%c", found[i].x, found[i].g > 0 ? '+' : '-');
        printf("\n");
    }
    return 0;
}
