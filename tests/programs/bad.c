/* Compiled functions that are NOT safe under the contracts in bad.json. */
typedef unsigned long u64;

long sum_off_by_one(const int *a, u64 n) {
    long s = 0;
    for (u64 i = 0; i <= n; i++) s += a[i];
    return s;
}

long get_unchecked(const long *a, u64 n, u64 i) { (void)n; return a[i]; }

long get_signed(const long *a, long n, long i) { return i < n ? a[i] : -1; }

void fill_too_far(unsigned char *p, u64 n) {
    for (u64 i = 0; i < n + 8; i++) p[i] = 0;
}

long smash(u64 x) {
    volatile long t[4];
    t[x & 15] = 1;
    return t[0];
}
