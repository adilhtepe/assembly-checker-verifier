/* Functions that are safe under the contracts in good.json. */
typedef unsigned long u64;

long sum(const int *a, u64 n) {
    long s = 0;
    for (u64 i = 0; i < n; i++) s += a[i];
    return s;
}

void fill(unsigned char *p, u64 n, unsigned char v) {
    for (u64 i = 0; i < n; i++) p[i] = v;
}

long get(const long *a, u64 n, u64 i) { return i < n ? a[i] : -1; }

void copy(long *dst, const long *src, u64 n) {
    for (u64 i = 0; i < n; i++) dst[i] = src[i];
}

u64 count(const unsigned char *s, u64 n, unsigned char c) {
    u64 k = 0;
    for (u64 i = 0; i < n; i++) if (s[i] == c) k++;
    return k;
}

long max(const long *a, u64 n) {
    long m = a[0];
    for (u64 i = 1; i < n; i++) if (a[i] > m) m = a[i];
    return m;
}

long table(u64 x) {
    volatile long t[8];
    for (int i = 0; i < 8; i++) t[i] = i * 3 + x;
    return t[x & 7];
}

__attribute__((noinline)) long first(const long *a) { return a[0]; }

long pair(const long *a) { return first(a) + first(a + 1); }

__attribute__((noinline)) void set3(long *out) { out[0] = 1; out[1] = 2; out[2] = 3; }

long local(void) {
    long buf[3];
    set3(buf);
    return buf[0] + buf[2];
}
