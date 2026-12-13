/* Loops inside loops whose safety rests on how variables move together; safe under nest.json. */
typedef unsigned long u64;

/* an outer pointer/count pair around an unrelated inner loop */
void sums_down(long *out, const long *t, u64 n, u64 m) {
    while (n--) { long s = 0; for (u64 j = 0; j < m; j++) s += t[j]; *out++ = s; }
}

/* an outer index pair around an inner loop */
void spread_sums(long *dst, const long *src, const long *t, u64 n, u64 m) {
    for (u64 i = 0, k = 0; i < n; i++, k += 2) {
        long s = src[i];
        for (u64 j = 0; j < m; j++) s += t[j];
        dst[k] = s;
    }
}

/* the inner loop moves the outer pointer a fixed distance */
void block4(long *dst, const long *src, u64 n) {
    for (u64 i = 0; i < n; i++) for (int j = 0; j < 4; j++) *dst++ = src[i] + j;
}

/* a two-variable inner loop, restarted by the outer one */
void fill_rows(long *a, u64 n, u64 reps) {
    for (u64 r = 0; r < reps; r++) { long *p = a; u64 c = n; while (c--) *p++ = r; }
}

/* the inner bound is the outer variable */
void tri(long *a, u64 n) {
    for (u64 i = 0; i < n; i++) for (u64 j = 0; j <= i; j++) a[j] += a[i];
}

void isort(long *a, u64 n) {
    for (u64 i = 1; i < n; i++) {
        long x = a[i]; u64 j = i;
        while (j > 0 && a[j - 1] > x) { a[j] = a[j - 1]; j--; }
        a[j] = x;
    }
}

/* both loops reverse: outer from both ends, inner a countdown */
void rev_rows(long *a, const long *t, u64 n, u64 m) {
    if (!n) return;
    for (u64 i = 0, j = n - 1; i < j; i++, j--) {
        long s = 0;
        for (u64 c = m; c > 0; c--) s += t[m - c];
        long x = a[i]; a[i] = a[j] + s; a[j] = x;
    }
}

/* pairs: inner starts just past the outer index */
u64 pairs(const long *a, u64 n) {
    u64 k = 0;
    for (u64 i = 0; i < n; i++) for (u64 j = i + 1; j < n; j++) k += a[i] == a[j];
    return k;
}
