/* Loops with two variables that move together; safe under the contracts in rel.json. */
typedef unsigned long u64;

void zero_down(long *p, u64 n) { while (n--) *p++ = 0; }

void spread(long *dst, const long *src, u64 n) {
    for (u64 i = 0, k = 0; i < n; i++, k += 2) dst[k] = src[i];
}

void reverse(long *a, u64 n) {
    if (!n) return;
    for (u64 i = 0, j = n - 1; i < j; i++, j--) { long t = a[i]; a[i] = a[j]; a[j] = t; }
}

void copy_back(long *dst, const long *src, u64 n) {
    for (u64 i = n; i > 0; i--) dst[i - 1] = src[n - i];
}

void interleave(long *dst, const long *a, const long *b, u64 n) {
    for (u64 i = 0; i < n; i++) { *dst++ = a[i]; *dst++ = b[i]; }
}

u64 pack(unsigned char *dst, const unsigned char *src, u64 n) {
    u64 k = 0;
    for (u64 i = 0; i < n; i++) if (src[i]) dst[k++] = src[i];
    return k;
}
