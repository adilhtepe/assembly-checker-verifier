/* Loops that go on from where a vectorized or unrolled one stopped: from n - n mod 32, say, by 8 at a time. */
typedef unsigned long u64; typedef unsigned int u32; typedef unsigned char u8;

long evens(const long *a, u64 n) { long s = 0; for (u64 i = 0; i < n; i += 2) s += a[i]; return s; }
void gray(u8 *d, const u8 *s, u64 n) { for (u64 i = 0; i < n; i++) d[i] = (u8)((s[3 * i] * 77 + s[3 * i + 1] * 150 + s[3 * i + 2] * 29) >> 8); }
void minmax(long *out, const long *a, u64 n) { long lo = a[0], hi = a[0]; for (u64 i = 1; i < n; i++) { if (a[i] < lo) lo = a[i]; if (a[i] > hi) hi = a[i]; } out[0] = lo; out[1] = hi; }
long window(const long *a, u64 n) { long b = 0; for (u64 i = 0; i + 4 <= n; i++) { long s = a[i] + a[i + 1] + a[i + 2] + a[i + 3]; if (s > b) b = s; } return b; }

/* one element too far, a window that reads the fifth where four fit */
long bad_evens(const long *a, u64 n) { long s = 0; for (u64 i = 0; i <= n; i += 2) s += a[i]; return s; }
long bad_window(const long *a, u64 n) { long b = 0; for (u64 i = 0; i + 4 <= n; i++) { long s = a[i] + a[i + 1] + a[i + 2] + a[i + 4]; if (s > b) b = s; } return b; }
