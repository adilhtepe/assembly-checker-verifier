/* Loops with several counters that move independently, safe because of how they compare: lo <= hi <= n, kept <= read,
   out = i + j. And indices that come from a division: less than the divisor, or a part of what was divided. */
typedef unsigned long u64; typedef unsigned int u32; typedef unsigned char u8;

u64 lower(const long *a, u64 n, long x) { u64 lo = 0, hi = n; while (lo < hi) { u64 m = lo + (hi - lo) / 2; if (a[m] < x) lo = m + 1; else hi = m; } return lo; }
long bsearch4(const int *a, long n, int x) { long lo = 0, hi = n - 1; while (lo <= hi) { long m = (lo + hi) / 2; if (a[m] == x) return m; if (a[m] < x) lo = m + 1; else hi = m - 1; } return -1; }
void merge(long *d, const long *a, const long *b, u64 n, u64 m) { u64 i = 0, j = 0, k = 0; while (i < n && j < m) { if (a[i] <= b[j]) d[k++] = a[i++]; else d[k++] = b[j++]; } while (i < n) d[k++] = a[i++]; while (j < m) d[k++] = b[j++]; }
u64 dedupe(long *a, u64 n) { if (!n) return 0; u64 w = 1; for (u64 r = 1; r < n; r++) if (a[r] != a[w - 1]) a[w++] = a[r]; return w; }
u64 keep_pos(int *d, const int *s, u64 n) { u64 w = 0; for (u64 i = 0; i < n; i++) if (s[i] > 0) d[w++] = s[i]; return w; }
void histo(u32 *h, const u8 *s, u64 n) { for (u64 i = 0; i < n; i++) h[s[i]]++; }
void hex(char *d, const u8 *s, u64 n) { static const char t[16] = "0123456789abcdef"; for (u64 i = 0; i < n; i++) { d[2 * i] = t[s[i] >> 4]; d[2 * i + 1] = t[s[i] & 15]; } }
void rev1(u8 *a, u64 n) { for (u64 i = 0, j = n; i < j; i++) { j--; u8 t = a[i]; a[i] = a[j]; a[j] = t; } }
void bubble(int *a, u64 n) { for (u64 i = n; i > 1; i--) for (u64 j = 1; j < i; j++) if (a[j - 1] > a[j]) { int t = a[j]; a[j] = a[j - 1]; a[j - 1] = t; } }
void selsort(long *a, u64 n) { for (u64 i = 0; i + 1 < n; i++) { u64 m = i; for (u64 j = i + 1; j < n; j++) if (a[j] < a[m]) m = j; long t = a[i]; a[i] = a[m]; a[m] = t; } }
void sift(long *a, u64 n, u64 i) { for (;;) { u64 c = 2 * i + 1; if (c >= n) return; if (c + 1 < n && a[c + 1] > a[c]) c++; if (a[i] >= a[c]) return; long t = a[i]; a[i] = a[c]; a[c] = t; i = c; } }
long parse(const char *s, u64 n) { long v = 0; u64 i = 0; int neg = 0; if (n && s[0] == '-') { neg = 1; i = 1; } for (; i < n && s[i] >= '0' && s[i] <= '9'; i++) v = (long)((u64)v * 10 + (u64)(s[i] - '0')); return neg ? -v : v; }
void setbit(u64 *m, u64 nbits, u64 i) { if (i < nbits) m[i / 64] |= 1ul << (i % 64); }
u64 popc(const u64 *m, u64 n) { u64 c = 0; for (u64 i = 0; i < n; i++) { u64 x = m[i]; while (x) { x &= x - 1; c++; } } return c; }
void xorkey(u8 *d, u64 n, const u8 *k, u64 m) { if (!m) return; for (u64 i = 0; i < n; i++) d[i] ^= k[i % m]; }
void xorkey2(u8 *d, u64 n, const u8 *k, u64 m) { u64 j = 0; if (!m) return; for (u64 i = 0; i < n; i++) { d[i] ^= k[j]; if (++j == m) j = 0; } }
u64 partition(long *a, u64 n, long p) { u64 i = 0, j = n; for (;;) { while (i < j && a[i] < p) i++; while (i < j && a[j - 1] >= p) j--; if (i >= j) return i; long t = a[i]; a[i] = a[j - 1]; a[j - 1] = t; i++; j--; } }
u64 leb(const u8 *s, u64 n, u64 *out) { u64 v = 0; u64 i = 0; u32 sh = 0; while (i < n && i < 10) { u8 b = s[i++]; v |= (u64)(b & 127) << (sh & 63); sh += 7; if (!(b & 128)) { *out = v; return i; } } return 0; }
u64 memfind(const u8 *h, u64 n, const u8 *p, u64 m) { if (m > n) return n; for (u64 i = 0; i <= n - m; i++) { u64 j = 0; while (j < m && h[i + j] == p[j]) j++; if (j == m) return i; } return n; }
u32 adler(const u8 *s, u64 n) { u32 a = 1, b = 0; for (u64 i = 0; i < n; i++) { a = (a + s[i]) % 65521; b = (b + a) % 65521; } return b << 16 | a; }
void rot(long *a, u64 n) { if (n < 2) return; long t = a[0]; for (u64 i = 0; i + 1 < n; i++) a[i] = a[i + 1]; a[n - 1] = t; }

u64 itoa10(char *d, u64 v) { char t[20]; u64 n = 0; do { t[n++] = '0' + v % 10; v /= 10; } while (v); for (u64 i = 0; i < n; i++) d[i] = t[n - 1 - i]; return n; }
u64 digits(char *d, u64 v) { u64 n = 0; do { d[n++] = '0' + v % 10; v /= 10; } while (v); return n; }
u32 digits32(char *d, u32 v) { u32 n = 0; do { d[n++] = '0' + v % 10; v /= 10; } while (v); return n; }

/* a bound off by one, a counter that is not behind the other, a remainder by what may be one more,
   one digit more than there is room for */
u64 bad_lower(const long *a, u64 n, long x) { u64 lo = 0, hi = n; while (lo <= hi) { u64 m = lo + (hi - lo) / 2; if (a[m] < x) lo = m + 1; else { if (!m) break; hi = m - 1; } } return lo; }
u64 bad_keep_pos(int *d, const int *s, u64 n) { u64 w = 0; for (u64 i = 0; i < n; i++) { d[w++] = s[i]; if (s[i] < 0) d[w++] = 0; } return w; }
void bad_merge(long *d, const long *a, const long *b, u64 n, u64 m) { u64 i = 0, j = 0, k = 0; while (i < n || j < m) { if (a[i] <= b[j]) d[k++] = a[i++]; else d[k++] = b[j++]; } }
void bad_xorkey(u8 *d, u64 n, const u8 *k, u64 m) { for (u64 i = 0; i < n; i++) d[i] ^= k[i % (m + 1)]; }
void bad_setbit(u64 *m, u64 nbits, u64 i) { if (i <= nbits) m[i / 64] |= 1ul << (i % 64); }
void bad_sift(long *a, u64 n, u64 i) { for (;;) { u64 c = 2 * i + 1; if (c >= n) return; if (a[c + 1] > a[c]) c++; if (a[i] >= a[c]) return; long t = a[i]; a[i] = a[c]; a[c] = t; i = c; } }
u64 bad_digits(char *d, u64 v) { u64 n = 0; do { d[n++] = '0' + v % 10; v /= 10; } while (v); return n; }
u32 bad_digits32(char *d, u32 v) { u32 n = 0; do { d[n++] = '0' + v % 10; v /= 10; } while (v); return n; }
long bad_half(const long *a, long n, long i) { return i <= n ? a[i / 2] : 0; }
u64 bad_partition(long *a, u64 n, long p) { u64 i = 0, j = n; for (;;) { while (i < j && a[i] < p) i++; while (i <= j && a[j - 1] >= p) j--; if (i >= j) return i; long t = a[i]; a[i] = a[j - 1]; a[j - 1] = t; i++; j--; } }
