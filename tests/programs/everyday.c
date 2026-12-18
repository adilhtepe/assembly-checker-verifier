/* Everyday loops, written without trying them first: a length or an index read from memory, a part of a word, or a
   product says how far they go. */
typedef unsigned long u64; typedef unsigned int u32; typedef unsigned short u16; typedef unsigned char u8;

u64 unrle(u8 *d, u64 cap, const u8 *s, u64 n) { u64 o = 0; for (u64 i = 0; i + 1 < n; i += 2) { u64 r = s[i]; if (r > cap - o) return 0; for (u64 k = 0; k < r; k++) d[o + k] = s[i + 1]; o += r; } return o; }
u64 nextbit(const u64 *m, u64 nw, u64 i) { u64 w = i / 64; if (w >= nw) return nw * 64; u64 x = m[w] >> (i % 64) << (i % 64); for (;;) { if (x) return w * 64 + (u64)__builtin_ctzl(x); if (++w == nw) return nw * 64; x = m[w]; } }
u64 upperb(const u32 *a, u64 n, u32 x) { const u32 *p = a; while (n) { u64 h = n / 2; if (p[h] <= x) { p += h + 1; n -= h + 1; } else n = h; } return (u64)(p - a); }
void sieve(u8 *c, u64 n) { for (u64 i = 0; i < n; i++) c[i] = 1; for (u64 p = 2; p * p < n; p++) if (c[p]) for (u64 q = p * p; q < n; q += p) c[q] = 0; }
void counting(u8 *a, u64 n, u64 *c) { for (int i = 0; i < 256; i++) c[i] = 0; for (u64 i = 0; i < n; i++) c[a[i]]++; u64 w = 0; for (int v = 0; v < 256; v++) for (u64 k = c[v]; k && w < n; k--) a[w++] = (u8)v; }
u64 ringput(u8 *b, u64 head, const u8 *s, u64 n) { for (u64 i = 0; i < n; i++) b[(head + i) % 4096] = s[i]; return head + n; }
void move(u8 *d, u64 n, u64 from, u64 to, u64 k) { if (from > n || to > n || k > n - from || k > n - to) return; if (from < to) for (u64 i = k; i--;) d[to + i] = d[from + i]; else for (u64 i = 0; i < k; i++) d[to + i] = d[from + i]; }
void shell(int *a, u64 n) { for (u64 g = n / 2; g; g /= 2) for (u64 i = g; i < n; i++) { int x = a[i]; u64 j = i; while (j >= g && a[j - g] > x) { a[j] = a[j - g]; j -= g; } a[j] = x; } }
u64 words(const char *s, u64 n) { u64 c = 0; int in = 0; for (u64 i = 0; i < n; i++) { int sp = s[i] == ' ' || s[i] == '\n'; if (!sp && !in) c++; in = !sp; } return c; }
double variance(const double *a, u64 n) { double m = 0, v = 0; if (!n) return 0; for (u64 i = 0; i < n; i++) m += a[i]; m /= (double)n; for (u64 i = 0; i < n; i++) v += (a[i] - m) * (a[i] - m); return v / (double)n; }

/* a length not checked, a word or an element too far, a ring of the wrong size */
u64 bad_unrle(u8 *d, u64 cap, const u8 *s, u64 n) { u64 o = 0; for (u64 i = 0; i + 1 < n; i += 2) { u64 r = s[i]; if (o > cap) return 0; for (u64 k = 0; k < r; k++) d[o + k] = s[i + 1]; o += r; } return o; }
u64 bad_nextbit(const u64 *m, u64 nw, u64 i) { u64 w = i / 64; if (w > nw) return nw * 64; u64 x = m[w] >> (i % 64) << (i % 64); for (;;) { if (x) return w * 64 + (u64)__builtin_ctzl(x); if (++w == nw) return nw * 64; x = m[w]; } }
u64 bad_upperb(const u32 *a, u64 n, u32 x) { const u32 *p = a; while (n) { u64 h = (n + 1) / 2; if (p[h] <= x) { p += h + 1; n -= h + 1; } else n = h; } return (u64)(p - a); }
void bad_sieve(u8 *c, u64 n) { for (u64 i = 0; i < n; i++) c[i] = 1; for (u64 p = 2; p * p < n; p++) if (c[p]) for (u64 q = p * p; q <= n; q += p) c[q] = 0; }
void bad_counting(u8 *a, u64 n, u64 *c) { for (int i = 0; i < 256; i++) c[i] = 0; for (u64 i = 0; i < n; i++) c[a[i]]++; u64 w = 0; for (int v = 0; v < 256; v++) for (u64 k = c[v]; k && w <= n; k--) a[w++] = (u8)v; }
u64 bad_ringput(u8 *b, u64 head, const u8 *s, u64 n) { for (u64 i = 0; i < n; i++) b[(head + i) % 4097] = s[i]; return head + n; }
void bad_move(u8 *d, u64 n, u64 from, u64 to, u64 k) { if (from > n || to > n || k > n + 1 - from || k > n - to) return; if (from < to) for (u64 i = k; i--;) d[to + i] = d[from + i]; else for (u64 i = 0; i < k; i++) d[to + i] = d[from + i]; }
