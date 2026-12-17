/* Loops that end early. From SSE4.1 on, gcc 15 -O3 vectorizes them: single turns up to an aligned address
   (counted by the low bits of the pointer), then whole vectors, n >> 2 of them, with the index kept in a
   vector register as well, and the rest one by one. */
typedef unsigned char u8; typedef unsigned u32; typedef unsigned long u64;

u64 find4(const u32 *a, u64 n, u32 x) { u64 i; for (i = 0; i < n; i++) if ((a[i] & 15) == (x & 15)) break; return i; }
u64 find8(const u64 *a, u64 n, u64 x) { u64 i; for (i = 0; i < n; i++) if (a[i] == x) break; return i; }
u64 find1(const u8 *a, u64 n, u8 x) { u64 i; for (i = 0; i < n; i++) if (a[i] == x) break; return i; }
int eq4(const u32 *a, const u32 *b, u64 n) { for (u64 i = 0; i < n; i++) if (a[i] != b[i]) return 0; return 1; }
long last8(const u64 *a, u64 n, u64 x) { long i; for (i = n - 1; i >= 0; i--) if (a[i] == x) break; return i; }
int sorted(const int *a, u64 n) { for (u64 i = 1; i < n; i++) if (a[i - 1] > a[i]) return 0; return 1; }
void upto(u32 *restrict d, const u32 *restrict s, u64 n) { for (u64 i = 0; i < n; i++) { if (!s[i]) break; d[i] = s[i]; } }

/* one element too many */
u64 bad_find4(const u32 *a, u64 n, u32 x) { u64 i; for (i = 0; i <= n; i++) if (a[i] == x) break; return i; }
long bad_last8(const u64 *a, u64 n, u64 x) { long i; for (i = n; i >= 0; i--) if (a[i] == x) break; return i; }
