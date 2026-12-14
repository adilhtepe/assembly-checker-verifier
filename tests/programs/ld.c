/* long double: what the compilers do with x87 (contracts in ld.json). */
typedef unsigned long u64;

long double ldsum(const long double *a, u64 n) { long double s = 0; for (u64 i = 0; i < n; i++) s += a[i]; return s; }
void ldscale(long double *a, u64 n, const long double *k) { for (u64 i = 0; i < n; i++) a[i] *= *k; }
void widen(long double *out, const double *a, u64 n) { for (u64 i = 0; i < n; i++) out[i] = a[i]; }
void narrow(float *out, const long double *a, u64 n) { for (u64 i = 0; i < n; i++) out[i] = (float)a[i]; }
long double mean(const long *a, u64 n) { long double s = 0; for (u64 i = 0; i < n; i++) s += a[i]; return n ? s / n : s; }
void round_all(long *out, const long double *a, u64 n) { for (u64 i = 0; i < n; i++) out[i] = (long)a[i]; }
void to_ints(int *out, const long double *a, u64 n) { for (u64 i = 0; i < n; i++) out[i] = (int)a[i]; }
long count_above(const long double *a, u64 n, const long double *x) { long c = 0; for (u64 i = 0; i < n; i++) c += a[i] > *x; return c; }
long double ldmax(const long double *a, u64 n) { long double m = a[0]; for (u64 i = 1; i < n; i++) if (a[i] > m) m = a[i]; return m; }
long double horner(const long double *c, u64 n, const long double *x) { long double r = 0; for (u64 i = n; i > 0; i--) r = r * *x + c[i - 1]; return r; }
