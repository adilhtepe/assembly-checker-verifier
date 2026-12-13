/* Floating point and vectors: built without -mgeneral-regs-only (contracts in fp.json). */
typedef unsigned long u64;

double dsum(const double *a, u64 n) { double s = 0; for (u64 i = 0; i < n; i++) s += a[i]; return s; }
void dscale(double *a, u64 n, double k) { for (u64 i = 0; i < n; i++) a[i] *= k; }
long count_pos(const double *a, u64 n) { long c = 0; for (u64 i = 0; i < n; i++) c += a[i] > 0; return c; }
void iadd(int *d, const int *a, const int *b, u64 n) { for (u64 i = 0; i < n; i++) d[i] = a[i] + b[i]; }
void trunc_all(long *out, const double *a, u64 n) { for (u64 i = 0; i < n; i++) out[i] = (long)a[i]; }
float fmax_of(const float *a, u64 n) { float m = a[0]; for (u64 i = 1; i < n; i++) if (a[i] > m) m = a[i]; return m; }
void bcopy16(unsigned char *d, const unsigned char *s, u64 n) { for (u64 i = 0; i < n; i++) d[i] = s[i] ^ 0x5a; }
double dot3(const double *a, const double *b) { return a[0] * b[0] + a[1] * b[1] + a[2] * b[2]; }
