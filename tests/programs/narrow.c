/* Functions with C int and unsigned arguments: only the low 32 bits of those
   registers are defined at entry (contracts in narrow.json use int32 / uint32). */

long isum(const int *a, int n) {
    long s = 0;
    for (int i = 0; i < n; i++) s += a[i];
    return s;
}

void ufill(unsigned char *p, unsigned n, unsigned char v) {
    for (unsigned i = 0; i < n; i++) p[i] = v;
}

long iget(const long *a, int n, int i) { return i >= 0 && i < n ? a[i] : -1; }

long uget(const long *a, unsigned n, unsigned i) { return i < n ? a[i] : -1; }

int icount(const unsigned char *s, int n, int c) {
    int k = 0;
    for (int i = 0; i < n; i++) if (s[i] == c) k++;
    return k;
}

void irev(long *a, int n) {
    for (int i = 0, j = n - 1; i < j; i++, j--) { long t = a[i]; a[i] = a[j]; a[j] = t; }
}

long ilast(const long *a, int n) { return n > 0 ? a[n - 1] : 0; }

__attribute__((noinline)) long at(const long *a, int i) { return a[i]; }

long both(const long *a, int n) { return n >= 2 ? at(a, 0) + at(a, n - 1) : 0; }
