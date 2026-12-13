/* Rarely run paths, which gcc -O2 and above moves into a separate "f.cold" symbol (contracts in cold.json). */
typedef unsigned long u64;
__attribute__((cold, noinline)) long slow(long x) { return x * 7 + 1; }
__attribute__((cold, noinline)) long fail(long code) { return -code; }

long csum(const long *a, u64 n)               /* the loop goes on in the cold part */
{
    long s = 0;
    for (u64 i = 0; i < n; i++) {
        if (a[i] < 0) s += slow(a[i]) + a[i];
        else s += a[i];
    }
    return s;
}
long checked_get(const long *a, u64 n, u64 i)  /* an error path that returns */
{
    if (i >= n) return fail(22);
    return a[i];
}
void cfill(long *a, u64 n, long v)             /* the cold part writes too */
{
    for (u64 i = 0; i < n; i++)
        a[i] = v < 0 ? slow(v) : v;
}
