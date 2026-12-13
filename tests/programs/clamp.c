/* Loop bounds chosen as the smaller of two (a cmov): contracts in clamp.json. */
typedef unsigned long u64;
long mdot(const long *a, u64 na, const long *b, u64 nb)
{
    u64 n = na < nb ? na : nb;
    long s = 0;
    for (u64 i = 0; i < n; i++) s += a[i] * b[i];
    return s;
}
long head32(const long *a, u64 n)
{
    if (n > 32) n = 32;
    long s = 0;
    for (u64 i = 0; i < n; i++) s += a[i];
    return s;
}
void copy_min(long *d, u64 nd, const long *s, u64 ns)
{
    u64 n = nd < ns ? nd : ns;
    for (u64 i = 0; i < n; i++) d[i] = s[i];
}
