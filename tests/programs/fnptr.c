/* Calls through function pointers (types and contracts in fnptr.json). */
typedef unsigned long u64;
typedef long (*unop)(long);
typedef long (*reader)(const long *);
struct handler { unop fn; long arg; };

__attribute__((noinline)) long twice(long x) { return 2 * x; }
__attribute__((noinline)) long negate(long x) { return -x; }
__attribute__((noinline)) long first(const long *p) { return p[0]; }
__attribute__((noinline)) long last2(const long *p) { return p[1]; }

void map(long *a, u64 n, unop f) { for (u64 i = 0; i < n; i++) a[i] = f(a[i]); }
long run(const struct handler *h) { return h->fn(h->arg); }
long pick(long which, long x) { unop f = which ? twice : negate; return f(x); }
long read_pair(const long *p, reader r) { return r(p) + r(p); }
void install(struct handler *h, long which) { h->fn = which ? twice : negate; }
long call_opt(unop f, long x) { return f ? f(x) : x; }
