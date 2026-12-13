/* Buffers whose length is kept in another field of a record (contracts and types in fields.json). */
typedef unsigned long u64;
struct vec { long *data; u64 len; };
struct bytes { unsigned char *p; unsigned n; int tag; };   /* a 32-bit length */
struct two { long *xs; const long *ys; u64 n; };           /* two buffers, one length */

long vsum(const struct vec *v) { long s = 0; for (u64 i = 0; i < v->len; i++) s += v->data[i]; return s; }
long vlast(const struct vec *v) { return v->len ? v->data[v->len - 1] : -1; }
long vget(const struct vec *v, u64 i) { return i < v->len ? v->data[i] : 0; }
void vclear(struct vec *v) { for (u64 i = 0; i < v->len; i++) v->data[i] = 0; }
long vsum_ptr(const struct vec *v)
{
    long s = 0;
    for (const long *p = v->data, *e = p + v->len; p < e; p++) s += *p;
    return s;
}
long vdot(const struct vec *a, const struct vec *b)
{
    if (a->len != b->len) return 0;
    long s = 0;
    for (u64 i = 0; i < a->len; i++) s += a->data[i] * b->data[i];
    return s;
}
long vtwice(const struct vec *v) { return vsum(v) + vlast(v); }
int bcount(const struct bytes *b, int c) { int n = 0; for (unsigned i = 0; i < b->n; i++) n += b->p[i] == c; return n; }
void tadd(struct two *t) { for (u64 i = 0; i < t->n; i++) t->xs[i] += t->ys[i]; }

/* Records reached through read-only pointer fields: each is one record, whose buffer may be used. */
struct pair { const struct vec *a, *b; };
struct box { const struct pair *p; long k; };
long psum(const struct pair *p) { return vsum(p->a) + vsum(p->b); }
long pdot(const struct pair *p)
{
    long s = 0;
    u64 n = p->a->len;
    if (n != p->b->len) return 0;
    for (u64 i = 0; i < n; i++) s += p->a->data[i] * p->b->data[i];
    return s;
}
long bsum(const struct box *b)
{
    long s = 0;
    for (u64 i = 0; i < b->p->a->len; i++) s += b->k * b->p->a->data[i];
    return s;
}
