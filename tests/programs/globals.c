/* Functions that use global data through rip-relative addresses (contracts in globals.json). */
typedef unsigned long u64;
static const int table[16] = {3, 1, 4, 1, 5, 9, 2, 6, 5, 3, 5, 8, 9, 7, 9, 3};
long counter;
long buf[32];

long lookup(u64 i) { return i < 16 ? table[i] : -1; }
void bump(void) { counter++; }
void clear_buf(void) { for (int i = 0; i < 32; i++) buf[i] = 0; }
long sum_buf(u64 n) { long s = 0; for (u64 i = 0; i < n; i++) s += buf[i]; return s; }
void greet(char *dst) { const char *m = "hello"; for (int i = 0; i < 6; i++) dst[i] = m[i]; }
__attribute__((noinline)) void fill8(long *p) { for (int i = 0; i < 8; i++) p[i] = i; }
void init(void) { fill8(buf); fill8(buf + 24); }
