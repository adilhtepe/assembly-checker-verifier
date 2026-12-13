/* Switch statements compiled to jump tables (contracts in switch.json). */
typedef unsigned long u64;

long dispatch(u64 k, const long *a) {
    switch (k) {
    case 0: return a[0];
    case 1: return a[1] + 1;
    case 2: return a[2] * 3;
    case 3: return a[3] - 7;
    case 4: return a[4] ^ 5;
    case 5: return a[5] + a[0];
    default: return a[6] - a[1];
    }
}

int classify(int c, int *counts) {
    switch (c) {
    case 'a': case 'e': case 'i': case 'o': case 'u': counts[0]++; return 1;
    case ' ': case '\t': case '\n': counts[1]++; return 2;
    case '0': case '1': case '2': case '3': case '4': case '5': counts[2]++; return 3;
    case '.': case ',': case ';': counts[3]++; return 4;
    default: counts[4]++; return 0;
    }
}

/* A switch inside a loop: the byte tested in memory, then read again as the index. */
long interp(const unsigned char *ops, u64 n, long *regs)
{
    long x = 0;
    for (u64 i = 0; i < n; i++) {
        switch (ops[i]) {
        case 0: x += 1; break;
        case 1: x *= 3; break;
        case 2: x -= regs[0]; break;
        case 3: regs[1] = x; break;
        case 4: x ^= regs[2]; break;
        case 5: x = regs[3]; break;
        case 6: regs[0] += x; break;
        default: x = -x; break;
        }
    }
    return x;
}
