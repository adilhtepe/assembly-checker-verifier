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
