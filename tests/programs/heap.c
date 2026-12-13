/* Functions on linked structures and arrays of pointers (contracts and types in heap.json). */
typedef unsigned long u64;
struct node { long val; struct node *next; };
struct pair { struct node *a, *b; };

long list_sum(const struct node *p) { long s = 0; for (; p; p = p->next) s += p->val; return s; }
long list_len(const struct node *p) { long n = 0; while (p) { n++; p = p->next; } return n; }
void list_clear(struct node *p) { for (; p; p = p->next) p->val = 0; }
long first_bytes(char **rows, u64 n) { long s = 0; for (u64 i = 0; i < n; i++) s += rows[i][0] + rows[i][7]; return s; }
void push(struct node *head, struct node *fresh) { fresh->next = head->next; head->next = fresh; }
long second(const struct node *p) { return p->next ? p->next->val : -1; }
void swap_pair(struct pair *q) { struct node *t = q->a; q->a = q->b; q->b = t; }
long nth(const struct node *p, u64 n) { for (; p && n; n--) p = p->next; return p ? p->val : -1; }
