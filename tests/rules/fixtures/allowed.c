/* SPDX-License-Identifier: GPL-2.0-only */
/* Clean constructions. Every row of plan.md is used here, and nothing in
 * this file may be reported. */

int g_state;

static const int g_const = 1;
static const struct {
    int a;
    char *b;
} g_pair = { 1, 0 };
extern const char g_text[];
static const char *const g_names[] = { "a", "b" };

struct pair {
    int a;
};

struct callbacks {
    void (*fn)(void);
};
static const struct pair g_two = { 2 };

int declared(int a);

static void startup_alloc(void)
{
    char *p = malloc(8);
    free(p);
}

static void void_helper(void)
{
}

static int value_helper(int a)
{
    if (!V380_ASSERT(a > 0)) {
        return 0;
    }
    return a;
}

int main(int argc, char **argv)
{
    int total = 0;
    void_helper();
    (void)value_helper(1);
    total = value_helper(2);
    if (value_helper(3) > 0) {
        total++;
    }
    for (int i = 0; i < 4; i++) {
        total += i;
    }
    while (total < 20) {
        total += 2;
    }
    do {
        total--;
    } while (total > 8);
    switch (total) {
    case 1:
    case 2:
        total = value_helper(total);
        break;
    default:
        (void)value_helper(total);
        break;
    }
    int *p = &total;
    int product = total * (*p);
    char *const local[] = { "a", "b" };
    V380_ASSERT(total >= 0);
    return product + local[0][0] + argc + (argv != 0);
}
