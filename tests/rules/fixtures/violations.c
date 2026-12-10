/* SPDX-License-Identifier: GPL-2.0-only */
/* Every line marked "// Xn" must be reported for rule n; a finding on an
 * unmarked line is a false positive. */

#include <setjmp.h>
#if FLAG                                   // X8
#endif

int g_mutable = 1;                         // X6
extern int g_extern;                       // X6
static struct pair { int a; } s_object;    // X6
typedef struct pair *pair_ref;             // X9
static const int g_ok = 1;

int value(int a)
{
    return a;
}

void void_fn(void)
{
}

void jumps(void)
{
    jmp_buf env;
    goto done;                             // X1
    if (setjmp(env) != 0) {                // X1
        return;
    }
done:
    return;
}

void ping(void)                            // X1
{
    pong();
}

void pong(void)                            // X1
{
    ping();
}

void loops(void)
{
    int i = 0;
    for (;;) {                             // X2
        break;
    }
    while (1) {                            // X2
        i++;
    }
    while (true) {                         // X2
        break;
    }
    do {
        i--;
    } while (i > 4);
    for (i = 0; i < 4; i++) {
    }
}

void heap(void)
{
    int *p = 0;
    free(p);                               // X3
    p = malloc(8);                         // X3
    p = calloc(1u, 8u);                    // X3
}

void pointers(void)
{
    char **pp = 0;                         // X9
    const uint8_t *const *pp2 = 0;         // X9
    int (*fp)(int);                        // X9
    int a = 1;
    char *p = 0;
    const char *const q = 0;
    int product = a * (int)(*p);
}

int not_main(char **argv)                  // X9
{
    (void)argv;
    return 0;
}

void discards(void)
{
    int x = 0;
    value(1);                              // X7
    (value(2));                            // X7
    unknown_lib();                         // X7
    (void)value(3);
    x = value(4);
    if (value(5) > 0) {
        x = 1;
    }
    switch (x) {
    case 0:
        value(6);                          // X7
        break;
    default:
        break;
    }
    do
        value(7);                          // X7
    while (0);
    if (x == 0)
        value(8);                          // X7
    else
        (void)value(9);
    void_fn();
    V380_ASSERT(x == 0);
}
