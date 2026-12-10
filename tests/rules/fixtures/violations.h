/* SPDX-License-Identifier: GPL-2.0-only */
/* Rule 8: each marked directive breaks the preprocessor rules. */
#define HALF(n) ((n) / 2)                   // X8
#define GLUE a ## b                         // X8
#define V380_ASSERT(c, ...) c               // X8
#define V380_PRINTF_FMT(a, b) #a            // X8
#define V380_ASSERT(c) (V380_ASSERT(c) + 1) // X8
#define LIMIT LIMIT + 1                     // X8
#undef LIMIT                                // X8
#pragma once                                // X8
#if FLAG                                    // X8
#elif OTHER                                 // X8
#else                                       // X8
#endif
#ifdef AGAIN                                // X8
#endif
#error never                                // X8
