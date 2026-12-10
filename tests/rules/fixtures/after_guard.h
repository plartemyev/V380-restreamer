/* SPDX-License-Identifier: GPL-2.0-only */
/* Rule 8: code after the guard's #endif. */
#ifndef AFTER_GUARD_H                      // X8
#define AFTER_GUARD_H
int guarded(void);
#endif /* AFTER_GUARD_H */
int late(void);
