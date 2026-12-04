// SPDX-License-Identifier: LGPL-2.1-or-later

#include <stddef.h>

void unresolved_fault(void)
{
    volatile int *address = NULL;
    *address = 42;
}
