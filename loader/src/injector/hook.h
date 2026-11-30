#ifndef HOOK_H
#define HOOK_H

#include <stddef.h>

extern void *start_addr;
extern size_t block_size;

void hook_functions(void);

#endif /* HOOK_H */
