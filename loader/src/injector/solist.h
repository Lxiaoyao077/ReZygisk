#ifndef SOLIST_H
#define SOLIST_H

#include <stdbool.h>
#include <stddef.h>

/* INFO: The layout is private to bionic; the linker hands the address out as
          an opaque handle and resolves it again inside dlclose. */
typedef void SoInfo;

/* INFO: bionic publishes a handle by pointing at the soinfo itself. The
          linker's solist walks that structure, so a loaded injector is visible
          to dl_iterate_phdr until its soinfo is taken off the list.
*/
bool solist_drop_so_path(void *lib_memory);

/* INFO: dlopen and dlclose bump two linker counters. Every load this process
          performed without the linker, plus every drop below, is subtracted so
          the counts match what the application itself did.
*/
void solist_reset_counters(size_t libs_loaded);

#endif /* SOLIST_H */
