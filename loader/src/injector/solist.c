#include <dlfcn.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include "elf_util.h"
#include "logging.h"
#include "solist.h"

/* INFO: Android names some linker symbols with a version suffix, so a lookup
          by prefix is the only form that survives across releases. The size
          field's offset is where the heuristic below finds it; the fallback is
          the layout of the 64-bit Android 15 linker. */
#ifdef __LP64__
  static size_t solist_size_offset = 0x18;
#else
  static size_t solist_size_offset = 0xc;
#endif

static bool heuristics_done = false;
static SoInfo *(*find_containing_library)(const void *) = NULL;
static size_t *g_module_load_counter = NULL;
static size_t *g_module_unload_counter = NULL;

struct pdg {
  void (*ctor)(void);
  void (*dtor)(void);
};

static struct pdg pdg = { 0 };

static bool pdg_setup(ElfImg *linker) {
  pdg.ctor = (void (*)(void))getSymbAddress(linker, "__dl__ZN18ProtectedDataGuardC2Ev");
  if (!pdg.ctor) pdg.ctor = (void (*)(void))getSymbAddress(linker, "__dl__ZN18ProtectedDataGuardC1Ev");

  pdg.dtor = (void (*)(void))getSymbAddress(linker, "__dl__ZN18ProtectedDataGuardD2Ev");
  if (!pdg.dtor) pdg.dtor = (void (*)(void))getSymbAddress(linker, "__dl__ZN18ProtectedDataGuardD1Ev");

  return pdg.ctor != NULL && pdg.dtor != NULL;
}

static bool solist_init(void) {
  #ifdef __LP64__
    ElfImg *linker = ElfImg_create("/system/bin/linker64", NULL);
  #else
    ElfImg *linker = ElfImg_create("/system/bin/linker", NULL);
  #endif

  if (!linker) {
    LOGE("Failed to load linker");

    return false;
  }

  bool ok = false;

  do {
    if (!pdg_setup(linker)) {
      LOGE("Failed to set up ProtectedDataGuard");

      break;
    }

    /* INFO: A value, not an address of a function: reading it gives the
              soinfo of the main executable, from which the layout is probed. */
    void *somain = getSymbValueByPrefix(linker, "__dl__ZL6somain");
    if (!somain) {
      LOGE("Failed to find somain in the linker");

      break;
    }

    find_containing_library = (SoInfo *(*)(const void *))getSymbAddress(linker, "__dl__Z23find_containing_libraryPKv");
    if (!find_containing_library) {
      LOGE("Failed to find find_containing_library in the linker");

      break;
    }

    g_module_load_counter = (size_t *)getSymbAddress(linker, "__dl__ZL21g_module_load_counter");
    g_module_unload_counter = (size_t *)getSymbAddress(linker, "__dl__ZL23g_module_unload_counter");

    /* INFO: The size sits among the first fields and is the only one in that
              range large enough to be a mapping length. Finding it here keeps
              the offset right on releases that added fields before it. */
    for (size_t i = 0; i < 1024 / sizeof(void *); i++) {
      size_t candidate = *(size_t *)((uintptr_t)somain + i * sizeof(void *));
      if (candidate > 0x100 && candidate < 0x100000) {
        solist_size_offset = i * sizeof(void *);

        break;
      }
    }

    LOGD("solist size offset %zu", solist_size_offset);

    ok = true;
  } while (false);

  ElfImg_destroy(linker);
  heuristics_done = true;

  return ok;
}

bool solist_drop_so_path(void *lib_memory) {
  if (!heuristics_done && !solist_init()) {
    LOGE("Failed to initialize solist");

    return false;
  }

  SoInfo *found = find_containing_library(lib_memory);
  if (!found) {
    LOGE("Could not find the containing soinfo for %p", lib_memory);

    return false;
  }

  /* INFO: Zeroing the size makes the linker skip munmap on dlclose, so the
              running library keeps its mappings while its soinfo leaves the
              list. The guard has to be opened around the write. */
  pdg.ctor();
  *(size_t *)((uintptr_t)found + solist_size_offset) = 0;
  pdg.dtor();

  if (dlclose(found) == -1) {
    LOGE("Failed to drop the injector soinfo: %s", dlerror());

    return false;
  }

  LOGD("Dropped the injector soinfo at %p", (void *)found);

  return true;
}

void solist_reset_counters(size_t libs_loaded) {
  if (!heuristics_done && !solist_init()) {
    LOGE("Failed to initialize solist");

    return;
  }

  /* INFO: Not every release exports these; their absence is harmless. */
  if (!g_module_load_counter || !g_module_unload_counter) return;

  if (*g_module_load_counter >= libs_loaded) *g_module_load_counter -= libs_loaded;
  if (*g_module_unload_counter >= libs_loaded) *g_module_unload_counter -= libs_loaded;
}
