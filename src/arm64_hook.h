/* SPDX-License-Identifier: MIT
 * Copyright (c) 2026
 */
#ifndef RETAIL_SNIFFER_ARM64_HOOK_H
#define RETAIL_SNIFFER_ARM64_HOOK_H

#include <stddef.h>
#include <stdint.h>

/*
 * Install during controlled startup, before login can use the target. The
 * replacement must have the original function's complete ABI.
 *
 * Existing threads are suspended only for the code-page update. Their ARM64
 * PCs and the thread list are checked, and a busy entry aborts without changes.
 * Allocation, logging and lock acquisition happen outside this bounded window.
 * This is not a general live-process patcher: a thread snapshot cannot prevent
 * the kernel or an external controller from creating a thread after the final
 * check. Do not install while other code may create users of the target.
 *
 * All 16 expected bytes must match. Only conservative, position-independent
 * entry instructions are accepted. Both jumps use ABI scratch register x16.
 * Entry instructions using x16 are rejected. The returned trampoline remains
 * allocated until process exit. ARM64e is unsupported.
 * Keep the installer in a separate image from the target (for example, in a
 * dylib) so its executing code cannot share a page made temporarily writable.
 *
 * Returns zero on success, or an errno value with a diagnostic in error.
 * On success, *original points to the callable trampoline. On failure it is
 * NULL. Never unload this implementation while an installed hook is active.
 * If restoring executable page protection or resuming a live thread fails,
 * the process exits immediately rather than continuing in a corrupt state.
 */
int arm64_hook_install(void *entry, const uint8_t expected[16],
                       void *replacement, void **original,
                       char *error, size_t error_capacity);

#endif
