/* SPDX-License-Identifier: MIT
 * Copyright (c) 2026
 */
#include "arm64_hook.h"

#if !defined(__APPLE__) || !defined(__aarch64__) || defined(__arm64e__)
#error "arm64_hook requires macOS ARM64, compiled with -arch arm64"
#endif

#include <errno.h>
#include <libkern/OSCacheControl.h>
#include <libproc.h>
#include <mach/arm/thread_status.h>
#include <mach/mach.h>
#include <mach/mach_time.h>
#include <mach/mach_vm.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/proc_info.h>
#include <unistd.h>

enum {
    PATCH_SIZE = 16,
    TRAMPOLINE_SIZE = 32,
    MAX_THREADS = 1024,
    STOP_WINDOW_MILLISECONDS = 100
};

static pthread_mutex_t hook_mutex = PTHREAD_MUTEX_INITIALIZER;
static uint8_t *trampoline_page;
static size_t trampoline_page_size;
static size_t trampoline_bytes_used;
/* A non-lazy import is already bound before any thread is suspended. */
static void (*volatile terminate_process)(int) = _exit;

typedef struct {
    thread_t port;
    uint64_t handle;
    bool suspended;
} SuspendedThread;

/* No allocation or user-space locks are allowed between suspend and resume. */
static bool same_threads(pid_t pid, const SuspendedThread *threads,
                         mach_msg_type_number_t count,
                         uint64_t handles[MAX_THREADS + 1])
{
    /* libproc reports thread_handle, not the system-wide thread_id. */
    int bytes = proc_pidinfo(pid, PROC_PIDLISTTHREADS, 0, handles,
                             (MAX_THREADS + 1) * (int)sizeof(*handles));
    if (bytes != (int)(count * sizeof(*handles)))
        return false;
    for (mach_msg_type_number_t index = 0; index < count; index++) {
        bool found = false;
        for (mach_msg_type_number_t other = 0; other < count; other++) {
            if (threads[index].handle == handles[other]) {
                found = true;
                break;
            }
        }
        if (!found)
            return false;
    }
    return true;
}

static bool entry_matches(const void *entry, const uint8_t expected[PATCH_SIZE])
{
    const volatile uint8_t *bytes = entry;
    for (size_t index = 0; index < PATCH_SIZE; index++)
        if (bytes[index] != expected[index])
            return false;
    return true;
}

/* Volatile stores prevent an out-of-line memcpy in the stopped window. */
static void write_entry(void *entry, const uint32_t words[PATCH_SIZE / 4])
{
    volatile uint32_t *destination = entry;
    for (size_t index = 0; index < PATCH_SIZE / 4; index++)
        destination[index] = words[index];
}

static void resume_threads(SuspendedThread *threads,
                           mach_msg_type_number_t count)
{
    bool failed = false;
    while (count) {
        SuspendedThread *thread = &threads[--count];
        if (thread->suspended) {
            kern_return_t status = thread_resume(thread->port);
            if (status != KERN_SUCCESS && status != KERN_TERMINATED)
                failed = true;
            thread->suspended = false;
        }
    }
    if (failed)
        terminate_process(127);
}

static int fail(int code, char *error, size_t capacity, const char *format, ...)
{
    if (error && capacity) {
        va_list arguments;
        va_start(arguments, format);
        vsnprintf(error, capacity, format, arguments);
        va_end(arguments);
    }
    return code;
}

static bool has_scratch_register(uint32_t instruction, bool pair, bool simd)
{
    unsigned base = (instruction >> 5) & 31;
    unsigned target = instruction & 31;
    unsigned second = (instruction >> 10) & 31;
    return base == 16 || (!simd && (target == 16 || (pair && second == 16)));
}

static bool relocatable(uint32_t instruction)
{
    /* NOP, BTI and stack-pointer-based PAC entry hints do not use the PC. */
    if (instruction == 0xd503201f || instruction == 0xd503233f ||
        instruction == 0xd503237f ||
        (instruction & 0xffffff3f) == 0xd503241f)
        return true;

    /* ADD/SUB immediate, including frame setup and stack allocation. */
    if ((instruction & 0x1f000000) == 0x11000000)
        return (instruction & 31) != 16 && ((instruction >> 5) & 31) != 16;

    /* Integer logical shifted-register instructions, including MOV aliases. */
    if ((instruction & 0x1f000000) == 0x0a000000)
        return (instruction & 31) != 16 && ((instruction >> 5) & 31) != 16 &&
               ((instruction >> 16) & 31) != 16;

    /* MOVN/MOVZ/MOVK with immediate operands. */
    if ((instruction & 0x1f800000) == 0x12800000)
        return (instruction & 31) != 16;

    /* Integer or SIMD register pairs, with immediate base-relative offsets. */
    if ((instruction & 0x3a000000) == 0x28000000)
        return !has_scratch_register(instruction, true,
                                     (instruction & (1u << 26)) != 0);

    /* Integer/SIMD loads and stores with unsigned immediate offsets. */
    if ((instruction & 0x3b000000) == 0x39000000)
        return !has_scratch_register(instruction, false,
                                     (instruction & (1u << 26)) != 0);

    /* Unscaled/pre-index/post-index immediate loads and stores. */
    if ((instruction & 0x3b200000) == 0x38000000)
        return !has_scratch_register(instruction, false,
                                     (instruction & (1u << 26)) != 0);

    /* Everything else, including all PC-relative instructions, is rejected. */
    return false;
}

static void absolute_jump(uint8_t output[PATCH_SIZE], const void *destination)
{
    const uint32_t instructions[2] = { 0x58000050, 0xd61f0200 };
    uint64_t address = (uint64_t)(uintptr_t)destination;
    memcpy(output, instructions, sizeof(instructions));
    memcpy(output + sizeof(instructions), &address, sizeof(address));
}

static int reserve_trampoline(uint8_t **result, char *error, size_t capacity)
{
    if (!trampoline_page) {
        long page_size = sysconf(_SC_PAGESIZE);
        if (page_size <= 0)
            return fail(EINVAL, error, capacity, "Cannot determine page size");
        trampoline_page_size = (size_t)page_size;
        void *mapping = mmap(NULL, trampoline_page_size,
                             PROT_READ | PROT_WRITE | PROT_EXEC,
                             MAP_PRIVATE | MAP_ANON | MAP_JIT, -1, 0);
        if (mapping == MAP_FAILED)
            return fail(errno, error, capacity, "MAP_JIT allocation failed: %s",
                        strerror(errno));
        trampoline_page = mapping;
    }
    if (trampoline_page_size - trampoline_bytes_used < TRAMPOLINE_SIZE)
        return fail(ENOSPC, error, capacity, "Trampoline page is full");
    *result = trampoline_page + trampoline_bytes_used;
    trampoline_bytes_used += TRAMPOLINE_SIZE;
    return 0;
}

static int patch_while_suspended(void *entry,
                                 const uint8_t saved[PATCH_SIZE],
                                 const uint8_t branch[PATCH_SIZE],
                                 mach_vm_address_t page_start,
                                 mach_vm_size_t span, vm_prot_t protection,
                                 void *trampoline, void **original,
                                 char *error, size_t error_capacity)
{
    SuspendedThread threads[MAX_THREADS] = {0};
    uint64_t handles[MAX_THREADS + 1] = {0};
    uint32_t saved_words[PATCH_SIZE / 4], branch_words[PATCH_SIZE / 4];
    memcpy(saved_words, saved, PATCH_SIZE);
    memcpy(branch_words, branch, PATCH_SIZE);
    thread_act_array_t ports = NULL;
    mach_msg_type_number_t count = 0;
    task_t task = mach_task_self();
    thread_t self = mach_thread_self();
    pid_t pid = getpid();
    kern_return_t status = KERN_SUCCESS;
    const char *reason = "Cannot read the Mach timebase before suspension";
    int code = EBUSY;
    bool suspended = false;
    mach_timebase_info_data_t timebase;
    status = mach_timebase_info(&timebase);
    if (status != KERN_SUCCESS || !timebase.numer || !timebase.denom)
        goto cleanup;
    uint64_t timeout = ((uint64_t)STOP_WINDOW_MILLISECONDS * 1000000 *
                        timebase.denom) / timebase.numer;
    reason = "Cannot enumerate startup threads before suspension";
    status = task_threads(task, &ports, &count);
    if (status != KERN_SUCCESS)
        goto cleanup;
    if (!count || count > MAX_THREADS) {
        reason = "Thread count exceeds the safe startup limit";
        goto cleanup;
    }
    bool found_self = false;
    for (mach_msg_type_number_t index = 0; index < count; index++) {
        threads[index].port = ports[index];
        thread_identifier_info_data_t identity;
        mach_msg_type_number_t identity_count = THREAD_IDENTIFIER_INFO_COUNT;
        reason = "Cannot read a startup thread identity before suspension";
        status = thread_info(ports[index], THREAD_IDENTIFIER_INFO,
                             (thread_info_t)&identity, &identity_count);
        if (status != KERN_SUCCESS)
            goto cleanup;
        if (!identity.thread_handle) {
            reason = "A startup thread has no libproc handle";
            goto cleanup;
        }
        threads[index].handle = identity.thread_handle;
        for (mach_msg_type_number_t other = 0; other < index; other++) {
            if (threads[other].handle == threads[index].handle) {
                reason = "Startup thread handles are not unique";
                goto cleanup;
            }
        }
        if (ports[index] == self)
            found_self = true;
    }
    if (!found_self || !same_threads(pid, threads, count, handles)) {
        reason = "Thread list changed before suspension";
        goto cleanup;
    }

    /* Resolve imports and initialize MIG reply state while all threads run. */
    (void)thread_suspend(MACH_PORT_NULL);
    (void)thread_resume(MACH_PORT_NULL);
    arm_thread_state64_t state;
    mach_msg_type_number_t state_count = ARM_THREAD_STATE64_COUNT;
    reason = "Cannot read the installer ARM64 state before suspension";
    status = thread_get_state(self, ARM_THREAD_STATE64,
                              (thread_state_t)&state, &state_count);
    if (status != KERN_SUCCESS)
        goto cleanup;
    /* Bind the MIG wrapper without changing the packed executable mapping.
     * Its existing maximum protection can reject even a no-op protect until
     * the actual VM_PROT_COPY operation creates the private code page. */
    (void)mach_vm_protect(task, 0, 0, FALSE, VM_PROT_NONE);
    uint64_t started = mach_absolute_time();

    /* From here to resume_threads: no allocation, logging or user locks. */
    suspended = true;
    for (mach_msg_type_number_t index = 0; index < count; index++) {
        if (threads[index].port == self)
            continue;
        if (mach_absolute_time() - started > timeout) {
            reason = "Thread suspension exceeded the startup time budget";
            goto cleanup;
        }
        status = thread_suspend(threads[index].port);
        if (status != KERN_SUCCESS) {
            reason = "Cannot suspend a startup thread";
            goto cleanup;
        }
        threads[index].suspended = true;
        state_count = ARM_THREAD_STATE64_COUNT;
        status = thread_get_state(threads[index].port, ARM_THREAD_STATE64,
                                  (thread_state_t)&state, &state_count);
        if (status != KERN_SUCCESS) {
            reason = "Cannot inspect a suspended startup thread";
            goto cleanup;
        }
        uintptr_t pc = (uintptr_t)arm_thread_state64_get_pc(state);
        if (pc >= (uintptr_t)entry && pc - (uintptr_t)entry < PATCH_SIZE) {
            reason = "A suspended thread is executing the hook entry";
            goto cleanup;
        }
    }
    if (!same_threads(pid, threads, count, handles)) {
        reason = "Thread list changed during suspension";
        goto cleanup;
    }
    if (mach_absolute_time() - started > timeout) {
        reason = "Thread suspension exceeded the startup time budget";
        goto cleanup;
    }
    if (!entry_matches(entry, saved)) {
        reason = "Hook entry changed during preparation";
        code = EINVAL;
        goto cleanup;
    }
    status = mach_vm_protect(task, page_start, span, FALSE,
                            VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
    if (status != KERN_SUCCESS) {
        reason = "Cannot make the hook entry writable";
        code = EACCES;
        goto cleanup;
    }
    *original = trampoline;
    atomic_thread_fence(memory_order_release);
    write_entry(entry, branch_words);
    sys_icache_invalidate(entry, PATCH_SIZE);
    status = mach_vm_protect(task, page_start, span, FALSE, protection);
    if (status != KERN_SUCCESS) {
        /* Do not resume any thread with an unverified code-page protection. */
        if (mach_vm_protect(task, page_start, span, FALSE,
                            VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY)
                != KERN_SUCCESS)
            terminate_process(127);
        write_entry(entry, saved_words);
        sys_icache_invalidate(entry, PATCH_SIZE);
        if (mach_vm_protect(task, page_start, span, FALSE, protection)
                != KERN_SUCCESS)
            terminate_process(127);
        reason = "Restored entry bytes after executable protection failure";
        code = EACCES;
        goto cleanup;
    }
    code = 0;

cleanup:
    if (suspended)
        resume_threads(threads, count);
    /* Formatting and Mach port/VM cleanup happen only after all resumes. */
    if (ports) {
        for (mach_msg_type_number_t index = 0; index < count; index++)
            mach_port_deallocate(task, ports[index]);
        mach_vm_deallocate(task, (mach_vm_address_t)(uintptr_t)ports,
                            (mach_vm_size_t)count * sizeof(*ports));
    }
    if (self != MACH_PORT_NULL)
        mach_port_deallocate(task, self);
    if (code)
        return fail(code, error, error_capacity, "%s (Mach status %d)",
                    reason, status);
    return 0;
}

int arm64_hook_install(void *entry, const uint8_t expected[16],
                       void *replacement, void **original,
                       char *error, size_t error_capacity)
{
    if (original)
        *original = NULL;
    if (error && error_capacity)
        error[0] = '\0';
    if (!entry || !expected || !replacement || !original ||
        ((uintptr_t)entry & 3) != 0)
        return fail(EINVAL, error, error_capacity, "Invalid hook arguments");

    int code = pthread_mutex_lock(&hook_mutex);
    if (code)
        return fail(code, error, error_capacity, "Cannot lock hook installer");

    mach_vm_address_t region = (mach_vm_address_t)(uintptr_t)entry;
    mach_vm_size_t region_size = 0;
    vm_region_basic_info_data_64_t info;
    mach_msg_type_number_t info_count = VM_REGION_BASIC_INFO_COUNT_64;
    mach_port_t object = MACH_PORT_NULL;
    kern_return_t status = mach_vm_region(mach_task_self(), &region, &region_size,
                                          VM_REGION_BASIC_INFO_64,
                                          (vm_region_info_t)&info, &info_count,
                                          &object);
    if (object != MACH_PORT_NULL)
        mach_port_deallocate(mach_task_self(), object);
    uintptr_t start = (uintptr_t)entry;
    if (status != KERN_SUCCESS || region > start ||
        region_size < PATCH_SIZE || start - region > region_size - PATCH_SIZE ||
        !(info.protection & VM_PROT_READ) ||
        !(info.protection & VM_PROT_EXECUTE)) {
        code = fail(EACCES, error, error_capacity,
                    "Hook entry is not in one readable executable region");
        goto done;
    }

    uint8_t saved[PATCH_SIZE];
    memcpy(saved, entry, PATCH_SIZE);
    if (memcmp(saved, expected, PATCH_SIZE) != 0) {
        code = fail(EINVAL, error, error_capacity, "Hook entry bytes differ");
        goto done;
    }
    for (size_t offset = 0; offset < PATCH_SIZE; offset += sizeof(uint32_t)) {
        uint32_t instruction;
        memcpy(&instruction, saved + offset, sizeof(instruction));
        if (!relocatable(instruction)) {
            code = fail(ENOTSUP, error, error_capacity,
                        "Unsupported entry instruction 0x%08x at +%zu",
                        instruction, offset);
            goto done;
        }
    }

    uint8_t *trampoline = NULL;
    code = reserve_trampoline(&trampoline, error, error_capacity);
    if (code)
        goto done;
    uint8_t jump_back[PATCH_SIZE];
    absolute_jump(jump_back, (uint8_t *)entry + PATCH_SIZE);
    if (pthread_jit_write_protect_supported_np())
        pthread_jit_write_protect_np(0);
    memcpy(trampoline, saved, PATCH_SIZE);
    memcpy(trampoline + PATCH_SIZE, jump_back, PATCH_SIZE);
    sys_icache_invalidate(trampoline, TRAMPOLINE_SIZE);
    if (pthread_jit_write_protect_supported_np())
        pthread_jit_write_protect_np(1);

    size_t page_size = trampoline_page_size;
    mach_vm_address_t page_start = start & ~((uintptr_t)page_size - 1);
    mach_vm_size_t span = ((start + PATCH_SIZE + page_size - 1) &
                          ~((uintptr_t)page_size - 1)) - page_start;
    uintptr_t installer = (uintptr_t)(void *)arm64_hook_install;
    if (installer >= page_start && installer - page_start < span) {
        code = fail(EINVAL, error, error_capacity,
                    "Installer and target share a page; use a separate dylib");
        goto done;
    }
    uint8_t branch[PATCH_SIZE];
    absolute_jump(branch, replacement);
    code = patch_while_suspended(entry, saved, branch, page_start, span,
                                 info.protection, trampoline, original,
                                 error, error_capacity);

done:
    if (code && original) *original = NULL;
    pthread_mutex_unlock(&hook_mutex);
    return code;
}
