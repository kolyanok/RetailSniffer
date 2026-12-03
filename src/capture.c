/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "arm64_hook.h"
#include "pkt_writer.h"
#include <CoreFoundation/CoreFoundation.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>

void *send_original;
void *receive_original;
extern void send_gateway(void);
extern void receive_gateway(void);
static const uint8_t send_entry[16] = {
    0xff,0x43,0x02,0xd1,0xfc,0x6f,0x03,0xa9,0xfa,0x67,0x04,0xa9,0xf8,0x5f,0x05,0xa9
};
static const uint8_t receive_entry[16] = {
    0xff,0x43,0x06,0xd1,0xfc,0x6f,0x14,0xa9,0xf8,0x5f,0x15,0xa9,0xf6,0x57,0x16,0xa9
};
static const uintptr_t send_va = 0x1010b67b8ULL;
static const uintptr_t receive_va = 0x1010b6f4cULL;
static intptr_t image_slide;
static PktWriter writer;
static atomic_bool recording;
static atomic_bool reported_error;
static atomic_bool hooks_ready;
static atomic_uint_fast64_t packets_written;
static _Atomic(const char *) current_error;
static pthread_rwlock_t capture_lock = PTHREAD_RWLOCK_INITIALIZER;
static int log_fd = -1;
static _Thread_local unsigned callback_depth;
static _Thread_local uint8_t *packet_copy;
static _Thread_local size_t packet_capacity;
static int64_t monotonic_milliseconds(void);

static void event(const char *message)
{
    if (log_fd >= 0) {
        (void)write(log_fd, message, strlen(message));
        (void)write(log_fd, "\n", 1);
    }
}
static int read_memory(uintptr_t address, void *buffer, size_t length)
{
    mach_vm_size_t copied = 0;
    if (!address || length > UINTPTR_MAX - address) return 0;
    return mach_vm_read_overwrite(mach_task_self(), address, length,
        (mach_vm_address_t)buffer, &copied) == KERN_SUCCESS && copied == length;
}

/* Snapshot contains x0..x30 and NZCV. Q0..Q31 start at offset 0x100. */
void capture_registers(const uint64_t *registers, unsigned direction)
{
    if (callback_depth) return;
    callback_depth++;
    if (direction > 1) {
        callback_depth--;
        return;
    }
    if (pthread_rwlock_rdlock(&capture_lock)) {
        callback_depth--;
        return;
    }
    if (!atomic_load_explicit(&recording, memory_order_acquire)) goto done;
    uintptr_t data;
    uint32_t size, connection = UINT32_MAX;
    if (direction == PKT_CLIENT_TO_SERVER) {
        struct {
            uint64_t vtable, buffer;
            uint32_t capacity, size, read_position;
        } store;
        uint32_t state = 0;
        if (!read_memory(registers[0] + 0xb0, &state, sizeof(state)) || state != 5 ||
            !read_memory(registers[1], &store, sizeof(store)) ||
            store.size < store.read_position || store.capacity < store.size ||
            store.buffer > UINTPTR_MAX - store.read_position) goto done;
        data = store.buffer + store.read_position;
        size = store.size - store.read_position;
        if ((uint32_t)registers[2] < 2) connection = (uint32_t)registers[2];
    } else {
        for (unsigned index = 0; index < 4; index++) {
            uintptr_t pointer;
            if (read_memory(registers[0] + 0x1b8 + index * 8, &pointer, sizeof(pointer)) &&
                pointer == registers[1]) {
                connection = index;
                break;
            }
        }
        uint32_t flags = 0;
        if (connection == UINT32_MAX ||
            !read_memory(registers[0] + 0x248 + connection * 0x148, &flags, sizeof(flags)) ||
            !(flags & 1)) goto done;
        data = registers[3];
        size = (uint32_t)registers[4];
    }
    if (size < 4 || size > PKT_MAX_PAYLOAD + 4) goto done;
    if (packet_capacity < size) {
        void *grown = realloc(packet_copy, size);
        if (!grown) goto done;
        packet_copy = grown;
        packet_capacity = size;
    }
    if (!read_memory(data, packet_copy, size)) goto done;
    uint32_t opcode;
    memcpy(&opcode, packet_copy, sizeof(opcode));
    /* HandleData recursively calls itself for the decoded inner messages. */
    if (direction == PKT_SERVER_TO_CLIENT && (opcode == 0x4e000d || opcode == 0x4e000e)) goto done;
    int result = pkt_writer_write(&writer, (PktDirection)direction, opcode,
        packet_copy + 4, size - 4, connection);
    if (!result) {
        atomic_fetch_add_explicit(&packets_written, 1, memory_order_relaxed);
    } else {
        if (!atomic_exchange(&reported_error, 1))
            event("ERROR capture stopped because the PKT file could not be written.");
        atomic_store_explicit(&current_error, "capture_write_failed", memory_order_release);
        atomic_store_explicit(&recording, 0, memory_order_release);
    }
done:
    pthread_rwlock_unlock(&capture_lock);
    callback_depth--;
}
static int signatures_ready(void)
{
    uint8_t first[16], second[16];
    return read_memory(send_va + image_slide, first, sizeof(first)) &&
        read_memory(receive_va + image_slide, second, sizeof(second)) &&
        !memcmp(first, send_entry, sizeof(first)) &&
        !memcmp(second, receive_entry, sizeof(second));
}
static void *install_capture(void *unused)
{
    (void)unused;
    /* Startup only, before these world connections can be opened by login. */
    for (unsigned attempt = 0; attempt < 2000; attempt++) {
        if (signatures_ready()) {
            char error[256];
            int result = arm64_hook_install((void *)(send_va + image_slide),
                send_entry, send_gateway, &send_original, error, sizeof(error));
            if (!result) result = arm64_hook_install((void *)(receive_va + image_slide),
                receive_entry, receive_gateway, &receive_original, error, sizeof(error));
            if (result) {
                atomic_store_explicit(&current_error, "hook_install_failed", memory_order_release);
                atomic_store_explicit(&reported_error, 1, memory_order_release);
                event("ERROR hook installation failed.");
                event(error);
                return NULL;
            }
            atomic_store_explicit(&hooks_ready, 1, memory_order_release);
            event("READY build=71263 architecture=arm64 standby");
            return NULL;
        }
        usleep(10000);
    }
    atomic_store_explicit(&current_error, "signature_timeout", memory_order_release);
    atomic_store_explicit(&reported_error, 1, memory_order_release);
    event("ERROR expected 71263 instructions did not appear within 20 seconds.");
    return NULL;
}

static int64_t monotonic_milliseconds(void)
{
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now)) return -1;
    return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

/* A single deadline bounds an entire request, including fragmented input. */
static int read_line(int descriptor, char *buffer, size_t capacity, int64_t deadline)
{
    size_t used = 0;
    while (used < capacity - 1) {
        int64_t now = monotonic_milliseconds();
        if (now < 0 || now >= deadline) return 0;
        struct pollfd wait = {.fd = descriptor, .events = POLLIN};
        int result = poll(&wait, 1, (int)(deadline - now));
        if (result < 0 && errno == EINTR) continue;
        if (result <= 0 || !(wait.revents & POLLIN)) return 0;
        unsigned char character;
        ssize_t received = read(descriptor, &character, 1);
        if (received < 0 && (errno == EINTR || errno == EAGAIN)) continue;
        if (received != 1 || !character || character == '\r') return 0;
        if (character == '\n') {
            buffer[used] = '\0';
            return 1;
        }
        buffer[used++] = (char)character;
    }
    return 0;
}

static int valid_utf8_path(const unsigned char *text)
{
    while (*text) {
        unsigned char first = *text++;
        if (first < 0x80) {
            if (first < 0x20 || first == 0x7f) return 0;
            continue;
        }
        unsigned remaining;
        uint32_t codepoint, minimum;
        if (first >= 0xc2 && first <= 0xdf) {
            remaining = 1;
            codepoint = first & 0x1f;
            minimum = 0x80;
        } else if (first >= 0xe0 && first <= 0xef) {
            remaining = 2;
            codepoint = first & 0x0f;
            minimum = 0x800;
        } else if (first >= 0xf0 && first <= 0xf4) {
            remaining = 3;
            codepoint = first & 0x07;
            minimum = 0x10000;
        } else {
            return 0;
        }
        for (unsigned index = 0; index < remaining; index++) {
            unsigned char next = *text;
            if (next < 0x80 || next > 0xbf) return 0;
            text++;
            codepoint = (codepoint << 6) | (next & 0x3f);
        }
        if (codepoint < minimum || codepoint > 0x10ffff ||
            (codepoint >= 0xd800 && codepoint <= 0xdfff)) return 0;
    }
    return 1;
}

static int valid_locale(const char *locale)
{
    if (strlen(locale) != 4) return 0;
    for (unsigned index = 0; index < 4; index++) {
        unsigned char value = (unsigned char)locale[index];
        if (!((value >= 'a' && value <= 'z') || (value >= 'A' && value <= 'Z')))
            return 0;
    }
    return 1;
}

static int quote_json(const char *value, char *output, size_t capacity)
{
    if (!value) {
        if (capacity < 5) return 0;
        memcpy(output, "null", 5);
        return 1;
    }
    if (capacity < 3) return 0;
    size_t used = 0;
    output[used++] = '"';
    for (const unsigned char *at = (const unsigned char *)value; *at; at++) {
        char escaped[7];
        size_t length = 1;
        escaped[0] = (char)*at;
        if (*at == '"' || *at == '\\') {
            escaped[0] = '\\';
            escaped[1] = (char)*at;
            length = 2;
        } else if (*at < 0x20) {
            (void)snprintf(escaped, sizeof(escaped), "\\u%04x", *at);
            length = 6;
        }
        if (length > capacity - used - 2) return 0;
        memcpy(output + used, escaped, length);
        used += length;
    }
    output[used++] = '"';
    output[used] = '\0';
    return 1;
}

static void send_status(int descriptor, int ok, const char *request_error)
{
    char response[1024], quoted_error[512];
    pthread_rwlock_rdlock(&capture_lock);
    const char *error = request_error ? request_error :
        atomic_load_explicit(&current_error, memory_order_acquire);
    int ready = atomic_load_explicit(&hooks_ready, memory_order_acquire);
    int active = atomic_load_explicit(&recording, memory_order_acquire);
    uint64_t count = atomic_load_explicit(&packets_written, memory_order_relaxed);
    pthread_rwlock_unlock(&capture_lock);
    if (!quote_json(error, quoted_error, sizeof(quoted_error))) return;

    int length = snprintf(response, sizeof(response),
        "{\"ok\":%s,\"build\":71263,\"pid\":%ld,\"ready\":%s,"
        "\"recording\":%s,\"packets\":%llu%s%s}\n",
        ok ? "true" : "false", (long)getpid(),
        ready ? "true" : "false", active ? "true" : "false", (unsigned long long)count,
        error ? ",\"error\":" : "", error ? quoted_error : "");
    if (length <= 0 || (size_t)length >= sizeof(response)) return;
    size_t sent = 0;
    int64_t deadline = monotonic_milliseconds() + 2000;
    while (sent < (size_t)length) {
        int64_t now = monotonic_milliseconds();
        if (now < 0 || now >= deadline) return;
        struct pollfd wait = {.fd = descriptor, .events = POLLOUT};
        int result = poll(&wait, 1, (int)(deadline - now));
        if (result < 0 && errno == EINTR) continue;
        if (result <= 0 || !(wait.revents & POLLOUT)) return;
        ssize_t amount = write(descriptor, response + sent, (size_t)length - sent);
        if (amount < 0 && (errno == EINTR || errno == EAGAIN)) continue;
        if (amount <= 0) return;
        sent += (size_t)amount;
    }
}


static const char *start_recording(const char *locale, const char *path)
{
    if (!valid_locale(locale) || path[0] != '/' ||
        strlen(path) >= PATH_MAX || !valid_utf8_path((const unsigned char *)path))
        return "invalid_start_parameters";

    pthread_rwlock_wrlock(&capture_lock);
    const char *error = NULL;
    if (!atomic_load_explicit(&hooks_ready, memory_order_acquire)) {
        error = "hooks_not_ready";
    } else if (atomic_load_explicit(&recording, memory_order_acquire)) {
        error = "already_recording";
    } else {
        /* A previous write error disables recording but leaves the file open. */
        if (writer.is_open) (void)pkt_writer_close(&writer);
        int result = pkt_writer_open(&writer, path, locale);
        if (result) {
            error = result == EEXIST ? "capture_file_exists" : "capture_open_failed";
        } else {
            atomic_store_explicit(&packets_written, 0, memory_order_relaxed);
            atomic_store_explicit(&reported_error, 0, memory_order_release);
            atomic_store_explicit(&current_error, NULL, memory_order_release);
            atomic_store_explicit(&recording, 1, memory_order_release);
            event("START build=71263");
        }
    }
    pthread_rwlock_unlock(&capture_lock);
    return error;
}

static const char *stop_recording(void)
{
    pthread_rwlock_wrlock(&capture_lock);
    atomic_store_explicit(&recording, 0, memory_order_release);
    int result = writer.is_open ? pkt_writer_close(&writer) : 0;
    if (result) {
        atomic_store_explicit(&current_error, "capture_close_failed", memory_order_release);
        atomic_store_explicit(&reported_error, 1, memory_order_release);
    }
    pthread_rwlock_unlock(&capture_lock);
    event("STOP build=71263");
    return result ? "capture_close_failed" : NULL;
}

static void handle_control(int descriptor)
{
    uid_t peer_uid;
    gid_t peer_gid;
    if (getpeereid(descriptor, &peer_uid, &peer_gid) || peer_uid != getuid()) return;
    struct timeval timeout = {.tv_sec = 2, .tv_usec = 0};
    int enabled = 1;
    if (setsockopt(descriptor, SOL_SOCKET, SO_NOSIGPIPE, &enabled, sizeof(enabled)) ||
        setsockopt(descriptor, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) ||
        setsockopt(descriptor, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) ||
        fcntl(descriptor, F_SETFD, FD_CLOEXEC) ||
        fcntl(descriptor, F_SETFL, O_NONBLOCK)) return;

    int64_t now = monotonic_milliseconds();
    if (now < 0) return;
    int64_t deadline = now + 2000;
    char command[16];
    if (!read_line(descriptor, command, sizeof(command), deadline)) {
        send_status(descriptor, 0, "invalid_request");
        return;
    }
    if (!strcmp(command, "STATUS")) {
        send_status(descriptor, 1, NULL);

    } else if (!strcmp(command, "START")) {
        char locale[6], path[PATH_MAX + 1];
        if (!read_line(descriptor, locale, sizeof(locale), deadline) ||
            !read_line(descriptor, path, sizeof(path), deadline)) {
            send_status(descriptor, 0, "invalid_start_parameters");
            return;
        }
        const char *error = start_recording(locale, path);
        send_status(descriptor, error == NULL, error);
    } else if (!strcmp(command, "STOP")) {
        const char *error = stop_recording();
        send_status(descriptor, error == NULL, error);
    } else {
        send_status(descriptor, 0, "unknown_command");
    }
}

static void *serve_control(void *unused)
{
    (void)unused;
    char directory[80];
    struct sockaddr_un address = {.sun_family = AF_UNIX};
    int result = snprintf(directory, sizeof(directory), "/tmp/retail-sniffer-%lu",
        (unsigned long)getuid());
    if (result <= 0 || (size_t)result >= sizeof(directory)) return NULL;
    if (mkdir(directory, 0700) && errno != EEXIST) goto failed;
    struct stat info;
    if (lstat(directory, &info) || !S_ISDIR(info.st_mode) ||
        info.st_uid != getuid() || (info.st_mode & 0777) != 0700) goto failed;
    result = snprintf(address.sun_path, sizeof(address.sun_path), "%s/71263-%ld.sock",
        directory, (long)getpid());
    if (result <= 0 || (size_t)result >= sizeof(address.sun_path)) goto failed;
    address.sun_len = (uint8_t)(offsetof(struct sockaddr_un, sun_path) + result + 1);
    /* A PID can be reused after an earlier instance left its socket behind. */
    if (!lstat(address.sun_path, &info)) {
        if (!S_ISSOCK(info.st_mode) || info.st_uid != getuid() ||
            unlink(address.sun_path)) goto failed;
    } else if (errno != ENOENT) {
        goto failed;
    }

    int listener = socket(AF_UNIX, SOCK_STREAM, 0);
    if (listener < 0) goto failed;
    if (fcntl(listener, F_SETFD, FD_CLOEXEC) ||
        bind(listener, (struct sockaddr *)&address, address.sun_len)) {
        close(listener);
        goto failed;
    }
    if (chmod(address.sun_path, 0600) || listen(listener, 8)) {
        close(listener);
        unlink(address.sun_path);
        goto failed;
    }
    event("CONTROL build=71263 ready");
    for (;;) {
        int descriptor = accept(listener, NULL, NULL);
        if (descriptor < 0) {
            if (errno == EINTR || errno == ECONNABORTED) continue;
            break;
        }
        handle_control(descriptor);
        close(descriptor);
    }
    close(listener);
    unlink(address.sun_path);
failed:
    atomic_store_explicit(&current_error, "control_unavailable", memory_order_release);
    atomic_store_explicit(&reported_error, 1, memory_order_release);
    event("ERROR local capture control is unavailable.");
    return NULL;
}

__attribute__((constructor)) static void initialize_capture(void)
{
    int found = 0;
    /* The inserted library may occupy image index zero. */
    for (uint32_t index = 0; index < _dyld_image_count(); index++) {
        const struct mach_header *header = _dyld_get_image_header(index);
        const char *name = _dyld_get_image_name(index);
        if (!header || header->filetype != MH_EXECUTE || !name) continue;
        const char *basename = strrchr(name, '/');
        basename = basename ? basename + 1 : name;
        if (strcmp(basename, "World of Warcraft")) continue;
        image_slide = _dyld_get_image_vmaddr_slide(index);
        found++;
    }
    if (found != 1) return;
    CFBundleRef bundle = CFBundleGetMainBundle();
    CFTypeRef version = bundle ? CFBundleGetValueForInfoDictionaryKey(bundle,
        CFSTR("CFBundleVersion")) : NULL;
    if (!version || CFGetTypeID(version) != CFStringGetTypeID() ||
        !CFEqual(version, CFSTR("12.1.7.71263"))) return;

    const char *log_path = getenv("RETAIL_CAPTURE_LOG");
    if (log_path)
        log_fd = open(log_path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    event("STANDBY build=71263 waiting for unpacked world-connection code.");

    pthread_t controller, installer;
    if (!pthread_create(&controller, NULL, serve_control, NULL)) {
        pthread_detach(controller);
    } else {
        atomic_store_explicit(&current_error, "control_thread_failed", memory_order_release);
        atomic_store_explicit(&reported_error, 1, memory_order_release);
        event("ERROR cannot create local capture controller.");
    }
    if (!pthread_create(&installer, NULL, install_capture, NULL)) {
        pthread_detach(installer);
    } else {
        atomic_store_explicit(&current_error, "installer_thread_failed", memory_order_release);
        atomic_store_explicit(&reported_error, 1, memory_order_release);
        event("ERROR cannot create capture installer.");
    }
    /* Workers and hook trampolines live for the process lifetime. Destruction
     * must never race a callback or unmap code underneath a game thread.
     */
}
