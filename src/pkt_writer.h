/* SPDX-License-Identifier: GPL-2.0-or-later
 * PKT 3.1 layout follows the TrinityCore PacketLog format.
 */
#ifndef RETAIL_PKT_WRITER_H
#define RETAIL_PKT_WRITER_H

#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>

#define PKT_CLIENT_BUILD 71240u
#define PKT_MAX_PAYLOAD (16u * 1024u * 1024u)

typedef enum {
    PKT_CLIENT_TO_SERVER = 0,
    PKT_SERVER_TO_CLIENT = 1
} PktDirection;

typedef struct {
    FILE *stream;
    pthread_mutex_t mutex;
    struct timespec start_monotonic;
    int error_code;
    int is_open;
} PktWriter;

/* Return zero on success or an errno value. Locale is exactly four ASCII
 * letters. Open creates a new file with mode 0600 and refuses replacement.
 * Calls to open/close require exclusive ownership of the writer object.
 */
int pkt_writer_open(PktWriter *writer, const char *path, const char locale[4]);

/* Concurrent writes are serialized. Payload excludes the opcode. A failed
 * disk write permanently marks the writer failed, preserving its first error.
 */
int pkt_writer_write(PktWriter *writer, PktDirection direction, uint32_t opcode,
                     const void *payload, size_t payload_length,
                     uint32_t connection_id);

/* Stop capture callbacks before closing. The writer may be opened again after
 * close. This returns any earlier I/O error, or a close error when present.
 */
int pkt_writer_close(PktWriter *writer);

#endif
