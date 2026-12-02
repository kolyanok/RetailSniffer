/* SPDX-License-Identifier: GPL-2.0-or-later
 * PKT 3.1 layout follows TrinityCore's server packet logger and WPP reader.
 */
#include "pkt_writer.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <string.h>
#include <unistd.h>

static void put_u16(unsigned char *buffer, uint16_t value)
{
    buffer[0] = (unsigned char)value;
    buffer[1] = (unsigned char)(value >> 8);
}

static void put_u32(unsigned char *buffer, uint32_t value)
{
    buffer[0] = (unsigned char)value;
    buffer[1] = (unsigned char)(value >> 8);
    buffer[2] = (unsigned char)(value >> 16);
    buffer[3] = (unsigned char)(value >> 24);
}

static int write_bytes(FILE *stream, const void *data, size_t length)
{
    if (length && fwrite(data, 1, length, stream) != length)
        return errno ? errno : EIO;
    return 0;
}

static int elapsed_ticks(const struct timespec *start, uint32_t *ticks)
{
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0)
        return errno;

    int64_t nanoseconds = (int64_t)(now.tv_sec - start->tv_sec) * 1000000000LL
                        + now.tv_nsec - start->tv_nsec;
    if (nanoseconds < 0 || nanoseconds / 1000000LL > UINT32_MAX)
        return EOVERFLOW;

    *ticks = (uint32_t)(nanoseconds / 1000000LL);
    return 0;
}

int pkt_writer_open(PktWriter *writer, const char *path, const char locale[4])
{
    if (!writer || !path || !path[0] || !locale)
        return EINVAL;

    for (size_t index = 0; index < 4; ++index) {
        unsigned char character = (unsigned char)locale[index];
        if (!((character >= 'A' && character <= 'Z') ||
              (character >= 'a' && character <= 'z')))
            return EINVAL;
    }

    memset(writer, 0, sizeof(*writer));
    struct timespec wall_time;
    if (clock_gettime(CLOCK_REALTIME, &wall_time) != 0 ||
        clock_gettime(CLOCK_MONOTONIC, &writer->start_monotonic) != 0)
        return errno;
    if (wall_time.tv_sec < 0 || (uint64_t)wall_time.tv_sec > UINT32_MAX)
        return EOVERFLOW;

    int result = pthread_mutex_init(&writer->mutex, NULL);
    if (result)
        return result;

    int descriptor = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (descriptor < 0) {
        result = errno;
        pthread_mutex_destroy(&writer->mutex);
        return result;
    }

    writer->stream = fdopen(descriptor, "wb");
    if (!writer->stream) {
        result = errno;
        close(descriptor);
        unlink(path);
        pthread_mutex_destroy(&writer->mutex);
        return result;
    }

    unsigned char header[66] = {0};
    memcpy(header, "PKT", 3);
    put_u16(header + 3, 0x0301);
    /* Sniffer ID 0 has no reader-specific metadata. Session key stays zero. */
    put_u32(header + 6, PKT_CLIENT_BUILD);
    memcpy(header + 10, locale, 4);
    put_u32(header + 54, (uint32_t)wall_time.tv_sec);
    result = write_bytes(writer->stream, header, sizeof(header));
    if (!result && fflush(writer->stream) != 0)
        result = errno ? errno : EIO;
    if (result) {
        fclose(writer->stream);
        writer->stream = NULL;
        unlink(path);
        pthread_mutex_destroy(&writer->mutex);
        return result;
    }

    writer->is_open = 1;
    return 0;
}

int pkt_writer_write(PktWriter *writer, PktDirection direction, uint32_t opcode,
                     const void *payload, size_t payload_length,
                     uint32_t connection_id)
{
    if (!writer || !writer->is_open ||
        (direction != PKT_CLIENT_TO_SERVER && direction != PKT_SERVER_TO_CLIENT) ||
        payload_length > PKT_MAX_PAYLOAD || (payload_length && !payload))
        return EINVAL;

    int result = pthread_mutex_lock(&writer->mutex);
    if (result)
        return result;
    if (writer->error_code) {
        result = writer->error_code;
        pthread_mutex_unlock(&writer->mutex);
        return result;
    }

    uint32_t ticks;
    result = elapsed_ticks(&writer->start_monotonic, &ticks);
    if (!result) {
        unsigned char header[24] = {0};
        memcpy(header, direction == PKT_SERVER_TO_CLIENT ? "SMSG" : "CMSG", 4);
        put_u32(header + 4, connection_id);
        put_u32(header + 8, ticks);
        put_u32(header + 16, (uint32_t)payload_length + 4);
        put_u32(header + 20, opcode);

        result = write_bytes(writer->stream, header, sizeof(header));
        if (!result)
            result = write_bytes(writer->stream, payload, payload_length);
        if (!result && fflush(writer->stream) != 0)
            result = errno ? errno : EIO;
    }
    if (result)
        writer->error_code = result;
    pthread_mutex_unlock(&writer->mutex);
    return result;
}

int pkt_writer_close(PktWriter *writer)
{
    if (!writer || !writer->is_open)
        return EINVAL;

    int result = pthread_mutex_lock(&writer->mutex);
    if (result)
        return result;
    result = writer->error_code;
    if (fclose(writer->stream) != 0 && !result)
        result = errno ? errno : EIO;
    writer->stream = NULL;
    writer->is_open = 0;
    pthread_mutex_unlock(&writer->mutex);
    int destroy_result = pthread_mutex_destroy(&writer->mutex);
    return result ? result : destroy_result;
}
