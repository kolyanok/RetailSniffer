/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "pkt_writer.h"
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
static PktWriter writer;
static void *produce(void *argument) {
    uintptr_t connection = (uintptr_t)argument;
    for (unsigned index=0;index<100;index++) {
        unsigned char payload[4] = {(unsigned char)index,0,0,0};
        assert(pkt_writer_write(&writer, connection % 2, 0x1234 + index, payload, 4, (unsigned)connection) == 0);
    }
    return NULL;
}
int main(int argc,char **argv) {
    assert(argc==2);
    assert(pkt_writer_open(&writer,argv[1],"enUS")==0);
    assert(pkt_writer_write(&writer,PKT_CLIENT_TO_SERVER,1,NULL,1,0)==EINVAL);
    assert(pkt_writer_write(&writer,PKT_CLIENT_TO_SERVER,1,"x",PKT_MAX_PAYLOAD+1,0)==EINVAL);
    pthread_t threads[4];
    for (uintptr_t i=0;i<4;i++) assert(pthread_create(&threads[i],NULL,produce,(void*)i)==0);
    for (int i=0;i<4;i++) pthread_join(threads[i],NULL);
    assert(pkt_writer_close(&writer)==0);
    assert(pkt_writer_open(&writer,argv[1],"enUS")==EEXIST);
    puts("Writer concurrency, argument bounds, exclusive create passed");
}
