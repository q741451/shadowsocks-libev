/*
 * udprelay.c - Setup UDP relay for both client and server
 *
 * Copyright (C) 2013 - 2019, Max Lv <max.c.lv@gmail.com>
 *
 * This file is part of the shadowsocks-libev.
 *
 * shadowsocks-libev is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 *
 * shadowsocks-libev is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with shadowsocks-libev; see the file COPYING. If not, see
 * <http://www.gnu.org/licenses/>.
 */

#if defined(__APPLE__) && !defined(__APPLE_USE_RFC_3542)
#define __APPLE_USE_RFC_3542
#endif

#include <sys/stat.h>
#include <sys/types.h>
#include <fcntl.h>
#include <locale.h>
#include <signal.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>
#ifndef __MINGW32__
#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <pthread.h>
#endif
#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#if defined(HAVE_SYS_IOCTL_H) && defined(HAVE_NET_IF_H) && defined(__linux__)
#include <net/if.h>
#include <sys/ioctl.h>
#define SET_INTERFACE
#endif

#include <libcork/core.h>

#include "utils.h"
#include "netutils.h"
#include "cache.h"
#include "udprelay.h"
#include "winsock.h"

/*
 * Sessions are keyed by the client source address and port, so a single DNS
 * lookup takes a slot and a BitTorrent DHT peer takes thousands. Slots are
 * held until the session times out, so the steady state is roughly the new
 * session rate times the timeout, which the previous 256 was well below.
 *
 * IPv6 makes the count grow faster than the host count suggests: with temporary
 * addresses on, one machine cycles through several source addresses and holds a
 * slot under each until they time out.
 *
 * This is a per-socket limit, and a dual-stack listener has one socket per
 * family, so the two together reach twice this number.
 *
 * The size itself costs nothing: cache_create() only records the limit and the
 * hash table grows on demand, so memory follows the sessions actually live.
 */
#define MAX_UDP_CONN_NUM 16384

#ifdef MODULE_REMOTE
#ifdef MODULE_
#error "MODULE_REMOTE and MODULE_LOCAL should not be both defined"
#endif
#endif

#ifndef EAGAIN
#define EAGAIN EWOULDBLOCK
#endif

#ifndef EWOULDBLOCK
#define EWOULDBLOCK EAGAIN
#endif

/*
 * Packets handled per event callback. Reading one packet per callback costs an
 * extra epoll_wait for every packet, which matters because UDP is billed per
 * packet. The cap keeps a UDP flood from starving the other watchers.
 */
#define MAX_UDP_BATCH 32

#if defined(__linux__)
#ifndef UDP_SEGMENT
#define UDP_SEGMENT 103
#endif
#ifndef UDP_GRO
#define UDP_GRO 104
#endif
#define UDP_GSO_MAX_SEGS  64
#define UDP_GSO_MAX_BYTES (65535 - 64)
#define UDP_GRO_BUF_SIZE  65536
#endif

static int udp_gso_enabled   = 0;
static char *server_send_buf = NULL;
static char *remote_send_buf = NULL;

void
udp_gso_init(int enable)
{
#if defined(__linux__)
    int fd = -1;
    int zero = 0;
    int on = 1;
    int err = 0;

    udp_gso_enabled = 0;
    if (!enable)
        return;

    /* Probe both UDP_SEGMENT and UDP_GRO and fail loudly rather than falling
     * back: kernels < 4.18 silently ignore UDP_SEGMENT cmsg and glue packets
     * together, and 4.18-4.20 lack UDP_GRO.
     */
    fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (fd < 0) {
        err = errno;
    } else {
        if (setsockopt(fd, IPPROTO_UDP, UDP_SEGMENT, &zero, sizeof(zero)) != 0 ||
            setsockopt(fd, IPPROTO_UDP, UDP_GRO, &on, sizeof(on)) != 0)
            err = errno;
        close(fd);
    }

    if (err != 0) {
        LOGE("-G/--udp-gso needs Linux 5.0+ (UDP_SEGMENT and UDP_GRO): %s",
             strerror(err));
        FATAL("UDP GSO/GRO not supported by this kernel");
    }

    if (server_send_buf == NULL)
        server_send_buf = ss_malloc(UDP_GSO_MAX_BYTES);
    if (remote_send_buf == NULL)
        remote_send_buf = ss_malloc(UDP_GSO_MAX_BYTES);
    udp_gso_enabled = 1;
    LOGI("enable UDP GSO/GRO");
#else
    udp_gso_enabled = 0;
    if (enable)
        FATAL("-G/--udp-gso is only supported on Linux");
#endif
}

static void
udp_gso_enable_gro(int fd)
{
#if defined(__linux__)
    int on = 1;
    if (!udp_gso_enabled || fd < 0)
        return;
    if (setsockopt(fd, IPPROTO_UDP, UDP_GRO, &on, sizeof(on)) != 0) {
        LOGE("setsockopt UDP_GRO failed: %s. Remove -G and restart",
             strerror(errno));
        FATAL("UDP_GRO setup failed");
    }
#else
    (void)fd;
#endif
}

typedef struct {
    int                     fd;
    struct sockaddr_storage dst;
    socklen_t               dst_len;
    size_t                  seg;
    size_t                  bytes;
    unsigned int            nseg;
    char                   *buf;
} udp_send_batch_t;

#if defined(__linux__)
static udp_send_batch_t *active_sb = NULL;
#endif

static void
udp_send_batch_begin(udp_send_batch_t *sb, char *buf)
{
    sb->fd      = -1;
    sb->dst_len = 0;
    sb->seg     = 0;
    sb->bytes   = 0;
    sb->nseg    = 0;
    sb->buf     = buf;
#if defined(__linux__)
    active_sb   = sb;
#endif
}

#if defined(__linux__)
static int
udp_send_batch_can_append(const udp_send_batch_t *sb, int fd,
                          const struct sockaddr *dst, socklen_t dst_len,
                          size_t pkt_len)
{
    socklen_t len_p = dst ? dst_len : 0;

    if (fd != sb->fd || len_p != sb->dst_len)
        return 0;
    if (len_p > 0 && memcmp(dst, &sb->dst, len_p) != 0)
        return 0;
    if (sb->nseg >= UDP_GSO_MAX_SEGS)
        return 0;
    /* Larger than segment size or previous segment was already a short tail */
    if (pkt_len > sb->seg || (sb->bytes % sb->seg) != 0)
        return 0;
    if (sb->bytes + pkt_len > UDP_GSO_MAX_BYTES)
        return 0;
    return 1;
}

static void
udp_send_batch_send_each(const udp_send_batch_t *sb)
{
    size_t off = 0;
    while (off < sb->bytes) {
        size_t len = sb->bytes - off;
        if (len > sb->seg)
            len = sb->seg;
        if (sendto(sb->fd, sb->buf + off, len, 0,
                   sb->dst_len ? (const struct sockaddr *)&sb->dst : NULL,
                   sb->dst_len) == -1 &&
            errno != EAGAIN && errno != EWOULDBLOCK)
            ERROR("[udp] udp_send_batch_sendto");
        off += len;
    }
}
#endif

static void
udp_send_batch_flush(udp_send_batch_t *sb)
{
#if defined(__linux__)
    if (sb->nseg == 0)
        return;

    if (sb->nseg == 1) {
        if (sendto(sb->fd, sb->buf, sb->bytes, 0,
                   sb->dst_len ? (const struct sockaddr *)&sb->dst : NULL,
                   sb->dst_len) == -1 &&
            errno != EAGAIN && errno != EWOULDBLOCK)
            ERROR("[udp] udp_send_batch_sendto");
    } else {
        char ctl[CMSG_SPACE(sizeof(uint16_t))];
        struct iovec iov;
        struct msghdr msg;
        struct cmsghdr *cmsg;
        uint16_t gso_size = (uint16_t)sb->seg;

        iov.iov_base = sb->buf;
        iov.iov_len  = sb->bytes;
        memset(&msg, 0, sizeof(msg));
        memset(ctl, 0, sizeof(ctl));
        msg.msg_name       = sb->dst_len ? (void *)&sb->dst : NULL;
        msg.msg_namelen    = sb->dst_len;
        msg.msg_iov        = &iov;
        msg.msg_iovlen     = 1;
        msg.msg_control    = ctl;
        msg.msg_controllen = sizeof(ctl);

        cmsg             = CMSG_FIRSTHDR(&msg);
        cmsg->cmsg_level = IPPROTO_UDP;
        cmsg->cmsg_type  = UDP_SEGMENT;
        cmsg->cmsg_len   = CMSG_LEN(sizeof(uint16_t));
        memcpy(CMSG_DATA(cmsg), &gso_size, sizeof(gso_size));

        if (sendmsg(sb->fd, &msg, 0) < 0) {
            /* EIO means the egress NIC lacks checksum offload; fail loudly.
             * EAGAIN means the send buffer is full (drop). Other errors such
             * as EINVAL (segment > MTU) fall back to per-packet sendto.
             */
            if (errno == EIO) {
                LOGE("UDP GSO send rejected by kernel with EIO (egress NIC has no checksum offload?). Remove -G and restart");
                FATAL("UDP GSO unsupported on egress NIC");
            }
            if (errno != EAGAIN && errno != EWOULDBLOCK)
                udp_send_batch_send_each(sb);
        }
    }

    sb->nseg  = 0;
    sb->bytes = 0;
    sb->fd    = -1;
#else
    (void)sb;
#endif
}

static void
udp_send_batch_end(udp_send_batch_t *sb)
{
    udp_send_batch_flush(sb);
#if defined(__linux__)
    if (active_sb == sb)
        active_sb = NULL;
#endif
}

static void
udp_send_batch_flush_fd(int fd)
{
#if defined(__linux__)
    if (active_sb != NULL && fd >= 0 && active_sb->fd == fd)
        udp_send_batch_flush(active_sb);
#else
    (void)fd;
#endif
}

#ifdef MODULE_REMOTE
static void
udp_send_batch_flush_active(void)
{
#if defined(__linux__)
    if (active_sb != NULL)
        udp_send_batch_flush(active_sb);
#endif
}
#endif

static ssize_t
udp_send_batch_add(udp_send_batch_t *sb, int fd,
                   const struct sockaddr *dst, socklen_t dst_len,
                   const void *data, size_t len)
{
#if defined(__linux__)
    if (!udp_gso_enabled || len == 0 || len > UDP_GSO_MAX_BYTES ||
        (dst && dst_len > sizeof(sb->dst))) {
        udp_send_batch_flush(sb);
        return sendto(fd, data, len, 0, dst, dst_len);
    }

    if (sb->nseg > 0 && !udp_send_batch_can_append(sb, fd, dst, dst_len, len))
        udp_send_batch_flush(sb);

    if (sb->nseg == 0) {
        sb->fd      = fd;
        sb->dst_len = dst ? dst_len : 0;
        if (sb->dst_len > 0)
            memcpy(&sb->dst, dst, sb->dst_len);
        sb->seg = len;
    }

    memcpy(sb->buf + sb->bytes, data, len);
    sb->bytes += len;
    sb->nseg++;
    return (ssize_t)len;
#else
    (void)sb;
    return sendto(fd, data, len, 0, dst, dst_len);
#endif
}

#ifdef MODULE_REDIR
/* Replies to the same destination before the reply socket is kept around */
#define TPROXY_CACHE_HITS 4
#endif

/*
 * A batch of packets from one recvmmsg call.
 *
 * Sends cannot be batched the same way: the forward path uses the per-session
 * remote_ctx->fd and the REDIR return path creates a socket per packet, so
 * neither satisfies the single-descriptor requirement of sendmmsg.
 *
 * One batch per direction. Callbacks never nest, so sharing would be safe too,
 * but keeping them apart rules out a whole class of aliasing bugs. The buffer
 * is allocated once and reused, never per packet.
 */
#if defined(__linux__)
typedef struct {
    struct mmsghdr          msgs[MAX_UDP_BATCH];
    struct iovec            iov[MAX_UDP_BATCH];
    struct sockaddr_storage addrs[MAX_UDP_BATCH];
    char                    ctrl[MAX_UDP_BATCH][128];
    char                   *data;      /* MAX_UDP_BATCH * slot_size */
    size_t                  slot_size; /* buf_size when data was allocated */
    char                   *gro_buf;   /* UDP_GRO_BUF_SIZE, allocated on demand */
    size_t                  gro_total; /* bytes received in GRO mode */
    size_t                  gro_seg;   /* segment size in GRO mode */
    int                     gro_mode;  /* 1 if current batch came from GRO recvmsg */
} udp_batch_t;
#elif !defined(__MINGW32__)
typedef struct {
    struct {
        struct msghdr       msg_hdr;
        unsigned int        msg_len;
    }                       msgs[1];
    struct iovec            iov[1];
    struct sockaddr_storage addrs[1];
    char                    ctrl[1][64];
    char                   *data;
    size_t                  slot_size;
} udp_batch_t;
#else
typedef struct {
    struct {
        unsigned int        msg_len;
    }                       msgs[1];
    struct sockaddr_storage addrs[1];
    char                   *data;
    size_t                  slot_size;
} udp_batch_t;
#endif

static udp_batch_t server_batch;
static udp_batch_t remote_batch;
static buffer_t server_pkt_buf = { 0, 0, 0, NULL };
static buffer_t remote_pkt_buf = { 0, 0, 0, NULL };

static void server_recv_cb(EV_P_ ev_io *w, int revents);
static void remote_recv_cb(EV_P_ ev_io *w, int revents);
static int server_recv_one(EV_P_ ev_io *w, udp_batch_t *b, int idx, udp_send_batch_t *sb);
static int remote_recv_one(EV_P_ ev_io *w, udp_batch_t *b, int idx, udp_send_batch_t *sb);
static void remote_timeout_cb(EV_P_ ev_timer *watcher, int revents);

static char *hash_key(const int af, const struct sockaddr_storage *addr);
#ifdef MODULE_REMOTE
static void resolv_free_cb(void *data);
static void resolv_cb(struct sockaddr *addr, void *data);
#endif
static void close_and_free_remote(EV_P_ remote_ctx_t *ctx);
static remote_ctx_t *new_remote(int fd, server_ctx_t *server_ctx);

#ifdef __ANDROID__
extern uint64_t tx;
extern uint64_t rx;
extern int vpn;
extern void stat_update_cb();
#endif

extern int verbose;
extern int reuse_port;
#ifdef MODULE_REMOTE
extern uint64_t tx;
extern uint64_t rx;

extern int is_bind_local_addr;
extern struct sockaddr_storage local_addr_v4;
extern struct sockaddr_storage local_addr_v6;
#endif

static int packet_size                               = DEFAULT_PACKET_SIZE;
static int buf_size                                  = DEFAULT_PACKET_SIZE * 2;
static int server_num                                = 0;
static server_ctx_t *server_ctx_list[MAX_REMOTE_NUM] = { NULL };

const char *s_port = NULL;

#ifndef __MINGW32__
static int
setnonblocking(int fd)
{
    int flags;
    if (-1 == (flags = fcntl(fd, F_GETFL, 0))) {
        flags = 0;
    }
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

#endif

#if defined(MODULE_REMOTE) && defined(SO_BROADCAST)
static int
set_broadcast(int socket_fd)
{
    int opt = 1;
    return setsockopt(socket_fd, SOL_SOCKET, SO_BROADCAST, &opt, sizeof(opt));
}

#endif

#ifdef SO_NOSIGPIPE
static int
set_nosigpipe(int socket_fd)
{
    int opt = 1;
    return setsockopt(socket_fd, SOL_SOCKET, SO_NOSIGPIPE, &opt, sizeof(opt));
}

#endif

#ifdef MODULE_REDIR

#ifndef IP_TRANSPARENT
#define IP_TRANSPARENT       19
#endif

#ifndef IPV6_TRANSPARENT
#define IPV6_TRANSPARENT     75
#endif

#ifndef IP_RECVORIGDSTADDR
#ifdef  IP_ORIGDSTADDR
#define IP_RECVORIGDSTADDR   IP_ORIGDSTADDR
#else
#define IP_RECVORIGDSTADDR   20
#endif
#endif

#ifndef IPV6_RECVORIGDSTADDR
#ifdef  IPV6_ORIGDSTADDR
#define IPV6_RECVORIGDSTADDR   IPV6_ORIGDSTADDR
#else
#define IPV6_RECVORIGDSTADDR   74
#endif
#endif

static int
get_dstaddr(struct msghdr *msg, struct sockaddr_storage *dstaddr)
{
    struct cmsghdr *cmsg;

    for (cmsg = CMSG_FIRSTHDR(msg); cmsg; cmsg = CMSG_NXTHDR(msg, cmsg)) {
        if (cmsg->cmsg_level == SOL_IP && cmsg->cmsg_type == IP_RECVORIGDSTADDR) {
            memcpy(dstaddr, CMSG_DATA(cmsg), sizeof(struct sockaddr_in));
            dstaddr->ss_family = AF_INET;
            return 0;
        } else if (cmsg->cmsg_level == SOL_IPV6 && cmsg->cmsg_type == IPV6_RECVORIGDSTADDR) {
            memcpy(dstaddr, CMSG_DATA(cmsg), sizeof(struct sockaddr_in6));
            dstaddr->ss_family = AF_INET6;
            return 0;
        }
    }

    return 1;
}

#endif

#ifdef TUNNEL_PKTINFO

/*
 * The local address an IPv6 query was sent to. A query redirected to the
 * tunnel has its destination rewritten to the first address of the incoming
 * interface; with several prefixes there, the source the kernel picks for the
 * reply may be another one, which conntrack does not match, so the client
 * never sees it. Replies therefore leave from this address. IPv4 is left to
 * the kernel: the redirect target and the default source are both the primary
 * address.
 */
static int
tunnel_local_addr(struct msghdr *msg, const struct sockaddr_storage *src_addr,
                  struct in6_pktinfo *local)
{
    struct cmsghdr *cmsg;

    if (src_addr->ss_family != AF_INET6 ||
        IN6_IS_ADDR_V4MAPPED(&((const struct sockaddr_in6 *)src_addr)->sin6_addr)) {
        return 0;
    }

    for (cmsg = CMSG_FIRSTHDR(msg); cmsg; cmsg = CMSG_NXTHDR(msg, cmsg)) {
        if (cmsg->cmsg_level == IPPROTO_IPV6 && cmsg->cmsg_type == IPV6_PKTINFO) {
            memcpy(local, CMSG_DATA(cmsg), sizeof(*local));
            return 1;
        }
    }

    return 0;
}

/* sendto() from the local address the client sent to, when it is known */
static ssize_t
tunnel_reply(int fd, const buffer_t *buf, const remote_ctx_t *remote_ctx,
             socklen_t addr_len)
{
    struct msghdr msg;
    struct iovec iov;
    struct cmsghdr *cmsg;
    char ctrl[CMSG_SPACE(sizeof(struct in6_pktinfo))];

    if (!remote_ctx->has_local) {
        return sendto(fd, buf->data, buf->len, 0,
                      (const struct sockaddr *)&remote_ctx->src_addr, addr_len);
    }

    iov.iov_base = buf->data;
    iov.iov_len  = buf->len;
    memset(&msg, 0, sizeof(msg));
    memset(ctrl, 0, sizeof(ctrl));
    msg.msg_name       = (void *)&remote_ctx->src_addr;
    msg.msg_namelen    = addr_len;
    msg.msg_iov        = &iov;
    msg.msg_iovlen     = 1;
    msg.msg_control    = ctrl;
    msg.msg_controllen = sizeof(ctrl);

    cmsg             = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = IPPROTO_IPV6;
    cmsg->cmsg_type  = IPV6_PKTINFO;
    cmsg->cmsg_len   = CMSG_LEN(sizeof(struct in6_pktinfo));
    memcpy(CMSG_DATA(cmsg), &remote_ctx->local, sizeof(struct in6_pktinfo));

    return sendmsg(fd, &msg, 0);
}

#endif

#define HASH_KEY_LEN sizeof(struct sockaddr_storage) + sizeof(int)
/*
 * Receive a batch. Returns the packet count, 0 when the socket is drained and
 * -1 on error. MinGW has no recvmmsg, so it falls back to a single packet in
 * slot 0 and the processing path stays the same.
 */
static int
udp_batch_recv(int fd, udp_batch_t *b)
{
    int n;
#if defined(__linux__)
    int i;
    const size_t slots = MAX_UDP_BATCH;

    if (udp_gso_enabled) {
        ssize_t r;
        struct cmsghdr *cmsg;
        int gso_size = 0;

        if (b->gro_buf == NULL)
            b->gro_buf = ss_malloc(UDP_GRO_BUF_SIZE);

        b->iov[0].iov_base = b->gro_buf;
        b->iov[0].iov_len  = UDP_GRO_BUF_SIZE;
        memset(&b->msgs[0], 0, sizeof(b->msgs[0]));
        b->msgs[0].msg_hdr.msg_iov        = &b->iov[0];
        b->msgs[0].msg_hdr.msg_iovlen     = 1;
        b->msgs[0].msg_hdr.msg_name       = &b->addrs[0];
        b->msgs[0].msg_hdr.msg_namelen    = sizeof(b->addrs[0]);
        b->msgs[0].msg_hdr.msg_control    = b->ctrl[0];
        b->msgs[0].msg_hdr.msg_controllen = sizeof(b->ctrl[0]);

        r = recvmsg(fd, &b->msgs[0].msg_hdr, 0);
        if (r < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK)
                return 0;
            return -1;
        }

        if (b->msgs[0].msg_hdr.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) {
            static int trunc_reported = 0;
            if (!trunc_reported) {
                LOGE("[udp] GRO recv %s (%zd bytes), batch dropped",
                     (b->msgs[0].msg_hdr.msg_flags & MSG_TRUNC)
                         ? "data truncated" : "control data truncated",
                     r);
                trunc_reported = 1;
            }
            return 0;
        }

        for (cmsg = CMSG_FIRSTHDR(&b->msgs[0].msg_hdr); cmsg != NULL;
             cmsg = CMSG_NXTHDR(&b->msgs[0].msg_hdr, cmsg)) {
            if (cmsg->cmsg_level == IPPROTO_UDP && cmsg->cmsg_type == UDP_GRO &&
                cmsg->cmsg_len >= CMSG_LEN(sizeof(gso_size))) {
                memcpy(&gso_size, CMSG_DATA(cmsg), sizeof(gso_size));
                break;
            }
        }

        b->gro_mode  = 1;
        b->gro_total = (size_t)r;
        if (gso_size > 0 && (size_t)gso_size < b->gro_total) {
            b->gro_seg = (size_t)gso_size;
            return (int)((b->gro_total + b->gro_seg - 1) / b->gro_seg);
        }
        b->gro_seg = b->gro_total;
        return 1;
    }
    b->gro_mode = 0;
#else
    const size_t slots = 1;
#endif

    /* buf_size comes from init_udprelay(), which can run more than once with
     * a different MTU. Reusing a buffer allocated for a smaller buf_size would
     * let iov_len overrun it, so track the size and reallocate on a change.
     */
    if (b->data == NULL || b->slot_size != (size_t)buf_size) {
        ss_free(b->data);
        b->data      = ss_malloc(slots * (size_t)buf_size);
        b->slot_size = buf_size;
    }

#if defined(__linux__)
    for (i = 0; i < MAX_UDP_BATCH; i++) {
        b->iov[i].iov_base = b->data + (size_t)i * b->slot_size;
        b->iov[i].iov_len  = b->slot_size;
        memset(&b->msgs[i], 0, sizeof(b->msgs[i]));
        b->msgs[i].msg_hdr.msg_iov        = &b->iov[i];
        b->msgs[i].msg_hdr.msg_iovlen     = 1;
        b->msgs[i].msg_hdr.msg_name       = &b->addrs[i];
        b->msgs[i].msg_hdr.msg_namelen    = sizeof(b->addrs[i]);
        b->msgs[i].msg_hdr.msg_control    = b->ctrl[i];
        b->msgs[i].msg_hdr.msg_controllen = sizeof(b->ctrl[i]);
    }

    n = recvmmsg(fd, b->msgs, MAX_UDP_BATCH, 0, NULL);
#elif !defined(__MINGW32__)
    b->iov[0].iov_base = b->data;
    b->iov[0].iov_len  = b->slot_size;
    memset(&b->msgs[0], 0, sizeof(b->msgs[0]));
    b->msgs[0].msg_hdr.msg_iov        = &b->iov[0];
    b->msgs[0].msg_hdr.msg_iovlen     = 1;
    b->msgs[0].msg_hdr.msg_name       = &b->addrs[0];
    b->msgs[0].msg_hdr.msg_namelen    = sizeof(b->addrs[0]);
    b->msgs[0].msg_hdr.msg_control    = b->ctrl[0];
    b->msgs[0].msg_hdr.msg_controllen = sizeof(b->ctrl[0]);
    {
        ssize_t r = recvmsg(fd, &b->msgs[0].msg_hdr, 0);
        if (r < 0) {
            n = -1;
        } else {
            b->msgs[0].msg_len = (unsigned int)r;
            n = 1;
        }
    }
#else
    /* MinGW has neither recvmmsg nor recvmsg */
    {
        socklen_t al = sizeof(b->addrs[0]);
        ssize_t   r  = recvfrom(fd, b->data, b->slot_size, 0,
                                (struct sockaddr *)&b->addrs[0], &al);
        if (r < 0) {
            n = -1;
        } else {
            b->msgs[0].msg_len = (unsigned int)r;
            n = 1;
        }
    }
#endif

    if (n < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK)
            return 0;
        return -1;
    }
    return n;
}

static void
udp_batch_get(udp_batch_t *b, int idx, const char **data, size_t *len,
              struct sockaddr_storage **addr,
#if !defined(__MINGW32__)
              struct msghdr **hdr
#else
              void **hdr
#endif
              )
{
#if defined(__linux__)
    if (b->gro_mode) {
        size_t off = (size_t)idx * b->gro_seg;
        size_t rem = (off < b->gro_total) ? (b->gro_total - off) : 0;
        *data = b->gro_buf + off;
        *len  = (rem < b->gro_seg) ? rem : b->gro_seg;
        *addr = &b->addrs[0];
        *hdr  = &b->msgs[0].msg_hdr;
        return;
    }
#endif
    *data = b->data + (size_t)idx * b->slot_size;
    *len  = b->msgs[idx].msg_len;
    *addr = &b->addrs[idx];
#if !defined(__MINGW32__)
    *hdr  = &b->msgs[idx].msg_hdr;
#else
    *hdr  = NULL;
#endif
}

static char *
hash_key(const int af, const struct sockaddr_storage *addr)
{
    size_t addr_len = sizeof(struct sockaddr_storage);
    static char key[HASH_KEY_LEN];

    memset(key, 0, HASH_KEY_LEN);
    memcpy(key, &af, sizeof(int));
    memcpy(key + sizeof(int), (const uint8_t *)addr, addr_len);

    return key;
}

#if defined(MODULE_REDIR) || defined(MODULE_REMOTE)

static int
construct_udprelay_header(const struct sockaddr_storage *in_addr,
                          char *addr_header)
{
    int addr_header_len = 0;

    if (in_addr->ss_family == AF_INET) {
        struct sockaddr_in *addr = (struct sockaddr_in *)in_addr;
        size_t addr_len          = sizeof(struct in_addr);

        addr_header[addr_header_len++] = 1;
        memcpy(addr_header + addr_header_len, &addr->sin_addr, addr_len);
        addr_header_len += addr_len;
        memcpy(addr_header + addr_header_len, &addr->sin_port, 2);
        addr_header_len += 2;
    } else if (in_addr->ss_family == AF_INET6) {
        struct sockaddr_in6 *addr = (struct sockaddr_in6 *)in_addr;
        size_t addr_len           = sizeof(struct in6_addr);

        addr_header[addr_header_len++] = 4;
        memcpy(addr_header + addr_header_len, &addr->sin6_addr, addr_len);
        addr_header_len += addr_len;
        memcpy(addr_header + addr_header_len, &addr->sin6_port, 2);
        addr_header_len += 2;
    } else {
        return 0;
    }

    return addr_header_len;
}

#endif

static int
parse_udprelay_header(const char *buf, const size_t buf_len,
                      char *host, char *port, struct sockaddr_storage *storage)
{
    if (buf_len < 4) {
        return 0;
    }
    const uint8_t atyp = *(uint8_t *)buf;
    int offset         = 1;

    // get remote addr and port
    if ((atyp & ADDRTYPE_MASK) == 1) {
        // IP V4
        size_t in_addr_len = sizeof(struct in_addr);
        if (buf_len >= in_addr_len + 3) {
            if (storage != NULL) {
                struct sockaddr_in *addr = (struct sockaddr_in *)storage;
                addr->sin_family = AF_INET;
                memcpy(&addr->sin_addr, buf + offset, sizeof(struct in_addr));
                memcpy(&addr->sin_port, buf + offset + in_addr_len, sizeof(uint16_t));
            }
            if (host != NULL) {
                inet_ntop(AF_INET, (const void *)(buf + offset),
                          host, INET_ADDRSTRLEN);
            }
            offset += in_addr_len;
        }
    } else if ((atyp & ADDRTYPE_MASK) == 3) {
        // Domain name
        uint8_t name_len = *(uint8_t *)(buf + offset);
        if (name_len + 4 <= buf_len) {
            if (storage != NULL) {
                char tmp[MAX_HOSTNAME_LEN] = { 0 };
                struct cork_ip ip;
                memcpy(tmp, buf + offset + 1, name_len);
                if (cork_ip_init(&ip, tmp) != -1) {
                    if (ip.version == 4) {
                        struct sockaddr_in *addr = (struct sockaddr_in *)storage;
                        inet_pton(AF_INET, tmp, &(addr->sin_addr));
                        memcpy(&addr->sin_port, buf + offset + 1 + name_len, sizeof(uint16_t));
                        addr->sin_family = AF_INET;
                    } else if (ip.version == 6) {
                        struct sockaddr_in6 *addr = (struct sockaddr_in6 *)storage;
                        inet_pton(AF_INET, tmp, &(addr->sin6_addr));
                        memcpy(&addr->sin6_port, buf + offset + 1 + name_len, sizeof(uint16_t));
                        addr->sin6_family = AF_INET6;
                    }
                }
            }
            if (host != NULL) {
                memcpy(host, buf + offset + 1, name_len);
            }
            offset += 1 + name_len;
        }
    } else if ((atyp & ADDRTYPE_MASK) == 4) {
        // IP V6
        size_t in6_addr_len = sizeof(struct in6_addr);
        if (buf_len >= in6_addr_len + 3) {
            if (storage != NULL) {
                struct sockaddr_in6 *addr = (struct sockaddr_in6 *)storage;
                addr->sin6_family = AF_INET6;
                memcpy(&addr->sin6_addr, buf + offset, sizeof(struct in6_addr));
                memcpy(&addr->sin6_port, buf + offset + in6_addr_len, sizeof(uint16_t));
            }
            if (host != NULL) {
                inet_ntop(AF_INET6, (const void *)(buf + offset),
                          host, INET6_ADDRSTRLEN);
            }
            offset += in6_addr_len;
        }
    }

    if (offset == 1) {
        LOGE("[udp] invalid header with addr type %d", atyp);
        return 0;
    }

    if (port != NULL) {
        sprintf(port, "%d", load16_be(buf + offset));
    }
    offset += 2;

    return offset;
}

static char *
get_addr_str(const struct sockaddr *sa, bool has_port)
{
    static char s[SS_ADDRSTRLEN];
    memset(s, 0, SS_ADDRSTRLEN);
    char addr[INET6_ADDRSTRLEN] = { 0 };
    char port[PORTSTRLEN]       = { 0 };
    uint16_t p;
    struct sockaddr_in sa_in;
    struct sockaddr_in6 sa_in6;

    switch (sa->sa_family) {
    case AF_INET:
        memcpy(&sa_in, sa, sizeof(struct sockaddr_in));
        inet_ntop(AF_INET, &sa_in.sin_addr, addr, INET_ADDRSTRLEN);
        p = ntohs(sa_in.sin_port);
        sprintf(port, "%d", p);
        break;

    case AF_INET6:
        memcpy(&sa_in6, sa, sizeof(struct sockaddr_in6));
        inet_ntop(AF_INET6, &sa_in6.sin6_addr, addr, INET6_ADDRSTRLEN);
        p = ntohs(sa_in6.sin6_port);
        sprintf(port, "%d", p);
        break;

    default:
        strncpy(s, "Unknown AF", SS_ADDRSTRLEN);
    }

    int addr_len = strlen(addr);
    int port_len = strlen(port);
    memcpy(s, addr, addr_len);

    if (has_port) {
        memcpy(s + addr_len + 1, port, port_len);
        s[addr_len] = ':';
    }

    return s;
}

int
create_remote_socket(int ipv6)
{
    int remote_sock;

    if (ipv6) {
        // Try to bind IPv6 first
        struct sockaddr_in6 addr;
        memset(&addr, 0, sizeof(struct sockaddr_in6));
        addr.sin6_family = AF_INET6;
        addr.sin6_addr   = in6addr_any;
        addr.sin6_port   = 0;
        remote_sock      = socket(AF_INET6, SOCK_DGRAM, 0);
        if (remote_sock == -1) {
            ERROR("[udp] cannot create socket");
            return -1;
        }
#ifdef MODULE_REMOTE
        if (is_bind_local_addr) {
            if (local_addr_v6.ss_family == AF_INET6) {
                if (bind_to_addr(&local_addr_v6, remote_sock) == -1) {
                    ERROR("bind_to_addr");
                    FATAL("[udp] cannot bind socket");
                    return -1;
                }
            }
        } else {
#endif
        if (bind(remote_sock, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
            FATAL("[udp] cannot bind socket");
            return -1;
        }
#ifdef MODULE_REMOTE
    }
#endif
    } else {
        // Or else bind to IPv4
        struct sockaddr_in addr;
        memset(&addr, 0, sizeof(struct sockaddr_in));
        addr.sin_family      = AF_INET;
        addr.sin_addr.s_addr = INADDR_ANY;
        addr.sin_port        = 0;
        remote_sock          = socket(AF_INET, SOCK_DGRAM, 0);
        if (remote_sock == -1) {
            ERROR("[udp] cannot create socket");
            return -1;
        }
#ifdef MODULE_REMOTE
        if (is_bind_local_addr) {
            if (local_addr_v4.ss_family == AF_INET) {
                if (bind_to_addr(&local_addr_v4, remote_sock) == -1) {
                    ERROR("bind_to_addr");
                    FATAL("[udp] cannot bind socket");
                    return -1;
                }
            }
        } else {
#endif
        if (bind(remote_sock, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
            FATAL("[udp] cannot bind remote");
            return -1;
        }
#ifdef MODULE_REMOTE
    }
#endif
    }
    return remote_sock;
}

int
create_server_socket(const char *host, const char *port)
{
    struct addrinfo hints;
    struct addrinfo *result, *rp, *ipv4v6bindall;
    int s, server_sock;

    memset(&hints, 0, sizeof(struct addrinfo));
    hints.ai_family   = AF_UNSPEC;               /* Return IPv4 and IPv6 choices */
    hints.ai_socktype = SOCK_DGRAM;              /* We want a UDP socket */
    hints.ai_flags    = AI_PASSIVE | AI_ADDRCONFIG; /* For wildcard IP address */
    hints.ai_protocol = IPPROTO_UDP;

    s = getaddrinfo(host, port, &hints, &result);
    if (s != 0) {
        LOGE("[udp] getaddrinfo: %s", gai_strerror(s));
        return -1;
    }

    if (result == NULL) {
        LOGE("[udp] cannot bind");
        return -1;
    }

    rp = result;

    /*
     * On Linux, with net.ipv6.bindv6only = 0 (the default), getaddrinfo(NULL) with
     * AI_PASSIVE returns 0.0.0.0 and :: (in this order). AI_PASSIVE was meant to
     * return a list of addresses to listen on, but it is impossible to listen on
     * 0.0.0.0 and :: at the same time, if :: implies dualstack mode.
     */
    if (!host) {
        ipv4v6bindall = result;

        /* Loop over all address infos found until a IPV6 address is found. */
        while (ipv4v6bindall) {
            if (ipv4v6bindall->ai_family == AF_INET6) {
                rp = ipv4v6bindall; /* Take first IPV6 address available */
                break;
            }
            ipv4v6bindall = ipv4v6bindall->ai_next; /* Get next address info, if any */
        }
    }

    for (/*rp = result*/; rp != NULL; rp = rp->ai_next) {
        server_sock = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (server_sock == -1) {
            continue;
        }

        if (rp->ai_family == AF_INET6) {
            int ipv6only = host ? 1 : 0;
            setsockopt(server_sock, IPPROTO_IPV6, IPV6_V6ONLY, &ipv6only, sizeof(ipv6only));
        }

        int opt = 1;
        setsockopt(server_sock, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
#ifdef SO_NOSIGPIPE
        set_nosigpipe(server_sock);
#endif
        if (reuse_port) {
            int err = set_reuseport(server_sock);
            if (err == 0) {
                LOGI("udp port reuse enabled");
            }
        }

#ifdef TUNNEL_PKTINFO
        if (rp->ai_family == AF_INET6 &&
            setsockopt(server_sock, IPPROTO_IPV6, IPV6_RECVPKTINFO, &opt, sizeof(opt))) {
            FATAL("[udp] setsockopt IPV6_RECVPKTINFO");
        }
#endif

#ifdef MODULE_REDIR
        int sol    = rp->ai_family == AF_INET ? SOL_IP : SOL_IPV6;
        int flag_t = rp->ai_family == AF_INET ? IP_TRANSPARENT : IPV6_TRANSPARENT;
        int flag_r = rp->ai_family == AF_INET ? IP_RECVORIGDSTADDR : IPV6_RECVORIGDSTADDR;

        if (setsockopt(server_sock, sol, flag_t, &opt, sizeof(opt))) {
            ERROR("[udp] setsockopt IP_TRANSPARENT");
            exit(EXIT_FAILURE);
        }

        if (setsockopt(server_sock, sol, flag_r, &opt, sizeof(opt))) {
            FATAL("[udp] setsockopt IP_RECVORIGDSTADDR");
        }
#endif

        s = bind(server_sock, rp->ai_addr, rp->ai_addrlen);
        if (s == 0) {
            /* We managed to bind successfully! */
            break;
        } else {
            ERROR("[udp] bind");
        }

        close(server_sock);
        server_sock = -1;
    }

    freeaddrinfo(result);

    return server_sock;
}

remote_ctx_t *
new_remote(int fd, server_ctx_t *server_ctx)
{
    remote_ctx_t *ctx = ss_malloc(sizeof(remote_ctx_t));
    memset(ctx, 0, sizeof(remote_ctx_t));

    udp_gso_enable_gro(fd);
    ctx->fd         = fd;
    ctx->server_ctx = server_ctx;
    ctx->af         = AF_UNSPEC;
#ifdef MODULE_REDIR
    ctx->tp_fd = -1;    /* the memset above left it at 0, a valid descriptor */
#endif

    ev_io_init(&ctx->io, remote_recv_cb, fd, EV_READ);
    ev_timer_init(&ctx->watcher, remote_timeout_cb, server_ctx->timeout,
                  server_ctx->timeout);

    return ctx;
}

server_ctx_t *
new_server_ctx(int fd)
{
    server_ctx_t *ctx = ss_malloc(sizeof(server_ctx_t));
    memset(ctx, 0, sizeof(server_ctx_t));

    ctx->fd = fd;

    ev_io_init(&ctx->io, server_recv_cb, fd, EV_READ);

    return ctx;
}

#ifdef MODULE_REMOTE
struct query_ctx *
new_query_ctx(char *buf, size_t len)
{
    struct query_ctx *ctx = ss_malloc(sizeof(struct query_ctx));
    memset(ctx, 0, sizeof(struct query_ctx));
    ctx->buf = ss_malloc(sizeof(buffer_t));
    balloc(ctx->buf, len);
    memcpy(ctx->buf->data, buf, len);
    ctx->buf->len = len;
    return ctx;
}

void
close_and_free_query(EV_P_ struct query_ctx *ctx)
{
    if (ctx != NULL) {
        if (ctx->buf != NULL) {
            bfree(ctx->buf);
            ss_free(ctx->buf);
        }
        ss_free(ctx);
    }
}

#endif

#ifdef MODULE_REDIR
/* Compares family, address and port only. sockaddr_storage has padding that
 * may differ between two otherwise equal addresses.
 */
static int
same_sockaddr(const struct sockaddr_storage *a, const struct sockaddr_storage *b)
{
    if (a->ss_family != b->ss_family)
        return 0;

    if (a->ss_family == AF_INET) {
        const struct sockaddr_in *x = (const struct sockaddr_in *)a;
        const struct sockaddr_in *y = (const struct sockaddr_in *)b;
        return x->sin_port == y->sin_port &&
               x->sin_addr.s_addr == y->sin_addr.s_addr;
    }
    if (a->ss_family == AF_INET6) {
        const struct sockaddr_in6 *x = (const struct sockaddr_in6 *)a;
        const struct sockaddr_in6 *y = (const struct sockaddr_in6 *)b;
        return x->sin6_port == y->sin6_port &&
               memcmp(&x->sin6_addr, &y->sin6_addr, sizeof(x->sin6_addr)) == 0;
    }
    return 0;
}

/* Socket for sending a reply as if it came from dst_addr. Returns -1 on
 * failure, having closed the descriptor itself.
 */
static int
tproxy_socket_new(const struct sockaddr_storage *src_addr,
                  const struct sockaddr_storage *dst_addr)
{
    int fd, opt = 1, sol, flag;

    fd = socket(src_addr->ss_family, SOCK_DGRAM, 0);
    if (fd < 0) {
        ERROR("[udp] remote_recv_socket");
        return -1;
    }

    sol  = src_addr->ss_family == AF_INET6 ? SOL_IPV6 : SOL_IP;
    flag = src_addr->ss_family == AF_INET6 ? IPV6_TRANSPARENT : IP_TRANSPARENT;
    if (setsockopt(fd, sol, flag, &opt, sizeof(opt))) {
        ERROR("[udp] remote_recv_setsockopt");
        close(fd);
        return -1;
    }
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt))) {
        ERROR("[udp] remote_recv_setsockopt");
        close(fd);
        return -1;
    }
    if (bind(fd, (const struct sockaddr *)dst_addr,
             get_sockaddr_len((struct sockaddr *)dst_addr)) != 0) {
        ERROR("[udp] remote_recv_bind");
        close(fd);
        return -1;
    }
    return fd;
}
#endif

void
close_and_free_remote(EV_P_ remote_ctx_t *ctx)
{
    if (ctx != NULL) {
        ev_timer_stop(EV_A_ & ctx->watcher);
        ev_io_stop(EV_A_ & ctx->io);
        udp_send_batch_flush_fd(ctx->fd);
        close(ctx->fd);
#ifdef MODULE_REDIR
        /* Every way a session ends - timeout, cache eviction, shutdown -
         * reaches this function, so the cached socket is closed here too.
         */
        if (ctx->tp_fd >= 0) {
            udp_send_batch_flush_fd(ctx->tp_fd);
            close(ctx->tp_fd);
            ctx->tp_fd = -1;
        }
#endif
        ss_free(ctx);
    }
}

static void
remote_timeout_cb(EV_P_ ev_timer *watcher, int revents)
{
    remote_ctx_t *remote_ctx
        = cork_container_of(watcher, remote_ctx_t, watcher);

    if (verbose) {
        LOGI("[udp] connection timeout");
    }

    char *key = hash_key(remote_ctx->af, &remote_ctx->src_addr);
    cache_remove(remote_ctx->server_ctx->conn_cache, key, HASH_KEY_LEN);
}

#ifdef MODULE_REMOTE
static void
resolv_free_cb(void *data)
{
    struct query_ctx *ctx = (struct query_ctx *)data;
    if (ctx->buf != NULL) {
        bfree(ctx->buf);
        ss_free(ctx->buf);
    }
    ss_free(ctx);
}

static void
resolv_cb(struct sockaddr *addr, void *data)
{
    struct query_ctx *query_ctx = (struct query_ctx *)data;
    struct ev_loop *loop        = query_ctx->server_ctx->loop;

    if (addr == NULL) {
        LOGE("[udp] unable to resolve");
    } else {
        remote_ctx_t *remote_ctx = query_ctx->remote_ctx;
        int cache_hit            = 0;

        // Lookup in the conn cache
        if (remote_ctx == NULL) {
            char *key = hash_key(AF_UNSPEC, &query_ctx->src_addr);
            cache_lookup(query_ctx->server_ctx->conn_cache, key, HASH_KEY_LEN, (void *)&remote_ctx);
        }

        if (remote_ctx == NULL) {
            int remotefd = create_remote_socket(addr->sa_family == AF_INET6);
            if (remotefd != -1) {
                setnonblocking(remotefd);
#ifdef SO_BROADCAST
                set_broadcast(remotefd);
#endif
#ifdef SO_NOSIGPIPE
                set_nosigpipe(remotefd);
#endif
#ifdef SET_INTERFACE
                if (query_ctx->server_ctx->iface) {
                    if (setinterface(remotefd, query_ctx->server_ctx->iface) == -1)
                        ERROR("setinterface");
                }
#endif
                remote_ctx             = new_remote(remotefd, query_ctx->server_ctx);
                remote_ctx->src_addr   = query_ctx->src_addr;
                remote_ctx->server_ctx = query_ctx->server_ctx;
            } else {
                ERROR("[udp] bind() error");
            }
        } else {
            cache_hit = 1;
        }

        if (remote_ctx != NULL) {
            if (addr->sa_family == AF_INET)
                memcpy(&remote_ctx->dst_addr, addr, sizeof(struct sockaddr_in));
            else
                memcpy(&remote_ctx->dst_addr, addr, sizeof(struct sockaddr_in6));

            size_t addr_len = get_sockaddr_len(addr);
            /* c-ares may invoke resolv_cb synchronously for /etc/hosts hits */
            udp_send_batch_flush_active();
            int s           = sendto(remote_ctx->fd, query_ctx->buf->data, query_ctx->buf->len,
                                     0, addr, addr_len);

            if (s == -1) {
                ERROR("[udp] sendto_remote");
                if (!cache_hit) {
                    close_and_free_remote(EV_A_ remote_ctx);
                }
            } else {
                if (!cache_hit) {
                    // Add to conn cache
                    char *key = hash_key(AF_UNSPEC, &remote_ctx->src_addr);
                    cache_insert(query_ctx->server_ctx->conn_cache, key, HASH_KEY_LEN, (void *)remote_ctx);
                    ev_io_start(EV_A_ & remote_ctx->io);
                    ev_timer_start(EV_A_ & remote_ctx->watcher);
                }
            }
        }
    }
}

#endif

/*
 * Handle packet idx of the batch. Returns 0 to continue with the next one,
 * -1 to stop.
 *
 * The "server has been closed" path below frees remote_ctx, which is w itself,
 * so it must return -1 or the caller would loop over freed memory.
 */
static int
remote_recv_one(EV_P_ ev_io *w, udp_batch_t *b, int idx, udp_send_batch_t *sb)
{
    remote_ctx_t *remote_ctx = (remote_ctx_t *)w;
    server_ctx_t *server_ctx = remote_ctx->server_ctx;

    // server has been closed
    if (server_ctx == NULL) {
        LOGE("[udp] invalid server");
        close_and_free_remote(EV_A_ remote_ctx);
        return -1;      /* w has been freed, must stop */
    }

    if (verbose) {
        LOGI("[udp] remote receive a packet");
    }

    const char *pkt_data;
    size_t pkt_len;
    struct sockaddr_storage *pkt_addr;
#if !defined(__MINGW32__)
    struct msghdr *pkt_hdr;
#else
    void *pkt_hdr;
#endif
    udp_batch_get(b, idx, &pkt_data, &pkt_len, &pkt_addr, &pkt_hdr);
    (void)pkt_hdr;

    struct sockaddr_storage src_addr;
    socklen_t src_addr_len = sizeof(struct sockaddr_storage);
    memset(&src_addr, 0, src_addr_len);

    buffer_t *buf = &remote_pkt_buf;
    brealloc(buf, pkt_len, buf_size);
    buf->idx = 0;

    /* Already received by udp_batch_recv(), just take it out of the slot */
    buf->len = pkt_len;
    if (pkt_len > 0)
        memcpy(buf->data, pkt_data, pkt_len);
    memcpy(&src_addr, pkt_addr, sizeof(src_addr));

    if (buf->len > packet_size) {
        if (verbose) {
            LOGI("[udp] remote_recv fragmentation, MTU at least be: " SIZE_FMT,
                 buf->len + PACKET_HEADER_SIZE);
        }
    }

#ifdef MODULE_LOCAL
    int err = server_ctx->crypto->decrypt_all(buf, server_ctx->crypto->cipher, buf_size);
    if (err) {
        LOGE("failed to handshake with %s: %s",
                get_addr_str((struct sockaddr *)&src_addr, false), "suspicious UDP packet");
        // drop the packet silently
        goto CLEAN_UP;
    }

#ifdef MODULE_REDIR
    struct sockaddr_storage dst_addr;
    memset(&dst_addr, 0, sizeof(struct sockaddr_storage));
    int len = parse_udprelay_header(buf->data, buf->len, NULL, NULL, &dst_addr);

    if (dst_addr.ss_family != AF_INET && dst_addr.ss_family != AF_INET6) {
        LOGI("[udp] ss-redir does not support domain name");
        goto CLEAN_UP;
    }
#else
    int len = parse_udprelay_header(buf->data, buf->len, NULL, NULL, NULL);
#endif

    if (len == 0) {
        // error when parsing header
        LOGE("[udp] error in parse header");
        goto CLEAN_UP;
    }

#if defined(MODULE_TUNNEL) || defined(MODULE_REDIR)
    // Construct packet
    buf->len -= len;
    memmove(buf->data, buf->data + len, buf->len);
#else
#ifdef __ANDROID__
    rx += buf->len;
    stat_update_cb();
#endif
    // Construct packet
    brealloc(buf, buf->len + 3, buf_size);
    memmove(buf->data + 3, buf->data, buf->len);
    memset(buf->data, 0, 3);
    buf->len += 3;
#endif

#endif

#ifdef MODULE_REMOTE

    rx += buf->len;

    // Reconstruct UDP response header
    char addr_header[MAX_ADDR_HEADER_SIZE];
    int addr_header_len = construct_udprelay_header(&src_addr, addr_header);

    // Construct packet
    brealloc(buf, buf->len + addr_header_len, buf_size);
    memmove(buf->data + addr_header_len, buf->data, buf->len);
    memcpy(buf->data, addr_header, addr_header_len);
    buf->len += addr_header_len;

    int err = server_ctx->crypto->encrypt_all(buf, server_ctx->crypto->cipher, buf_size);
    if (err) {
        // drop the packet silently
        goto CLEAN_UP;
    }

#endif

    if (buf->len > packet_size) {
        if (verbose) {
            LOGI("[udp] remote_recv_sendto fragmentation, MTU at least be: " SIZE_FMT, buf->len + PACKET_HEADER_SIZE);
        }
    }

    size_t remote_src_addr_len = get_sockaddr_len((struct sockaddr *)&remote_ctx->src_addr);

#ifdef MODULE_REDIR

    int src_fd;
    int keep = 0;       /* whether src_fd is the cached one, not to be closed */

    if (remote_ctx->tp_fd >= 0 &&
        same_sockaddr(&remote_ctx->tp_addr, &dst_addr)) {
        src_fd = remote_ctx->tp_fd;
        keep   = 1;
    } else {
        /* Destination changed, so the cached socket is bound to the wrong
         * address and has to go.
         */
        if (remote_ctx->tp_fd >= 0) {
            udp_send_batch_flush_fd(remote_ctx->tp_fd);
            close(remote_ctx->tp_fd);
            remote_ctx->tp_fd = -1;
        }

        if (same_sockaddr(&remote_ctx->tp_addr, &dst_addr)) {
            remote_ctx->tp_hits++;
        } else {
            memcpy(&remote_ctx->tp_addr, &dst_addr, sizeof(dst_addr));
            remote_ctx->tp_hits = 1;
        }

        src_fd = tproxy_socket_new(&remote_ctx->src_addr, &dst_addr);
        if (src_fd < 0)
            goto CLEAN_UP;

        /* Only worth keeping once the session has shown it keeps replying to
         * the same destination; a lone request-response exchange would pay for
         * a descriptor it never reuses.
         */
        if (remote_ctx->tp_hits >= TPROXY_CACHE_HITS) {
            remote_ctx->tp_fd = src_fd;
            keep = 1;
        }
    }

    ssize_t s;
    if (keep) {
        s = udp_send_batch_add(sb, src_fd,
                               (struct sockaddr *)&remote_ctx->src_addr,
                               remote_src_addr_len, buf->data, buf->len);
    } else {
        udp_send_batch_flush(sb);
        s = sendto(src_fd, buf->data, buf->len, 0,
                   (struct sockaddr *)&remote_ctx->src_addr, remote_src_addr_len);
    }
    if (s == -1 && !(errno == EAGAIN || errno == EWOULDBLOCK)) {
        ERROR("[udp] remote_recv_sendto");
        if (keep) {
            udp_send_batch_flush_fd(src_fd);
            remote_ctx->tp_fd = -1;
        }
        close(src_fd);
        goto CLEAN_UP;
    }
    if (!keep)
        close(src_fd);

#elif defined(TUNNEL_PKTINFO)

    ssize_t s;
    if (remote_ctx->has_local) {
        udp_send_batch_flush(sb);
        s = tunnel_reply(server_ctx->fd, buf, remote_ctx, remote_src_addr_len);
    } else {
        s = udp_send_batch_add(sb, server_ctx->fd,
                               (struct sockaddr *)&remote_ctx->src_addr,
                               remote_src_addr_len, buf->data, buf->len);
    }
    if (s == -1 && !(errno == EAGAIN || errno == EWOULDBLOCK)) {
        ERROR("[udp] remote_recv_sendto");
        goto CLEAN_UP;
    }

#else

    ssize_t s = udp_send_batch_add(sb, server_ctx->fd,
                                   (struct sockaddr *)&remote_ctx->src_addr,
                                   remote_src_addr_len, buf->data, buf->len);
    if (s == -1 && !(errno == EAGAIN || errno == EWOULDBLOCK)) {
        ERROR("[udp] remote_recv_sendto");
        goto CLEAN_UP;
    }

#endif

    // handle the UDP packet successfully,
    // triger the timer
    ev_timer_again(EV_A_ & remote_ctx->watcher);

CLEAN_UP:

    return 0;
}

static void
remote_recv_cb(EV_P_ ev_io *w, int revents)
{
    remote_ctx_t *remote_ctx = (remote_ctx_t *)w;
    udp_send_batch_t sb;
    int n, i, handled = 0;

    udp_send_batch_begin(&sb, remote_send_buf);
    do {
        n = udp_batch_recv(remote_ctx->fd, &remote_batch);
        if (n <= 0) {
            if (n < 0)
                ERROR("[udp] remote_recvmmsg");
            break;
        }
        for (i = 0; i < n; i++) {
            if (remote_recv_one(EV_A_ w, &remote_batch, i, &sb) != 0)
                goto out;
            handled++;
        }
    } while (udp_gso_enabled && handled < MAX_UDP_BATCH);
out:
    udp_send_batch_end(&sb);
}

/*
 * Handle packet idx of the batch. Returns 0 to continue with the next one,
 * -1 to stop. Here w is the server_ctx, which this function never frees, so
 * the caller's loop is safe.
 */
static int
server_recv_one(EV_P_ ev_io *w, udp_batch_t *b, int idx, udp_send_batch_t *sb)
{
    server_ctx_t *server_ctx = (server_ctx_t *)w;
    const char *pkt_data;
    size_t pkt_len;
    struct sockaddr_storage *pkt_addr;
#if !defined(__MINGW32__)
    struct msghdr *pkt_hdr;
#else
    void *pkt_hdr;
#endif
    udp_batch_get(b, idx, &pkt_data, &pkt_len, &pkt_addr, &pkt_hdr);

    struct sockaddr_storage src_addr;
    memset(&src_addr, 0, sizeof(struct sockaddr_storage));

    buffer_t *buf = &server_pkt_buf;
    brealloc(buf, pkt_len, buf_size);
    buf->idx = 0;

    unsigned int offset = 0;

    /* Already received by udp_batch_recv(), just take it out of the slot */
    buf->len = pkt_len;
    if (pkt_len > 0)
        memcpy(buf->data, pkt_data, pkt_len);
    memcpy(&src_addr, pkt_addr, sizeof(src_addr));

    if (buf->len > packet_size) {
        if (verbose) {
            LOGI("[udp] UDP server_recv fragmentation, MTU at least be: " SIZE_FMT,
                 buf->len + PACKET_HEADER_SIZE);
        }
    }

#ifdef MODULE_REDIR
    struct sockaddr_storage dst_addr;
    memset(&dst_addr, 0, sizeof(struct sockaddr_storage));

    /* The original destination arrives as a control message, filled in per
     * slot by recvmmsg (or shared across GRO segments from the same flow)
     */
    if (get_dstaddr(pkt_hdr, &dst_addr)) {
        LOGE("[udp] unable to get dest addr");
        goto CLEAN_UP;
    }
#endif

    if (verbose) {
        LOGI("[udp] server receive a packet");
    }

#ifdef MODULE_REMOTE
    tx += buf->len;

    int err = server_ctx->crypto->decrypt_all(buf, server_ctx->crypto->cipher, buf_size);
    if (err) {
        LOGE("failed to handshake with %s: %s",
                get_addr_str((struct sockaddr *)&src_addr, false), "suspicious UDP packet");
        // drop the packet silently
        goto CLEAN_UP;
    }
#endif

#ifdef MODULE_LOCAL
#if !defined(MODULE_TUNNEL) && !defined(MODULE_REDIR)
    if (buf->len < 3) {
        goto CLEAN_UP;
    }
#ifdef __ANDROID__
    tx += buf->len;
#endif
    uint8_t frag = *(uint8_t *)(buf->data + 2);
    offset += 3;
#endif
#endif

    /*
     *
     * SOCKS5 UDP Request
     * +----+------+------+----------+----------+----------+
     * |RSV | FRAG | ATYP | DST.ADDR | DST.PORT |   DATA   |
     * +----+------+------+----------+----------+----------+
     * | 2  |  1   |  1   | Variable |    2     | Variable |
     * +----+------+------+----------+----------+----------+
     *
     * SOCKS5 UDP Response
     * +----+------+------+----------+----------+----------+
     * |RSV | FRAG | ATYP | DST.ADDR | DST.PORT |   DATA   |
     * +----+------+------+----------+----------+----------+
     * | 2  |  1   |  1   | Variable |    2     | Variable |
     * +----+------+------+----------+----------+----------+
     *
     * shadowsocks UDP Request (before encrypted)
     * +------+----------+----------+----------+
     * | ATYP | DST.ADDR | DST.PORT |   DATA   |
     * +------+----------+----------+----------+
     * |  1   | Variable |    2     | Variable |
     * +------+----------+----------+----------+
     *
     * shadowsocks UDP Response (before encrypted)
     * +------+----------+----------+----------+
     * | ATYP | DST.ADDR | DST.PORT |   DATA   |
     * +------+----------+----------+----------+
     * |  1   | Variable |    2     | Variable |
     * +------+----------+----------+----------+
     *
     * shadowsocks UDP Request and Response (after encrypted)
     * +-------+--------------+
     * |   IV  |    PAYLOAD   |
     * +-------+--------------+
     * | Fixed |   Variable   |
     * +-------+--------------+
     *
     */

#ifdef MODULE_REDIR
    char addr_header[MAX_ADDR_HEADER_SIZE] = { 0 };
    int addr_header_len                    = construct_udprelay_header(&dst_addr, addr_header);

    if (addr_header_len == 0) {
        LOGE("[udp] failed to parse tproxy addr");
        goto CLEAN_UP;
    }

    // reconstruct the buffer
    brealloc(buf, buf->len + addr_header_len, buf_size);
    memmove(buf->data + addr_header_len, buf->data, buf->len);
    memcpy(buf->data, addr_header, addr_header_len);
    buf->len += addr_header_len;

#elif MODULE_TUNNEL

    char addr_header[MAX_ADDR_HEADER_SIZE] = { 0 };
    char *host                             = server_ctx->tunnel_addr.host;
    char *port                             = server_ctx->tunnel_addr.port;
    uint16_t port_num                      = (uint16_t)atoi(port);
    uint16_t port_net_num                  = htons(port_num);
    int addr_header_len                    = 0;

    struct cork_ip ip;
    if (cork_ip_init(&ip, host) != -1) {
        if (ip.version == 4) {
            // send as IPv4
            struct in_addr host_addr;
            memset(&host_addr, 0, sizeof(struct in_addr));
            int host_len = sizeof(struct in_addr);

            if (inet_pton(AF_INET, host, &host_addr) == -1) {
                FATAL("IP parser error");
            }
            addr_header[addr_header_len++] = 1;
            memcpy(addr_header + addr_header_len, &host_addr, host_len);
            addr_header_len += host_len;
        } else if (ip.version == 6) {
            // send as IPv6
            struct in6_addr host_addr;
            memset(&host_addr, 0, sizeof(struct in6_addr));
            int host_len = sizeof(struct in6_addr);

            if (inet_pton(AF_INET6, host, &host_addr) == -1) {
                FATAL("IP parser error");
            }
            addr_header[addr_header_len++] = 4;
            memcpy(addr_header + addr_header_len, &host_addr, host_len);
            addr_header_len += host_len;
        } else {
            FATAL("IP parser error");
        }
    } else {
        // send as domain
        int host_len = strlen(host);

        addr_header[addr_header_len++] = 3;
        addr_header[addr_header_len++] = host_len;
        memcpy(addr_header + addr_header_len, host, host_len);
        addr_header_len += host_len;
    }
    memcpy(addr_header + addr_header_len, &port_net_num, 2);
    addr_header_len += 2;

    // reconstruct the buffer
    brealloc(buf, buf->len + addr_header_len, buf_size);
    memmove(buf->data + addr_header_len, buf->data, buf->len);
    memcpy(buf->data, addr_header, addr_header_len);
    buf->len += addr_header_len;

#else

    char host[MAX_HOSTNAME_LEN] = { 0 };
    char port[MAX_PORT_STR_LEN] = { 0 };
    struct sockaddr_storage dst_addr;
    memset(&dst_addr, 0, sizeof(struct sockaddr_storage));

    int addr_header_len = parse_udprelay_header(buf->data + offset, buf->len - offset,
                                                host, port, &dst_addr);
    if (addr_header_len == 0) {
        // error in parse header
        goto CLEAN_UP;
    }

#endif

#ifdef MODULE_LOCAL
    char *key = hash_key(server_ctx->remote_addr->sa_family, &src_addr);
#else
    char *key = hash_key(dst_addr.ss_family, &src_addr);
#endif

    struct cache *conn_cache = server_ctx->conn_cache;

    remote_ctx_t *remote_ctx = NULL;
    cache_lookup(conn_cache, key, HASH_KEY_LEN, (void *)&remote_ctx);

    if (remote_ctx != NULL) {
        if (sockaddr_cmp(&src_addr, &remote_ctx->src_addr, sizeof(src_addr))) {
            remote_ctx = NULL;
        }
    }

    // reset the timer
    if (remote_ctx != NULL) {
        ev_timer_again(EV_A_ & remote_ctx->watcher);
    }

    if (remote_ctx == NULL) {
        if (verbose) {
#ifdef MODULE_REDIR
            char src[SS_ADDRSTRLEN];
            char dst[SS_ADDRSTRLEN];
            strcpy(src, get_addr_str((struct sockaddr *)&src_addr, true));
            strcpy(dst, get_addr_str((struct sockaddr *)&dst_addr, true));
            LOGI("[%s] [udp] cache miss: %s <-> %s", s_port, dst, src);
#else
            LOGI("[%s] [udp] cache miss: %s:%s <-> %s", s_port, host, port,
                 get_addr_str((struct sockaddr *)&src_addr, true));
#endif
        }
    } else {
        if (verbose) {
#ifdef MODULE_REDIR
            char src[SS_ADDRSTRLEN];
            char dst[SS_ADDRSTRLEN];
            strcpy(src, get_addr_str((struct sockaddr *)&src_addr, true));
            strcpy(dst, get_addr_str((struct sockaddr *)&dst_addr, true));
            LOGI("[%s] [udp] cache hit: %s <-> %s", s_port, dst, src);
#else
            LOGI("[%s] [udp] cache hit: %s:%s <-> %s", s_port, host, port,
                 get_addr_str((struct sockaddr *)&src_addr, true));
#endif
        }
    }

#ifdef MODULE_LOCAL

#if !defined(MODULE_TUNNEL) && !defined(MODULE_REDIR)
    if (frag) {
        LOGE("[udp] drop a message since frag is not 0, but %d", frag);
        goto CLEAN_UP;
    }
#endif

    const struct sockaddr *remote_addr = server_ctx->remote_addr;
    const int remote_addr_len          = server_ctx->remote_addr_len;

    if (remote_ctx == NULL) {
        // Bind to any port
        int remotefd = create_remote_socket(remote_addr->sa_family == AF_INET6);
        if (remotefd < 0) {
            ERROR("[udp] udprelay bind() error");
            goto CLEAN_UP;
        }
        setnonblocking(remotefd);

#ifdef SO_NOSIGPIPE
        set_nosigpipe(remotefd);
#endif
#ifdef SET_INTERFACE
        if (server_ctx->iface) {
            if (setinterface(remotefd, server_ctx->iface) == -1)
                ERROR("setinterface");
        }
#endif

#ifdef __ANDROID__
        if (vpn) {
            if (protect_socket(remotefd) == -1) {
                ERROR("protect_socket");
                close(remotefd);
                goto CLEAN_UP;
            }
        }
#endif

        // Init remote_ctx
        remote_ctx           = new_remote(remotefd, server_ctx);
        remote_ctx->src_addr = src_addr;
        remote_ctx->af       = remote_addr->sa_family;

        // Add to conn cache
        cache_insert(conn_cache, key, HASH_KEY_LEN, (void *)remote_ctx);

        // Start remote io
        ev_io_start(EV_A_ & remote_ctx->io);
        ev_timer_start(EV_A_ & remote_ctx->watcher);
    }

#ifdef TUNNEL_PKTINFO
    remote_ctx->has_local = tunnel_local_addr(pkt_hdr, &src_addr,
                                              &remote_ctx->local);
#endif

    if (offset > 0) {
        buf->len -= offset;
        memmove(buf->data, buf->data + offset, buf->len);
    }

    int err = server_ctx->crypto->encrypt_all(buf, server_ctx->crypto->cipher, buf_size);

    if (err) {
        // drop the packet silently
        goto CLEAN_UP;
    }

    if (buf->len > packet_size) {
        if (verbose) {
            LOGI("[udp] server_recv_sendto fragmentation, MTU at least be: " SIZE_FMT, buf->len + PACKET_HEADER_SIZE);
        }
    }

    ssize_t s = udp_send_batch_add(sb, remote_ctx->fd, remote_addr, remote_addr_len,
                                   buf->data, buf->len);

    if (s == -1) {
        ERROR("[udp] server_recv_sendto");
    }

#else

    int cache_hit  = 0;
    int need_query = 0;

    char *addr_header = buf->data + offset;

    if (buf->len - addr_header_len > packet_size) {
        if (verbose) {
            LOGI("[udp] server_recv_sendto fragmentation, MTU at least be: " SSIZE_FMT,
                 buf->len - addr_header_len + PACKET_HEADER_SIZE);
        }
    }

    if (remote_ctx != NULL) {
        cache_hit = 1;
        if (dst_addr.ss_family != AF_INET && dst_addr.ss_family != AF_INET6) {
            need_query = 1;
        }
    } else {
        if (dst_addr.ss_family == AF_INET || dst_addr.ss_family == AF_INET6) {
            int remotefd = create_remote_socket(dst_addr.ss_family == AF_INET6);
            if (remotefd != -1) {
                setnonblocking(remotefd);
#ifdef SO_BROADCAST
                set_broadcast(remotefd);
#endif
#ifdef SO_NOSIGPIPE
                set_nosigpipe(remotefd);
#endif
#ifdef SET_INTERFACE
                if (server_ctx->iface) {
                    if (setinterface(remotefd, server_ctx->iface) == -1)
                        ERROR("setinterface");
                }
#endif
                remote_ctx             = new_remote(remotefd, server_ctx);
                remote_ctx->src_addr   = src_addr;
                remote_ctx->server_ctx = server_ctx;
                memcpy(&remote_ctx->dst_addr, &dst_addr, sizeof(struct sockaddr_storage));
            } else {
                ERROR("[udp] bind() error");
                goto CLEAN_UP;
            }
        }
    }

    if (remote_ctx != NULL && !need_query) {
        size_t addr_len = get_sockaddr_len((struct sockaddr *)&dst_addr);
        ssize_t s;
        if (cache_hit) {
            s = udp_send_batch_add(sb, remote_ctx->fd,
                                   (struct sockaddr *)&dst_addr, addr_len,
                                   buf->data + addr_header_len,
                                   buf->len - addr_header_len);
        } else {
            udp_send_batch_flush(sb);
            s = sendto(remote_ctx->fd, buf->data + addr_header_len,
                       buf->len - addr_header_len, 0,
                       (struct sockaddr *)&dst_addr, addr_len);
        }

        if (s == -1) {
            ERROR("[udp] sendto_remote");
            if (!cache_hit) {
                close_and_free_remote(EV_A_ remote_ctx);
            }
        } else {
            if (!cache_hit) {
                // Add to conn cache
                remote_ctx->af = dst_addr.ss_family;
                char *key = hash_key(remote_ctx->af, &remote_ctx->src_addr);
                cache_insert(server_ctx->conn_cache, key, HASH_KEY_LEN, (void *)remote_ctx);

                ev_io_start(EV_A_ & remote_ctx->io);
                ev_timer_start(EV_A_ & remote_ctx->watcher);
            }
        }
    } else {
        struct query_ctx *query_ctx = new_query_ctx(buf->data + addr_header_len,
                                                    buf->len - addr_header_len);
        query_ctx->server_ctx      = server_ctx;
        query_ctx->addr_header_len = addr_header_len;
        query_ctx->src_addr        = src_addr;
        memcpy(query_ctx->addr_header, addr_header, addr_header_len);

        if (need_query) {
            query_ctx->remote_ctx = remote_ctx;
        }

        resolv_start(host, htons(atoi(port)), resolv_cb, resolv_free_cb, query_ctx);
    }
#endif

CLEAN_UP:
    return 0;
}

static void
server_recv_cb(EV_P_ ev_io *w, int revents)
{
    server_ctx_t *server_ctx = (server_ctx_t *)w;
    udp_send_batch_t sb;
    int n, i, handled = 0;

    udp_send_batch_begin(&sb, server_send_buf);
    do {
        n = udp_batch_recv(server_ctx->fd, &server_batch);
        if (n <= 0) {
            if (n < 0)
                ERROR("[udp] server_recvmmsg");
            break;
        }
        for (i = 0; i < n; i++) {
            if (server_recv_one(EV_A_ w, &server_batch, i, &sb) != 0)
                goto out;
            handled++;
        }
    } while (udp_gso_enabled && handled < MAX_UDP_BATCH);
out:
    udp_send_batch_end(&sb);
}

void
free_cb(void *key, void *element)
{
    remote_ctx_t *remote_ctx = (remote_ctx_t *)element;

    if (verbose) {
        LOGI("[udp] one connection freed");
    }

    close_and_free_remote(EV_DEFAULT, remote_ctx);
}

/*
 * Wires one bound socket into the event loop. Every listening socket owns its
 * session cache, so the two sockets of a dual-stack listener never share state.
 */
static server_ctx_t *
start_server_ctx(struct ev_loop *loop, int serverfd,
#ifdef MODULE_LOCAL
                 const struct sockaddr *remote_addr, const int remote_addr_len,
#ifdef MODULE_TUNNEL
                 const ss_addr_t tunnel_addr,
#endif
#endif
                 crypto_t *crypto, int timeout, const char *iface)
{
    struct cache *conn_cache;
    server_ctx_t *server_ctx;

    if (server_num >= MAX_REMOTE_NUM) {
        LOGE("[udp] too many listening sockets");
        return NULL;
    }

    setnonblocking(serverfd);
    udp_gso_enable_gro(serverfd);

    cache_create(&conn_cache, MAX_UDP_CONN_NUM, free_cb);

    server_ctx = new_server_ctx(serverfd);
#ifdef MODULE_REMOTE
    server_ctx->loop = loop;
#endif
    server_ctx->timeout    = max(timeout, MIN_UDP_TIMEOUT);
    server_ctx->crypto     = crypto;
    server_ctx->iface      = iface;
    server_ctx->conn_cache = conn_cache;
#ifdef MODULE_LOCAL
    server_ctx->remote_addr     = remote_addr;
    server_ctx->remote_addr_len = remote_addr_len;
#ifdef MODULE_TUNNEL
    server_ctx->tunnel_addr = tunnel_addr;
#endif
#endif

    ev_io_start(loop, &server_ctx->io);

    server_ctx_list[server_num++] = server_ctx;

    return server_ctx;
}

int
init_udprelay(const char *server_host, const char *server_port,
#ifdef MODULE_LOCAL
              const struct sockaddr *remote_addr, const int remote_addr_len,
#ifdef MODULE_TUNNEL
              const ss_addr_t tunnel_addr,
#endif
#endif
              int mtu, crypto_t *crypto, int timeout, const char *iface)
{
    s_port = server_port;
    // Initialize ev loop
    struct ev_loop *loop = EV_DEFAULT;

    // Initialize MTU
    if (mtu > 0) {
        packet_size = mtu - PACKET_HEADER_SIZE;
        buf_size    = packet_size * 2;
    }

    // ////////////////////////////////////////////////
    // Setup server context

    // Bind to port
    int serverfd = create_server_socket(server_host, server_port);
    if (serverfd < 0) {
        return -1;
    }

    if (start_server_ctx(loop, serverfd,
#ifdef MODULE_LOCAL
                         remote_addr, remote_addr_len,
#ifdef MODULE_TUNNEL
                         tunnel_addr,
#endif
#endif
                         crypto, timeout, iface) == NULL) {
        close(serverfd);
        return -1;
    }

#if defined(MODULE_REDIR) || defined(MODULE_TUNNEL)
    /*
     * See is_ipv6_wildcard_socket(): a wildcard IPv6 socket is bound v6-only,
     * so IPv4 traffic needs a socket of its own. Losing it leaves IPv6 working
     * rather than failing the whole relay, so this only warns.
     */
    if (is_ipv6_wildcard_socket(serverfd)) {
        int serverfd_v4 = create_server_socket("0.0.0.0", server_port);
        if (serverfd_v4 < 0) {
            LOGE("[udp] cannot bind the IPv4 wildcard, IPv4 is not relayed");
        } else if (start_server_ctx(loop, serverfd_v4, remote_addr,
                                    remote_addr_len,
#ifdef MODULE_TUNNEL
                                    tunnel_addr,
#endif
                                    crypto, timeout, iface) == NULL) {
            close(serverfd_v4);
        } else {
            LOGI("[udp] dual stack: listening on both wildcards");
        }
    }
#endif

    return serverfd;
}

void
free_udprelay()
{
    struct ev_loop *loop = EV_DEFAULT;
    while (server_num > 0) {
        server_ctx_t *server_ctx = server_ctx_list[--server_num];
        ev_io_stop(loop, &server_ctx->io);
        close(server_ctx->fd);
        cache_delete(server_ctx->conn_cache, 0);
        ss_free(server_ctx);
        server_ctx_list[server_num] = NULL;
    }
#if defined(__linux__)
    ss_free(server_batch.gro_buf);
    server_batch.gro_buf = NULL;
    ss_free(remote_batch.gro_buf);
    remote_batch.gro_buf = NULL;
    ss_free(server_send_buf);
    server_send_buf = NULL;
    ss_free(remote_send_buf);
    remote_send_buf = NULL;
    active_sb       = NULL;
#endif
    udp_gso_enabled = 0;
    bfree(&server_pkt_buf);
    bfree(&remote_pkt_buf);
}
