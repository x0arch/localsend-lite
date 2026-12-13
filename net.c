#include "localsend.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <netinet/tcp.h>
#include <openssl/evp.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

static bool is_virtual_iface_name(const char *name) {
    if (!name || !*name) return true;
    static const char *const prefixes[] = {
        "lo", "Meta", "meta", "tun", "tap", "utun",
        "wg", "docker", "br-", "veth", "virbr", "tailscale", "zt"
    };
    for (size_t i = 0; i < sizeof(prefixes) / sizeof(prefixes[0]); i++) {
        size_t plen = strlen(prefixes[i]);
        if (strcmp(prefixes[i], "lo") == 0) {
            if (strcmp(name, "lo") == 0) return true;
        } else if (strncmp(name, prefixes[i], plen) == 0) {
            return true;
        }
    }
    return false;
}

static bool is_disallowed_ipv4(uint32_t ip_host) {
    if ((ip_host >> 24) == 127) return true;                  /* 127.0.0.0/8 */
    if ((ip_host >> 16) == 0xA9FEu) return true;              /* 169.254.0.0/16 */
    if ((ip_host & 0xFFFE0000u) == 0xC6120000u) return true;  /* 198.18.0.0/15 (FakeIP/Clash) */
    if (ip_host == 0) return true;
    return false;
}

int ls_list_lan_ifaces(LanIface *out, int max_ifaces) {
    struct ifaddrs *ifa = NULL;
    if (getifaddrs(&ifa) != 0) return 0;
    int count = 0;
    for (struct ifaddrs *it = ifa; it && count < max_ifaces; it = it->ifa_next) {
        if (!it->ifa_addr || it->ifa_addr->sa_family != AF_INET) continue;
        if (!(it->ifa_flags & IFF_UP)) continue;
        if (it->ifa_flags & (IFF_LOOPBACK | IFF_POINTOPOINT)) continue;
        if (is_virtual_iface_name(it->ifa_name)) continue;

        const struct sockaddr_in *sin = (const struct sockaddr_in *)it->ifa_addr;
        uint32_t ip_host = ntohl(sin->sin_addr.s_addr);
        if (is_disallowed_ipv4(ip_host)) continue;

        unsigned int idx = if_nametoindex(it->ifa_name);
        if (idx == 0) continue;

        LanIface *li = &out[count];
        memset(li, 0, sizeof(*li));
        snprintf(li->name, sizeof(li->name), "%s", it->ifa_name);
        li->ifindex = (int)idx;
        li->ip = sin->sin_addr;
        if (it->ifa_netmask && it->ifa_netmask->sa_family == AF_INET) {
            li->mask = ((const struct sockaddr_in *)it->ifa_netmask)->sin_addr;
        } else {
            li->mask.s_addr = htonl(0xFFFFFF00u);
        }
        inet_ntop(AF_INET, &li->ip, li->ip_str, sizeof(li->ip_str));
        count++;
    }
    freeifaddrs(ifa);
    return count;
}

void ls_normalize_ip(const struct sockaddr_storage *ss, char *out, size_t out_sz) {
    if (!ss || !out || out_sz == 0) return;
    out[0] = '\0';
    if (ss->ss_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)ss;
        inet_ntop(AF_INET, &sin->sin_addr, out, (socklen_t)out_sz);
    } else if (ss->ss_family == AF_INET6) {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)ss;
        if (IN6_IS_ADDR_V4MAPPED(&sin6->sin6_addr)) {
            struct in_addr v4;
            memcpy(&v4, &sin6->sin6_addr.s6_addr[12], sizeof(v4));
            inet_ntop(AF_INET, &v4, out, (socklen_t)out_sz);
        } else {
            inet_ntop(AF_INET6, &sin6->sin6_addr, out, (socklen_t)out_sz);
        }
    }
}

int ls_tcp_listen(uint16_t port, bool loopback_only) {
    int fd = -1;
    if (!loopback_only) {
        fd = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd >= 0) {
            int off = 0;
            int one = 1;
            setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof(off));
            setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
            struct sockaddr_in6 addr6;
            memset(&addr6, 0, sizeof(addr6));
            addr6.sin6_family = AF_INET6;
            addr6.sin6_addr = in6addr_any;
            addr6.sin6_port = htons(port);
            if (bind(fd, (struct sockaddr *)&addr6, sizeof(addr6)) == 0 && listen(fd, 64) == 0) {
                return fd;
            }
            close(fd);
            fd = -1;
        }
    }

    fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr4;
    memset(&addr4, 0, sizeof(addr4));
    addr4.sin_family = AF_INET;
    addr4.sin_port = htons(port);
    addr4.sin_addr.s_addr = loopback_only ? htonl(INADDR_LOOPBACK) : htonl(INADDR_ANY);
    if (bind(fd, (struct sockaddr *)&addr4, sizeof(addr4)) != 0 || listen(fd, 64) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

int ls_udp_open(uint16_t port, bool loopback_only) {
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));

    unsigned char ttl = 1;
    setsockopt(fd, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, sizeof(ttl));
    unsigned char loop = loopback_only ? 1 : 0;
    setsockopt(fd, IPPROTO_IP, IP_MULTICAST_LOOP, &loop, sizeof(loop));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = loopback_only ? htonl(INADDR_LOOPBACK) : htonl(INADDR_ANY);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }

    if (loopback_only) {
        struct ip_mreqn mreq;
        memset(&mreq, 0, sizeof(mreq));
        inet_pton(AF_INET, LS_MCAST_ADDR, &mreq.imr_multiaddr);
        mreq.imr_address.s_addr = htonl(INADDR_LOOPBACK);
        setsockopt(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq, sizeof(mreq));
    } else {
        LanIface ifaces[16];
        int n = ls_list_lan_ifaces(ifaces, 16);
        for (int i = 0; i < n; i++) {
            struct ip_mreqn mreq;
            memset(&mreq, 0, sizeof(mreq));
            inet_pton(AF_INET, LS_MCAST_ADDR, &mreq.imr_multiaddr);
            mreq.imr_address = ifaces[i].ip;
            mreq.imr_ifindex = ifaces[i].ifindex;
            setsockopt(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq, sizeof(mreq));
        }
    }
    return fd;
}

int ls_netlink_open(void) {
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (fd < 0) return -1;
    struct sockaddr_nl sa;
    memset(&sa, 0, sizeof(sa));
    sa.nl_family = AF_NETLINK;
    sa.nl_groups = RTMGRP_IPV4_IFADDR | RTMGRP_LINK;
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static bool same_lan_iface(const LanIface *a, const LanIface *b) {
    return a->ifindex == b->ifindex && a->ip.s_addr == b->ip.s_addr;
}

static bool mcast_membership_op(int udp_fd, int optname, const LanIface *iface) {
    struct ip_mreqn mreq;
    memset(&mreq, 0, sizeof(mreq));
    inet_pton(AF_INET, LS_MCAST_ADDR, &mreq.imr_multiaddr);
    mreq.imr_address = iface->ip;
    mreq.imr_ifindex = iface->ifindex;
    return setsockopt(udp_fd, IPPROTO_IP, optname, &mreq, sizeof(mreq)) == 0;
}

int ls_udp_sync_mcast(int udp_fd, bool loopback_only, LanIface *joined,
                      int *joined_count, int max_joined, bool force_rejoin) {
    if (udp_fd < 0 || !joined || !joined_count || max_joined <= 0) return 0;
    if (loopback_only) return *joined_count;

    LanIface cur[16];
    int cap = max_joined < 16 ? max_joined : 16;
    int cur_n = ls_list_lan_ifaces(cur, cap);

    for (int j = 0; j < *joined_count; j++) {
        bool still_present = false;
        for (int i = 0; i < cur_n; i++) {
            if (same_lan_iface(&joined[j], &cur[i])) {
                still_present = true;
                break;
            }
        }
        if (!still_present) {
            (void)mcast_membership_op(udp_fd, IP_DROP_MEMBERSHIP, &joined[j]);
        }
    }

    LanIface next_joined[16];
    int next_n = 0;
    for (int i = 0; i < cur_n && next_n < cap; i++) {
        bool was_joined = false;
        for (int j = 0; j < *joined_count; j++) {
            if (same_lan_iface(&joined[j], &cur[i])) {
                was_joined = true;
                break;
            }
        }
        if (was_joined && force_rejoin) {
            (void)mcast_membership_op(udp_fd, IP_DROP_MEMBERSHIP, &cur[i]);
        }
        if (!was_joined || force_rejoin) {
            if (mcast_membership_op(udp_fd, IP_ADD_MEMBERSHIP, &cur[i]) || errno == EADDRINUSE) {
                next_joined[next_n++] = cur[i];
            }
        } else {
            next_joined[next_n++] = cur[i];
        }
    }

    memcpy(joined, next_joined, (size_t)next_n * sizeof(LanIface));
    *joined_count = next_n;
    return next_n;
}

void ls_udp_send_mcast(int udp_fd, uint16_t port, const char *data, size_t len, bool loopback_only) {
    if (udp_fd < 0 || !data || len == 0) return;
    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons(port);

    if (loopback_only) {
        dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sendto(udp_fd, data, len, 0, (struct sockaddr *)&dst, sizeof(dst));
        return;
    }

    inet_pton(AF_INET, LS_MCAST_ADDR, &dst.sin_addr);
    LanIface ifaces[16];
    int n = ls_list_lan_ifaces(ifaces, 16);
    for (int i = 0; i < n; i++) {
        struct ip_mreqn mreq;
        memset(&mreq, 0, sizeof(mreq));
        mreq.imr_address = ifaces[i].ip;
        mreq.imr_ifindex = ifaces[i].ifindex;
        if (setsockopt(udp_fd, IPPROTO_IP, IP_MULTICAST_IF, &mreq, sizeof(mreq)) == 0) {
            sendto(udp_fd, data, len, 0, (struct sockaddr *)&dst, sizeof(dst));
        }
    }
}

int ls_unix_listen(const char *sock_path) {
    if (!sock_path || strlen(sock_path) >= sizeof(((struct sockaddr_un *)0)->sun_path)) return -1;
    struct stat st;
    if (lstat(sock_path, &st) == 0) {
        if (!S_ISSOCK(st.st_mode)) return -1;
        if (unlink(sock_path) != 0) return -1;
    } else if (errno != ENOENT) {
        return -1;
    }
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_un un;
    memset(&un, 0, sizeof(un));
    un.sun_family = AF_UNIX;
    snprintf(un.sun_path, sizeof(un.sun_path), "%s", sock_path);
    if (bind(fd, (struct sockaddr *)&un, sizeof(un)) != 0 || listen(fd, 8) != 0) {
        close(fd);
        return -1;
    }
    chmod(sock_path, 0600);
    return fd;
}

static void set_socket_timeouts(int fd, int timeout_ms) {
    struct timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

int ls_unix_connect(const char *sock_path) {
    if (!sock_path || strlen(sock_path) >= sizeof(((struct sockaddr_un *)0)->sun_path)) return -1;
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_un un;
    memset(&un, 0, sizeof(un));
    un.sun_family = AF_UNIX;
    snprintf(un.sun_path, sizeof(un.sun_path), "%s", sock_path);
    if (connect(fd, (struct sockaddr *)&un, sizeof(un)) != 0) {
        close(fd);
        return -1;
    }
    set_socket_timeouts(fd, 3000);
    return fd;
}

int ls_tcp_connect_timeout(const char *ip, uint16_t port, int timeout_ms) {
    struct sockaddr_storage ss;
    socklen_t slen = 0;
    memset(&ss, 0, sizeof(ss));
    struct sockaddr_in *s4 = (struct sockaddr_in *)&ss;
    struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&ss;
    if (inet_pton(AF_INET, ip, &s4->sin_addr) == 1) {
        s4->sin_family = AF_INET;
        s4->sin_port = htons(port);
        slen = sizeof(*s4);
    } else if (inet_pton(AF_INET6, ip, &s6->sin6_addr) == 1) {
        s6->sin6_family = AF_INET6;
        s6->sin6_port = htons(port);
        slen = sizeof(*s6);
    } else {
        return -1;
    }

    int fd = socket(ss.ss_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    int rc = connect(fd, (struct sockaddr *)&ss, slen);
    if (rc != 0 && errno != EINPROGRESS) {
        close(fd);
        return -1;
    }
    if (rc != 0) {
        struct pollfd pfd = { .fd = fd, .events = POLLOUT };
        int pr = poll(&pfd, 1, timeout_ms);
        if (pr <= 0 || !(pfd.revents & POLLOUT)) {
            close(fd);
            return -1;
        }
        int err = 0;
        socklen_t elen = sizeof(err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &elen) != 0 || err != 0) {
            close(fd);
            return -1;
        }
    }
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) fcntl(fd, F_SETFL, flags & ~O_NONBLOCK);
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    set_socket_timeouts(fd, timeout_ms > 1000 ? timeout_ms : 5000);
    return fd;
}

static ssize_t conn_read_raw(Conn *c, void *buf, size_t len) {
    if (c->ssl) {
        while (true) {
            int r = SSL_read(c->ssl, buf, (int)len);
            if (r > 0) return r;
            int err = SSL_get_error(c->ssl, r);
            if (err == SSL_ERROR_ZERO_RETURN) return 0;
            if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE ||
                (err == SSL_ERROR_SYSCALL && errno == EINTR)) {
                continue;
            }
            return -1;
        }
    } else {
        while (true) {
            ssize_t r = recv(c->fd, buf, len, 0);
            if (r < 0 && errno == EINTR) continue;
            return r;
        }
    }
}

bool conn_write_all(Conn *c, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        if (c->ssl) {
            int w = SSL_write(c->ssl, p + off, (int)(len - off));
            if (w > 0) {
                off += (size_t)w;
                continue;
            }
            int err = SSL_get_error(c->ssl, w);
            if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE ||
                (err == SSL_ERROR_SYSCALL && errno == EINTR)) {
                continue;
            }
            return false;
        } else {
            ssize_t w = send(c->fd, p + off, len - off, MSG_NOSIGNAL);
            if (w > 0) {
                off += (size_t)w;
                continue;
            }
            if (w < 0 && errno == EINTR) continue;
            return false;
        }
    }
    return true;
}

static bool ci_starts_with(const char *s, const char *prefix) {
    size_t plen = strlen(prefix);
    return strncasecmp(s, prefix, plen) == 0;
}

static void url_decode_inplace(char *s) {
    char *dst = s;
    for (char *src = s; *src; src++) {
        if (src[0] == '%' && isxdigit((unsigned char)src[1]) && isxdigit((unsigned char)src[2])) {
            char hex[3] = { src[1], src[2], '\0' };
            *dst++ = (char)strtol(hex, NULL, 16);
            src += 2;
        } else if (*src == '+') {
            *dst++ = ' ';
        } else {
            *dst++ = *src;
        }
    }
    *dst = '\0';
}

bool http_query_param(const char *query, const char *name, char *out, size_t out_sz) {
    if (!query || !*query || !name || !out || out_sz == 0) return false;
    size_t nlen = strlen(name);
    const char *p = query;
    while (*p) {
        const char *amp = strchr(p, '&');
        size_t seg_len = amp ? (size_t)(amp - p) : strlen(p);
        const char *eq = memchr(p, '=', seg_len);
        if (eq && (size_t)(eq - p) == nlen && strncmp(p, name, nlen) == 0) {
            size_t vlen = seg_len - nlen - 1;
            if (vlen >= out_sz) vlen = out_sz - 1;
            memcpy(out, eq + 1, vlen);
            out[vlen] = '\0';
            url_decode_inplace(out);
            return true;
        }
        if (!amp) break;
        p = amp + 1;
    }
    return false;
}

bool http_read_request(Conn *c, HttpReq *req) {
    memset(req, 0, sizeof(*req));
    req->content_length = -1;

    char buf[16384];
    size_t used = 0;
    const char *hdr_end = NULL;
    while (used < sizeof(buf) - 1) {
        ssize_t r = conn_read_raw(c, buf + used, sizeof(buf) - 1 - used);
        if (r <= 0) return false;
        used += (size_t)r;
        buf[used] = '\0';
        hdr_end = memmem(buf, used, "\r\n\r\n", 4);
        if (hdr_end) break;
    }
    if (!hdr_end) return false;

    size_t hdr_bytes = (size_t)(hdr_end - buf) + 4;
    if (used > hdr_bytes) {
        req->initial_len = used - hdr_bytes;
        if (req->initial_len > sizeof(req->initial_body)) return false;
        memcpy(req->initial_body, buf + hdr_bytes, req->initial_len);
    }

    char *line_end = strstr(buf, "\r\n");
    if (!line_end) return false;
    *line_end = '\0';
    char *sp1 = strchr(buf, ' ');
    if (!sp1) return false;
    *sp1 = '\0';
    char *sp2 = strchr(sp1 + 1, ' ');
    if (!sp2) return false;
    *sp2 = '\0';
    req->keep_alive = (strncmp(sp2 + 1, "HTTP/1.1", 8) == 0);

    snprintf(req->method, sizeof(req->method), "%.15s", buf);
    const char *raw_target = sp1 + 1;
    const char *q = strchr(raw_target, '?');
    if (q) {
        size_t plen = (size_t)(q - raw_target);
        if (plen >= sizeof(req->path)) plen = sizeof(req->path) - 1;
        memcpy(req->path, raw_target, plen);
        req->path[plen] = '\0';
        snprintf(req->query, sizeof(req->query), "%s", q + 1);
    } else {
        snprintf(req->path, sizeof(req->path), "%s", raw_target);
    }

    char *cur = line_end + 2;
    while (cur < hdr_end) {
        char *next = strstr(cur, "\r\n");
        if (!next) break;
        *next = '\0';
        char *colon = strchr(cur, ':');
        if (colon) {
            *colon = '\0';
            char *val = colon + 1;
            while (*val == ' ' || *val == '\t') val++;
            if (strcasecmp(cur, "Content-Length") == 0) {
                req->content_length = strtoll(val, NULL, 10);
            } else if (strcasecmp(cur, "Transfer-Encoding") == 0) {
                if (strcasestr(val, "chunked")) req->chunked = true;
            } else if (strcasecmp(cur, "Expect") == 0) {
                if (strcasestr(val, "100-continue")) req->expect_100 = true;
            } else if (strcasecmp(cur, "Connection") == 0) {
                if (strcasestr(val, "close")) req->keep_alive = false;
                else if (strcasestr(val, "keep-alive")) req->keep_alive = true;
            }
        }
        cur = next + 2;
    }

    if (req->expect_100) {
        static const char cont[] = "HTTP/1.1 100 Continue\r\n\r\n";
        if (!conn_write_all(c, cont, sizeof(cont) - 1)) return false;
    }
    return true;
}

typedef struct {
    Conn *c;
    char buf[16384];
    size_t pos;
    size_t len;
} ConnReader;

static void reader_init(ConnReader *cr, Conn *c, const char *init_data, size_t init_len) {
    cr->c = c;
    cr->pos = 0;
    cr->len = init_len;
    if (init_len > 0) memcpy(cr->buf, init_data, init_len);
}

static ssize_t reader_read(ConnReader *cr, void *dst, size_t n) {
    if (cr->pos < cr->len) {
        size_t avail = cr->len - cr->pos;
        size_t take = n < avail ? n : avail;
        memcpy(dst, cr->buf + cr->pos, take);
        cr->pos += take;
        return (ssize_t)take;
    }
    if (n < 256) {
        ssize_t r = conn_read_raw(cr->c, cr->buf, sizeof(cr->buf));
        if (r <= 0) return r;
        cr->pos = 0;
        cr->len = (size_t)r;
        size_t take = n < cr->len ? n : cr->len;
        memcpy(dst, cr->buf, take);
        cr->pos = take;
        return (ssize_t)take;
    }
    return conn_read_raw(cr->c, dst, n);
}

static bool reader_read_exact(ConnReader *cr, void *dst, size_t n) {
    uint8_t *p = dst;
    size_t off = 0;
    while (off < n) {
        ssize_t r = reader_read(cr, p + off, n - off);
        if (r <= 0) return false;
        off += (size_t)r;
    }
    return true;
}

static bool reader_read_line(ConnReader *cr, char *out, size_t out_sz) {
    size_t n = 0;
    while (n + 1 < out_sz) {
        uint8_t ch = 0;
        if (reader_read(cr, &ch, 1) != 1) return false;
        out[n++] = (char)ch;
        if (n >= 2 && out[n - 2] == '\r' && out[n - 1] == '\n') {
            out[n - 2] = '\0';
            return true;
        }
    }
    return false;
}

static void flush_file_cache_window(int fd, int64_t total, int64_t *sync_off, int64_t *evict_off) {
    const int64_t win = 16 * 1024 * 1024;
    if (fd < 0 || total - *sync_off < win) return;
    if (*sync_off > *evict_off) {
        /* Non-blocking hint: drop already-flushed clean pages without stalling TCP reads */
        (void)posix_fadvise(fd, *evict_off, *sync_off - *evict_off, POSIX_FADV_DONTNEED);
        *evict_off = *sync_off;
    }
    (void)sync_file_range(fd, *sync_off, total - *sync_off, SYNC_FILE_RANGE_WRITE);
    *sync_off = total;
}

static int stream_body_generic(Conn *c, HttpReq *req, int out_fd, SBuf *out_sb, int64_t max_bytes,
                               uint8_t sha256_out[32], int64_t *bytes_written) {
    ConnReader cr;
    reader_init(&cr, c, req->initial_body, req->initial_len);
    EVP_MD_CTX *md = NULL;
    if (sha256_out) {
        md = EVP_MD_CTX_new();
        if (!md || EVP_DigestInit_ex(md, EVP_sha256(), NULL) != 1) {
            EVP_MD_CTX_free(md);
            return -1;
        }
    }

    uint8_t *buf = malloc(LS_IO_BUF_SIZE);
    if (!buf) {
        EVP_MD_CTX_free(md);
        return -1;
    }

    int64_t total = 0;
    int64_t sync_off = 0;
    int64_t evict_off = 0;
    bool ok = true;
    bool too_large = false;

    if (req->chunked) {
        char line[128];
        while (true) {
            if (!reader_read_line(&cr, line, sizeof(line))) {
                ok = false;
                break;
            }
            char *semi = strchr(line, ';');
            if (semi) *semi = '\0';
            if (line[0] == '\0') {
                ok = false;
                break;
            }
            char *endp = NULL;
            unsigned long long chunk_sz = strtoull(line, &endp, 16);
            if (endp == line) {
                ok = false;
                break;
            }
            while (*endp == ' ' || *endp == '\t') endp++;
            if (*endp != '\0') {
                ok = false;
                break;
            }
            if (chunk_sz == 0) {
                while (reader_read_line(&cr, line, sizeof(line))) {
                    if (line[0] == '\0') break;
                }
                break;
            }
            if (max_bytes >= 0 && (chunk_sz > (unsigned long long)INT64_MAX ||
                                    total > max_bytes ||
                                    (int64_t)chunk_sz > max_bytes - total)) {
                too_large = true;
                ok = false;
                break;
            }
            size_t rem = (size_t)chunk_sz;
            if (out_sb && max_bytes >= 0 && total + (int64_t)rem > max_bytes) {
                too_large = true;
                ok = false;
                break;
            }
            while (rem > 0) {
                size_t want = rem < LS_IO_BUF_SIZE ? rem : LS_IO_BUF_SIZE;
                ssize_t r = reader_read(&cr, buf, want);
                if (r <= 0) {
                    ok = false;
                    break;
                }
                if (max_bytes >= 0 && total + r > max_bytes) {
                    too_large = true;
                    ok = false;
                    break;
                }
                if (md) EVP_DigestUpdate(md, buf, (size_t)r);
                if (out_fd >= 0) {
                    size_t woff = 0;
                    while (woff < (size_t)r) {
                        ssize_t w = write(out_fd, buf + woff, (size_t)r - woff);
                        if (w <= 0) {
                            if (w < 0 && errno == EINTR) continue;
                            ok = false;
                            break;
                        }
                        woff += (size_t)w;
                    }
                    if (!ok) break;
                } else if (out_sb) {
                    sbuf_append(out_sb, (const char *)buf, (size_t)r);
                    if (out_sb->oom) {
                        ok = false;
                        break;
                    }
                }
                rem -= (size_t)r;
                total += r;
                if (out_fd >= 0) flush_file_cache_window(out_fd, total, &sync_off, &evict_off);
            }
            if (!ok) break;
            char crlf[2];
            if (!reader_read_exact(&cr, crlf, 2) || crlf[0] != '\r' || crlf[1] != '\n') {
                ok = false;
                break;
            }
        }
    } else if (req->content_length >= 0) {
        if (max_bytes >= 0 && req->content_length > max_bytes) {
            too_large = true;
            ok = false;
        } else {
            int64_t rem = req->content_length;
            while (rem > 0) {
                size_t want = rem > LS_IO_BUF_SIZE ? LS_IO_BUF_SIZE : (size_t)rem;
                ssize_t r = reader_read(&cr, buf, want);
                if (r <= 0) {
                    ok = false;
                    break;
                }
                if (max_bytes >= 0 && total + r > max_bytes) {
                    too_large = true;
                    ok = false;
                    break;
                }
                if (md) EVP_DigestUpdate(md, buf, (size_t)r);
                if (out_fd >= 0) {
                    size_t woff = 0;
                    while (woff < (size_t)r) {
                        ssize_t w = write(out_fd, buf + woff, (size_t)r - woff);
                        if (w <= 0) {
                            if (w < 0 && errno == EINTR) continue;
                            ok = false;
                            break;
                        }
                        woff += (size_t)w;
                    }
                    if (!ok) break;
                } else if (out_sb) {
                    sbuf_append(out_sb, (const char *)buf, (size_t)r);
                    if (out_sb->oom) {
                        ok = false;
                        break;
                    }
                }
                rem -= r;
                total += r;
                if (out_fd >= 0) flush_file_cache_window(out_fd, total, &sync_off, &evict_off);
            }
        }
    } else if (out_sb) {
        total = 0;
    } else {
        ok = false;
    }

    free(buf);
    if (md) {
        unsigned int dlen = 0;
        if (ok) EVP_DigestFinal_ex(md, sha256_out, &dlen);
        EVP_MD_CTX_free(md);
    }
    if (bytes_written) *bytes_written = total;
    if (too_large) return -2;
    return ok ? 0 : -1;
}

bool http_read_body_mem(Conn *c, HttpReq *req, char **out_buf, size_t *out_len, size_t max_bytes) {
    SBuf sb;
    sbuf_init(&sb, 256);
    int64_t written = 0;
    if (stream_body_generic(c, req, -1, &sb, (int64_t)max_bytes, NULL, &written) != 0 || sb.oom) {
        sbuf_free(&sb);
        return false;
    }
    *out_buf = sb.data;
    if (out_len) *out_len = sb.len;
    return true;
}

int http_stream_body_to_fd_limit(Conn *c, HttpReq *req, int out_fd, int64_t max_bytes,
                                 uint8_t sha256_out[32], int64_t *bytes_written) {
    return stream_body_generic(c, req, out_fd, NULL, max_bytes, sha256_out, bytes_written);
}

int http_stream_body_to_fd(Conn *c, HttpReq *req, int out_fd, uint8_t sha256_out[32], int64_t *bytes_written) {
    return stream_body_generic(c, req, out_fd, NULL, -1, sha256_out, bytes_written);
}

bool http_send_response_ex(Conn *c, int code, const char *status, const char *ctype,
                           const char *body, size_t body_len, bool keep_alive) {
    const char *conn_hdr = keep_alive ? "keep-alive" : "close";
    char hdr[512];
    int hlen;
    if (code == 204) {
        hlen = snprintf(hdr, sizeof(hdr),
                        "HTTP/1.1 204 No Content\r\n"
                        "Content-Length: 0\r\n"
                        "Connection: %s\r\n\r\n",
                        conn_hdr);
    } else if (ctype && body_len > 0) {
        hlen = snprintf(hdr, sizeof(hdr),
                        "HTTP/1.1 %d %s\r\n"
                        "Content-Type: %s\r\n"
                        "Content-Length: %zu\r\n"
                        "Connection: %s\r\n\r\n",
                        code, status, ctype, body_len, conn_hdr);
    } else {
        hlen = snprintf(hdr, sizeof(hdr),
                        "HTTP/1.1 %d %s\r\n"
                        "Content-Length: %zu\r\n"
                        "Connection: %s\r\n\r\n",
                        code, status, body_len, conn_hdr);
    }
    if (hlen <= 0 || !conn_write_all(c, hdr, (size_t)hlen)) return false;
    if (code != 204 && body && body_len > 0) {
        return conn_write_all(c, body, body_len);
    }
    return true;
}

bool http_send_response(Conn *c, int code, const char *status, const char *ctype, const char *body, size_t body_len) {
    return http_send_response_ex(c, code, status, ctype, body, body_len, false);
}

/* ---- HTTPS mTLS Client ---- */

void http_client_resp_free(HttpClientResp *r) {
    if (!r) return;
    free(r->body);
    r->body = NULL;
    r->body_len = 0;
    r->status_code = 0;
    r->peer_fp[0] = '\0';
}

static bool client_open_conn(LsCrypto *crypto, SSL_CTX *cctx_override, bool require_trusted,
                             const char *ip, uint16_t port, int timeout_ms,
                             Conn *out_conn, char out_fp[65]) {
    memset(out_conn, 0, sizeof(*out_conn));
    if (out_fp) out_fp[0] = '\0';
    SSL_CTX *ctx = cctx_override ? cctx_override : crypto->client_ctx;
    if (!ctx) return false;

    int fd = ls_tcp_connect_timeout(ip, port, timeout_ms);
    if (fd < 0) return false;

    SSL *ssl = SSL_new(ctx);
    if (!ssl) {
        close(fd);
        return false;
    }
    SSL_set_fd(ssl, fd);
    if (SSL_connect(ssl) != 1) {
        SSL_free(ssl);
        close(fd);
        return false;
    }

    char fp[65];
    if (!ls_peer_cert_fingerprint(ssl, fp) || (require_trusted && !ls_is_trusted_fp(crypto, fp))) {
        SSL_shutdown(ssl);
        SSL_free(ssl);
        close(fd);
        return false;
    }

    if (out_fp) snprintf(out_fp, 65, "%s", fp);
    out_conn->fd = fd;
    out_conn->ssl = ssl;
    return true;
}

static void client_close_conn(Conn *c) {
    if (c->ssl) {
        SSL_shutdown(c->ssl);
        SSL_free(c->ssl);
        c->ssl = NULL;
    }
    if (c->fd >= 0) {
        close(c->fd);
        c->fd = -1;
    }
}

static bool client_read_response(Conn *c, HttpClientResp *resp) {
    char saved_fp[65];
    snprintf(saved_fp, sizeof(saved_fp), "%s", resp->peer_fp);
    memset(resp, 0, sizeof(*resp));
    snprintf(resp->peer_fp, sizeof(resp->peer_fp), "%s", saved_fp);

    char buf[16384];
    size_t used = 0;
    const char *hdr_end = NULL;
    while (used < sizeof(buf) - 1) {
        ssize_t r = conn_read_raw(c, buf + used, sizeof(buf) - 1 - used);
        if (r <= 0) return false;
        used += (size_t)r;
        buf[used] = '\0';
        hdr_end = memmem(buf, used, "\r\n\r\n", 4);
        if (hdr_end) break;
    }
    if (!hdr_end) return false;

    size_t hdr_bytes = (size_t)(hdr_end - buf) + 4;
    char *line_end = strstr(buf, "\r\n");
    if (!line_end) return false;
    *line_end = '\0';
    if (!ci_starts_with(buf, "HTTP/")) return false;
    char *sp = strchr(buf, ' ');
    if (!sp) return false;
    resp->status_code = atoi(sp + 1);

    int64_t content_len = -1;
    bool chunked = false;
    char *cur = line_end + 2;
    while (cur < hdr_end) {
        char *next = strstr(cur, "\r\n");
        if (!next) break;
        *next = '\0';
        char *colon = strchr(cur, ':');
        if (colon) {
            *colon = '\0';
            char *val = colon + 1;
            while (*val == ' ' || *val == '\t') val++;
            if (strcasecmp(cur, "Content-Length") == 0) {
                content_len = strtoll(val, NULL, 10);
            } else if (strcasecmp(cur, "Transfer-Encoding") == 0 && strcasestr(val, "chunked")) {
                chunked = true;
            }
        }
        cur = next + 2;
    }

    if (resp->status_code == 204 || content_len == 0) {
        resp->body = strdup("");
        resp->body_len = 0;
        return resp->body != NULL;
    }

    HttpReq fake;
    memset(&fake, 0, sizeof(fake));
    fake.content_length = content_len;
    fake.chunked = chunked;
    if (used > hdr_bytes) {
        fake.initial_len = used - hdr_bytes;
        if (fake.initial_len > sizeof(fake.initial_body)) return false;
        memcpy(fake.initial_body, buf + hdr_bytes, fake.initial_len);
    }

    if (chunked || content_len > 0) {
        return http_read_body_mem(c, &fake, &resp->body, &resp->body_len, 4 * 1024 * 1024);
    }

    SBuf sb;
    sbuf_init(&sb, 256);
    if (fake.initial_len > 0) sbuf_append(&sb, fake.initial_body, fake.initial_len);
    char tmp[4096];
    while (sb.len < 1024 * 1024) {
        ssize_t r = conn_read_raw(c, tmp, sizeof(tmp));
        if (r <= 0) break;
        sbuf_append(&sb, tmp, (size_t)r);
    }
    resp->body = sb.data;
    resp->body_len = sb.len;
    return !sb.oom;
}

bool http_client_json(LsCrypto *crypto, SSL_CTX *cctx_override, bool require_trusted,
                      const char *ip, uint16_t port,
                      const char *method, const char *path_and_query,
                      const char *json_body, int timeout_ms, HttpClientResp *resp) {
    memset(resp, 0, sizeof(*resp));
    Conn c;
    if (!client_open_conn(crypto, cctx_override, require_trusted, ip, port, timeout_ms, &c, resp->peer_fp)) {
        return false;
    }
    set_socket_timeouts(c.fd, timeout_ms > 2000 ? timeout_ms : 5000);

    size_t blen = json_body ? strlen(json_body) : 0;
    SBuf req;
    sbuf_init(&req, 512 + blen);
    sbuf_appendf(&req, "%s %s HTTP/1.1\r\nHost: %s:%u\r\nConnection: close\r\n",
                 method, path_and_query, ip, (unsigned)port);
    if (json_body) {
        sbuf_appendf(&req, "Content-Type: application/json\r\nContent-Length: %zu\r\n\r\n", blen);
        sbuf_append(&req, json_body, blen);
    } else {
        sbuf_append_cstr(&req, "Content-Length: 0\r\n\r\n");
    }

    bool ok = !req.oom && conn_write_all(&c, req.data, req.len) && client_read_response(&c, resp);
    sbuf_free(&req);
    client_close_conn(&c);
    if (!ok) http_client_resp_free(resp);
    return ok;
}

bool http_client_upload_fd(LsCrypto *crypto, bool require_trusted,
                           const char *ip, uint16_t port,
                           const char *path_and_query, int file_fd, int64_t file_size,
                           int timeout_ms, int *out_status, char *err_buf, size_t err_sz) {
    if (out_status) *out_status = 0;
    if (err_buf && err_sz) err_buf[0] = '\0';

    Conn c;
    if (!client_open_conn(crypto, NULL, require_trusted, ip, port, timeout_ms, &c, NULL)) {
        if (err_buf && err_sz) snprintf(err_buf, err_sz, "untrusted peer or unreachable: %s:%u", ip, (unsigned)port);
        return false;
    }
    set_socket_timeouts(c.fd, 30000);

    char hdr[1024];
    int hlen = snprintf(hdr, sizeof(hdr),
                        "POST %s HTTP/1.1\r\n"
                        "Host: %s:%u\r\n"
                        "Content-Type: application/octet-stream\r\n"
                        "Content-Length: %lld\r\n"
                        "Connection: close\r\n\r\n",
                        path_and_query, ip, (unsigned)port, (long long)file_size);
    if (hlen <= 0 || !conn_write_all(&c, hdr, (size_t)hlen)) {
        if (err_buf && err_sz) snprintf(err_buf, err_sz, "failed to send request header");
        client_close_conn(&c);
        return false;
    }

    uint8_t *buf = malloc(LS_IO_BUF_SIZE);
    if (!buf) {
        client_close_conn(&c);
        return false;
    }
    posix_fadvise(file_fd, 0, file_size, POSIX_FADV_SEQUENTIAL);
    int64_t sent = 0;
    bool write_ok = true;
    while (sent < file_size) {
        size_t want = (file_size - sent) > LS_IO_BUF_SIZE ? LS_IO_BUF_SIZE : (size_t)(file_size - sent);
        ssize_t r = read(file_fd, buf, want);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) {
            write_ok = false;
            if (err_buf && err_sz) snprintf(err_buf, err_sz, "failed to read file");
            break;
        }
        if (!conn_write_all(&c, buf, (size_t)r)) {
            write_ok = false;
            if (err_buf && err_sz) snprintf(err_buf, err_sz, "connection dropped during transfer");
            break;
        }
        sent += r;
    }
    free(buf);

    HttpClientResp resp;
    memset(&resp, 0, sizeof(resp));
    bool got = write_ok && client_read_response(&c, &resp);
    if (out_status) *out_status = resp.status_code;
    if (!got && write_ok && err_buf && err_sz) {
        snprintf(err_buf, err_sz, "no response from recipient");
    } else if (got && resp.status_code != 200 && err_buf && err_sz) {
        snprintf(err_buf, err_sz, "HTTP %d", resp.status_code);
    }
    bool ok = got && (resp.status_code == 200);
    http_client_resp_free(&resp);
    client_close_conn(&c);
    return ok;
}
