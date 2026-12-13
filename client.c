#include "localsend.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

typedef struct {
    char id[32];
    char abs_path[1024];
    char rel_name[512];
    char mime[96];
    int64_t size;
} TxFile;

typedef struct {
    TxFile *items;
    int count;
    int cap;
    int64_t total_bytes;
} TxList;

static const char *guess_mime(const char *path) {
    const char *dot = strrchr(path, '.');
    if (!dot) return "application/octet-stream";
    if (strcasecmp(dot, ".png") == 0) return "image/png";
    if (strcasecmp(dot, ".jpg") == 0 || strcasecmp(dot, ".jpeg") == 0) return "image/jpeg";
    if (strcasecmp(dot, ".webp") == 0) return "image/webp";
    if (strcasecmp(dot, ".gif") == 0) return "image/gif";
    if (strcasecmp(dot, ".mp4") == 0) return "video/mp4";
    if (strcasecmp(dot, ".mov") == 0) return "video/quicktime";
    if (strcasecmp(dot, ".mkv") == 0) return "video/x-matroska";
    if (strcasecmp(dot, ".mp3") == 0) return "audio/mpeg";
    if (strcasecmp(dot, ".m4a") == 0) return "audio/mp4";
    if (strcasecmp(dot, ".pdf") == 0) return "application/pdf";
    if (strcasecmp(dot, ".zip") == 0) return "application/zip";
    if (strcasecmp(dot, ".ipa") == 0) return "application/octet-stream";
    if (strcasecmp(dot, ".txt") == 0 || strcasecmp(dot, ".md") == 0) return "text/plain";
    return "application/octet-stream";
}

static bool txlist_add(TxList *list, const char *abs_path, const char *rel_name, int64_t size) {
    if (list->count == list->cap) {
        int ncap = list->cap ? list->cap * 2 : 16;
        TxFile *ni = realloc(list->items, (size_t)ncap * sizeof(TxFile));
        if (!ni) return false;
        list->items = ni;
        list->cap = ncap;
    }
    TxFile *f = &list->items[list->count];
    memset(f, 0, sizeof(*f));
    snprintf(f->id, sizeof(f->id), "f%d", list->count + 1);
    snprintf(f->abs_path, sizeof(f->abs_path), "%s", abs_path);
    snprintf(f->rel_name, sizeof(f->rel_name), "%s", rel_name);
    snprintf(f->mime, sizeof(f->mime), "%s", guess_mime(rel_name));
    f->size = size;
    list->count++;
    list->total_bytes += size;
    return true;
}

static bool collect_dir_rec(TxList *list, const char *abs_dir, const char *rel_dir) {
    DIR *d = opendir(abs_dir);
    if (!d) return false;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char child_abs[1024], child_rel[512];
        snprintf(child_abs, sizeof(child_abs), "%s/%s", abs_dir, de->d_name);
        snprintf(child_rel, sizeof(child_rel), "%s/%s", rel_dir, de->d_name);
        struct stat st;
        if (lstat(child_abs, &st) != 0 || S_ISLNK(st.st_mode)) continue;
        if (S_ISDIR(st.st_mode)) {
            collect_dir_rec(list, child_abs, child_rel);
        } else if (S_ISREG(st.st_mode)) {
            txlist_add(list, child_abs, child_rel, (int64_t)st.st_size);
        }
    }
    closedir(d);
    return true;
}

static bool collect_inputs(TxList *list, int argc, char **argv, int start_idx) {
    for (int i = start_idx; i < argc; i++) {
        char path[1024];
        snprintf(path, sizeof(path), "%s", argv[i]);
        size_t len = strlen(path);
        while (len > 1 && path[len - 1] == '/') path[--len] = '\0';

        struct stat st;
        if (lstat(path, &st) != 0) {
            fprintf(stderr, "send: path not found: %s\n", path);
            return false;
        }
        const char *base = strrchr(path, '/');
        base = (base && base[1]) ? base + 1 : path;
        if (S_ISREG(st.st_mode)) {
            if (!txlist_add(list, path, base, (int64_t)st.st_size)) return false;
        } else if (S_ISDIR(st.st_mode)) {
            if (!collect_dir_rec(list, path, base)) return false;
        }
    }
    return list->count > 0;
}

/* ---- Transient replaceable desktop notification helper ---- */

static uint32_t notify_replace(uint32_t replace_id, const char *icon,
                               const char *summary, const char *body, bool wait_id) {
    int pfd[2] = { -1, -1 };
    if (wait_id && pipe2(pfd, O_CLOEXEC) != 0) return replace_id;

    pid_t pid = fork();
    if (pid == 0) {
        if (wait_id) {
            close(pfd[0]);
            dup2(pfd[1], STDOUT_FILENO);
            close(pfd[1]);
        }
        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            dup2(devnull, STDIN_FILENO);
            if (!wait_id) dup2(devnull, STDOUT_FILENO);
            dup2(devnull, STDERR_FILENO);
            if (devnull > 2) close(devnull);
        }
        char rbuf[24];
        const char *argv[16];
        int n = 0;
        argv[n++] = "notify-send";
        argv[n++] = "-a";
        argv[n++] = "LocalSend";
        if (icon && *icon) {
            argv[n++] = "-i";
            argv[n++] = icon;
        }
        argv[n++] = "-e";
        argv[n++] = "-t";
        argv[n++] = "4000";
        if (wait_id) argv[n++] = "-p";
        if (replace_id > 0) {
            snprintf(rbuf, sizeof(rbuf), "%u", replace_id);
            argv[n++] = "-r";
            argv[n++] = rbuf;
        }
        argv[n++] = "--";
        argv[n++] = summary;
        if (body && *body) argv[n++] = body;
        argv[n] = NULL;
        execvp("notify-send", (char *const *)argv);
        _exit(127);
    }
    if (wait_id) {
        close(pfd[1]);
        char buf[32] = "";
        ssize_t r = read(pfd[0], buf, sizeof(buf) - 1);
        close(pfd[0]);
        if (pid > 0) waitpid(pid, NULL, 0);
        if (r > 0) {
            uint32_t nid = (uint32_t)strtoul(buf, NULL, 10);
            if (nid > 0) return nid;
        }
    }
    return replace_id;
}

/* ---- Daemon Unix socket client ---- */

static char *daemon_query(const char *sock_path, const char *cmd) {
    int fd = ls_unix_connect(sock_path);
    if (fd < 0) return NULL;
    Conn c = { .fd = fd, .ssl = NULL };
    char line[128];
    snprintf(line, sizeof(line), "%s\n", cmd);
    if (!conn_write_all(&c, line, strlen(line))) {
        close(fd);
        return NULL;
    }
    SBuf sb;
    sbuf_init(&sb, 512);
    char buf[1024];
    bool read_err = false;
    while (sb.len < 256 * 1024) {
        ssize_t r = read(fd, buf, sizeof(buf));
        if (r < 0) {
            if (errno == EINTR) continue;
            read_err = true;
            break;
        }
        if (r == 0) break;
        sbuf_append(&sb, buf, (size_t)r);
    }
    close(fd);
    if (read_err || sb.oom || sb.len == 0) {
        sbuf_free(&sb);
        return NULL;
    }
    return sb.data;
}

static bool probe_peer_info(LsCrypto *crypto, const char *ip, uint16_t port,
                            bool require_trusted, PeerInfo *out, int timeout_ms) {
    HttpClientResp resp;
    if (!http_client_json(crypto, NULL, require_trusted, ip, port, "GET",
                          "/api/localsend/v2/info", NULL, timeout_ms, &resp)) {
        return false;
    }
    bool ok = false;
    if (resp.status_code == 200 && resp.body) {
        JDoc *doc = json_parse(resp.body, resp.body_len);
        if (doc && doc->root && doc->root->type == J_OBJECT) {
            const char *alias = jstr(jobj_get(doc->root, "alias"));
            if (strcmp(resp.peer_fp, crypto->fingerprint) != 0) {
                memset(out, 0, sizeof(*out));
                snprintf(out->alias, sizeof(out->alias), "%s", (alias && *alias) ? alias : ip);
                snprintf(out->ip, sizeof(out->ip), "%s", ip);
                out->port = port;
                out->https = true;
                const char *m = jstr(jobj_get(doc->root, "deviceModel"));
                const char *dt = jstr(jobj_get(doc->root, "deviceType"));
                snprintf(out->device_model, sizeof(out->device_model), "%s", m ? m : "");
                snprintf(out->device_type, sizeof(out->device_type), "%s", dt ? dt : "");
                snprintf(out->fingerprint, sizeof(out->fingerprint), "%s", resp.peer_fp);
                ok = true;
            }
        }
        json_free(doc);
    }
    http_client_resp_free(&resp);
    return ok;
}

static bool peer_matches(const PeerInfo *p, const char *to_filter) {
    if (!to_filter || !*to_filter) return true;
    return strcasestr(p->alias, to_filter) != NULL || strcmp(p->ip, to_filter) == 0;
}

static int parse_peers_json(const char *raw, PeerInfo *out, int max_peers) {
    if (!raw) return 0;
    JDoc *doc = json_parse(raw, strlen(raw));
    if (!doc || !doc->root) {
        json_free(doc);
        return 0;
    }
    int count = 0;
    if (doc->root->type == J_ARRAY) {
        for (size_t i = 0; i < doc->root->u.arr.count && count < max_peers; i++) {
            const JVal *obj = doc->root->u.arr.items[i];
            if (!obj || obj->type != J_OBJECT) continue;
            const char *ip = jstr(jobj_get(obj, "ip"));
            if (!ip || !*ip) continue;
            PeerInfo *p = &out[count++];
            memset(p, 0, sizeof(*p));
            const char *alias = jstr(jobj_get(obj, "alias"));
            const char *dt = jstr(jobj_get(obj, "deviceType"));
            const char *dm = jstr(jobj_get(obj, "deviceModel"));
            const char *fp = jstr(jobj_get(obj, "fingerprint"));
            snprintf(p->alias, sizeof(p->alias), "%s", alias ? alias : ip);
            snprintf(p->ip, sizeof(p->ip), "%s", ip);
            p->port = (uint16_t)jint(jobj_get(obj, "port"), LS_DEFAULT_PORT);
            p->https = true;
            snprintf(p->device_type, sizeof(p->device_type), "%s", dt ? dt : "");
            snprintf(p->device_model, sizeof(p->device_model), "%s", dm ? dm : "");
            snprintf(p->fingerprint, sizeof(p->fingerprint), "%s", fp ? fp : "");
        }
    } else if (doc->root->type == J_OBJECT) {
        const char *ip = jstr(jobj_get(doc->root, "ip"));
        if (ip && *ip && count < max_peers) {
            PeerInfo *p = &out[count++];
            memset(p, 0, sizeof(*p));
            const char *alias = jstr(jobj_get(doc->root, "alias"));
            const char *dt = jstr(jobj_get(doc->root, "deviceType"));
            const char *dm = jstr(jobj_get(doc->root, "deviceModel"));
            const char *fp = jstr(jobj_get(doc->root, "fingerprint"));
            snprintf(p->alias, sizeof(p->alias), "%s", alias ? alias : ip);
            snprintf(p->ip, sizeof(p->ip), "%s", ip);
            p->port = (uint16_t)jint(jobj_get(doc->root, "port"), LS_DEFAULT_PORT);
            p->https = true;
            snprintf(p->device_type, sizeof(p->device_type), "%s", dt ? dt : "");
            snprintf(p->device_model, sizeof(p->device_model), "%s", dm ? dm : "");
            snprintf(p->fingerprint, sizeof(p->fingerprint), "%s", fp ? fp : "");
        }
    }
    json_free(doc);
    return count;
}

static void add_unique_peer(PeerInfo *arr, int *cnt, int max_cnt, const PeerInfo *p) {
    for (int i = 0; i < *cnt; i++) {
        bool same_fp = (p->fingerprint[0] && arr[i].fingerprint[0] &&
                        strcmp(arr[i].fingerprint, p->fingerprint) == 0);
        bool same_addr = (strcmp(arr[i].ip, p->ip) == 0 && arr[i].port == p->port);
        if (same_fp || same_addr) {
            arr[i] = *p;
            return;
        }
    }
    if (*cnt < max_cnt) arr[(*cnt)++] = *p;
}

static int fast_collect_cached_peers(LsCrypto *crypto, const char *sock_path, const char *to_filter,
                                     PeerInfo *out, int max_out, bool stop_on_first) {
    PeerInfo candidates[LS_MAX_PEERS + 1];
    int n = 0;

    char *raw_peers = daemon_query(sock_path, "PEERS");
    if (raw_peers) {
        n = parse_peers_json(raw_peers, candidates, LS_MAX_PEERS);
        free(raw_peers);
    }

    FILE *lf = fopen(crypto->last_peer_path, "re");
    if (lf) {
        char buf[1024];
        size_t r = fread(buf, 1, sizeof(buf) - 1, lf);
        fclose(lf);
        buf[r] = '\0';
        PeerInfo last;
        if (parse_peers_json(buf, &last, 1) == 1) {
            bool dup = false;
            for (int i = 0; i < n; i++) {
                if (strcmp(candidates[i].ip, last.ip) == 0 && candidates[i].port == last.port) {
                    dup = true;
                    break;
                }
            }
            if (!dup && n < LS_MAX_PEERS + 1) candidates[n++] = last;
        }
    }

    ls_sort_peers_by_usage(crypto, candidates, n);
    int found = 0;
    for (int i = 0; i < n && found < max_out; i++) {
        if (!peer_matches(&candidates[i], to_filter)) continue;
        int fd = ls_tcp_connect_timeout(candidates[i].ip, candidates[i].port, 180);
        if (fd >= 0) {
            close(fd);
            PeerInfo verified;
            if (probe_peer_info(crypto, candidates[i].ip, candidates[i].port, true, &verified, 400)) {
                if (peer_matches(&verified, to_filter)) {
                    add_unique_peer(out, &found, max_out, &verified);
                    if (stop_on_first) return found;
                }
            }
        }
    }
    return found;
}

static int scan_lan_subnet(LsCrypto *crypto, uint16_t port, const char *to_filter,
                           bool require_trusted, PeerInfo *out_peers, int max_out, bool stop_on_first) {
    LanIface ifaces[4];
    int nif = ls_list_lan_ifaces(ifaces, 4);
    int found = 0;

    for (int k = 0; k < nif && (!stop_on_first || found == 0); k++) {
        uint32_t ip_h = ntohl(ifaces[k].ip.s_addr);
        uint32_t mask_h = ntohl(ifaces[k].mask.s_addr);
        uint32_t net_h = ip_h & mask_h;
        uint32_t host_count = (~mask_h) & 0xFFFFu;
        if (host_count > 254 || host_count == 0) {
            net_h = ip_h & 0xFFFFFF00u;
            host_count = 254;
        }

        uint32_t next_host = 1;
        while (next_host <= host_count && (!stop_on_first || found == 0)) {
            int fds[64];
            uint32_t ips[64];
            struct pollfd pfds[64];
            int batch = 0;
            while (batch < 64 && next_host <= host_count) {
                uint32_t cand = net_h + next_host++;
                if (cand == ip_h) continue;
                int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
                if (fd < 0) continue;
                struct sockaddr_in s4;
                memset(&s4, 0, sizeof(s4));
                s4.sin_family = AF_INET;
                s4.sin_port = htons(port);
                s4.sin_addr.s_addr = htonl(cand);
                int rc = connect(fd, (struct sockaddr *)&s4, sizeof(s4));
                if (rc == 0 || errno == EINPROGRESS) {
                    fds[batch] = fd;
                    ips[batch] = cand;
                    pfds[batch] = (struct pollfd){ .fd = fd, .events = POLLOUT };
                    batch++;
                } else {
                    close(fd);
                }
            }
            if (batch > 0) {
                poll(pfds, (nfds_t)batch, 120);
                for (int i = 0; i < batch; i++) {
                    bool open_ok = false;
                    if (pfds[i].revents & POLLOUT) {
                        int err = 0;
                        socklen_t elen = sizeof(err);
                        if (getsockopt(fds[i], SOL_SOCKET, SO_ERROR, &err, &elen) == 0 && err == 0) {
                            open_ok = true;
                        }
                    }
                    close(fds[i]);
                    if (open_ok && found < max_out) {
                        struct in_addr addr = { .s_addr = htonl(ips[i]) };
                        char ip_str[64];
                        inet_ntop(AF_INET, &addr, ip_str, sizeof(ip_str));
                        PeerInfo pi;
                        if (probe_peer_info(crypto, ip_str, port, require_trusted, &pi, 400) && peer_matches(&pi, to_filter)) {
                            out_peers[found++] = pi;
                            if (stop_on_first) break;
                        }
                    }
                }
            }
        }
    }
    return found;
}

static bool parse_direct_target(const char *to, char *ip_out, size_t ip_sz, uint16_t *port_out) {
    if (!to || !*to) return false;
    char tmp[128];
    snprintf(tmp, sizeof(tmp), "%s", to);
    uint16_t port = LS_DEFAULT_PORT;
    char *colon = strrchr(tmp, ':');
    if (colon && strchr(tmp, ':') == colon) {
        *colon = '\0';
        long p = strtol(colon + 1, NULL, 10);
        if (p > 0 && p <= 65535) port = (uint16_t)p;
    }
    struct in_addr a4;
    if (inet_pton(AF_INET, tmp, &a4) == 1) {
        snprintf(ip_out, ip_sz, "%.63s", tmp);
        *port_out = port;
        return true;
    }
    return false;
}

static bool prompt_choose_peer(const LsCrypto *crypto, const PeerInfo *peers, int count, PeerInfo *out) {
    printf("Found %d active devices (most used first):\n", count);
    for (int i = 0; i < count; i++) {
        int64_t cnt = ls_usage_get(crypto, peers[i].fingerprint);
        bool tr = ls_is_trusted_fp((LsCrypto *)crypto, peers[i].fingerprint);
        const char *tag = tr ? "" : " [guest]";
        if (peers[i].device_model[0]) {
            printf("  %d) %s (%s, %s:%u)%s — sent: %lld\n",
                   i + 1, peers[i].alias, peers[i].device_model,
                   peers[i].ip, (unsigned)peers[i].port, tag, (long long)cnt);
        } else {
            printf("  %d) %s (%s:%u)%s — sent: %lld\n",
                   i + 1, peers[i].alias,
                   peers[i].ip, (unsigned)peers[i].port, tag, (long long)cnt);
        }
    }
    while (true) {
        printf("Select recipient [1] (q to cancel): ");
        fflush(stdout);
        char line[64];
        if (!fgets(line, sizeof(line), stdin)) return false;
        size_t len = strlen(line);
        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r' ||
                           line[len - 1] == ' ' || line[len - 1] == '\t')) {
            line[--len] = '\0';
        }
        char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '\0') {
            *out = peers[0];
            return true;
        }
        if (*p == 'q' || *p == 'Q') return false;
        char *endp = NULL;
        long choice = strtol(p, &endp, 10);
        if (endp != p && *endp == '\0' && choice >= 1 && choice <= count) {
            *out = peers[choice - 1];
            return true;
        }
        printf("Enter a number from 1 to %d or q to cancel.\n", count);
    }
}

static bool resolve_target_peer(LsCrypto *crypto, const char *sock_path, const char *to_filter,
                                int wait_sec, bool guest_mode, bool use_notify, uint32_t *notify_id,
                                PeerInfo *out, bool *cancelled) {
    if (cancelled) *cancelled = false;

    char direct_ip[64];
    uint16_t direct_port = LS_DEFAULT_PORT;
    if (parse_direct_target(to_filter, direct_ip, sizeof(direct_ip), &direct_port)) {
        if (probe_peer_info(crypto, direct_ip, direct_port, !guest_mode, out, 1000)) return true;
    }

    PeerInfo found[LS_MAX_PEERS];
    int found_count = 0;
    bool need_all = guest_mode || (to_filter == NULL && crypto->trusted_count > 1);

    if (!guest_mode) {
        found_count = fast_collect_cached_peers(crypto, sock_path, to_filter, found, LS_MAX_PEERS, !need_all);
        if (!need_all && found_count == 1) {
            *out = found[0];
            return true;
        }
    }

    int udp_fd = -1;
    SBuf mcast_msg;
    if (guest_mode) {
        char alias[128];
        ls_default_alias(alias, sizeof(alias));
        udp_fd = ls_udp_open(0, false);
        sbuf_init(&mcast_msg, 256);
        sbuf_append_cstr(&mcast_msg, "{\"alias\":");
        json_append_escaped(&mcast_msg, alias);
        sbuf_append_cstr(&mcast_msg, ",\"version\":\"" LS_PROTO_VERSION
                                      "\",\"deviceModel\":\"Linux\",\"deviceType\":\"desktop\",\"fingerprint\":");
        json_append_escaped(&mcast_msg, crypto->fingerprint);
        sbuf_appendf(&mcast_msg, ",\"port\":%u,\"protocol\":\"https\",\"download\":false,\"announce\":true}",
                     (unsigned)LS_DEFAULT_PORT);
    }

    struct timespec start, now;
    clock_gettime(CLOCK_MONOTONIC, &start);
    int64_t deadline_ms = (int64_t)wait_sec * 1000;
    if (deadline_ms <= 0) deadline_ms = 500;

    bool announced_wait = false;
    int iter = 0;
    while (true) {
        if (guest_mode && udp_fd >= 0 && !mcast_msg.oom) {
            ls_udp_send_mcast(udp_fd, LS_DEFAULT_PORT, mcast_msg.data, mcast_msg.len, false);
        }
        if (iter == 0 || (iter % 3) == 0) {
            PeerInfo scanned[LS_MAX_PEERS];
            int sc = scan_lan_subnet(crypto, LS_DEFAULT_PORT, to_filter, !guest_mode, scanned, LS_MAX_PEERS, !need_all);
            for (int i = 0; i < sc; i++) {
                add_unique_peer(found, &found_count, LS_MAX_PEERS, &scanned[i]);
            }
        }

        if (found_count > 0) break;

        if (!guest_mode) {
            char *raw = daemon_query(sock_path, "PEERS");
            if (raw) {
                PeerInfo list[LS_MAX_PEERS];
                int n = parse_peers_json(raw, list, LS_MAX_PEERS);
                free(raw);
                for (int i = 0; i < n; i++) {
                    PeerInfo verified;
                    if (peer_matches(&list[i], to_filter) &&
                        probe_peer_info(crypto, list[i].ip, list[i].port, true, &verified, 400)) {
                        add_unique_peer(found, &found_count, LS_MAX_PEERS, &verified);
                        if (!need_all) break;
                    }
                }
                if (found_count > 0) break;
            }
        }

        if (!announced_wait) {
            announced_wait = true;
            if (use_notify && wait_sec > 1) {
                *notify_id = notify_replace(*notify_id, "phone-symbolic",
                                            "Waiting for device...",
                                            "Open LocalSend on the target device", true);
            } else if (!use_notify && wait_sec > 1) {
                fprintf(stderr, "Waiting for %s device (up to %d s)...\n",
                        guest_mode ? "guest" : "trusted", wait_sec);
            }
        }

        clock_gettime(CLOCK_MONOTONIC, &now);
        int64_t elapsed = (now.tv_sec - start.tv_sec) * 1000 + (now.tv_nsec - start.tv_nsec) / 1000000;
        if (elapsed >= deadline_ms) break;
        usleep(250000);
        iter++;
    }

    if (guest_mode) {
        sbuf_free(&mcast_msg);
        if (udp_fd >= 0) close(udp_fd);
    }

    if (found_count == 0) return false;
    ls_sort_peers_by_usage(crypto, found, found_count);
    if (found_count == 1 || !isatty(STDIN_FILENO)) {
        *out = found[0];
        return true;
    }
    if (!prompt_choose_peer(crypto, found, found_count, out)) {
        if (cancelled) *cancelled = true;
        return false;
    }
    return true;
}

/* ---- Send implementations ---- */

static void append_client_info(const LsCrypto *crypto, uint16_t port, SBuf *sb) {
    char alias[128];
    ls_default_alias(alias, sizeof(alias));
    sbuf_append_cstr(sb, "{\"alias\":");
    json_append_escaped(sb, alias);
    sbuf_append_cstr(sb, ",\"version\":\"" LS_PROTO_VERSION
                         "\",\"deviceModel\":\"Linux\",\"deviceType\":\"desktop\",\"fingerprint\":");
    json_append_escaped(sb, crypto->fingerprint);
    sbuf_appendf(sb, ",\"port\":%u,\"protocol\":\"https\",\"download\":false}", (unsigned)port);
}

static bool send_text_to_peer(LsCrypto *crypto, const PeerInfo *peer, bool require_trusted,
                              const char *text, char *err_buf, size_t err_sz) {
    SBuf sb;
    sbuf_init(&sb, 512 + strlen(text));
    sbuf_append_cstr(&sb, "{\"info\":");
    append_client_info(crypto, LS_DEFAULT_PORT, &sb);
    sbuf_append_cstr(&sb, ",\"files\":{\"msg\":{\"id\":\"msg\",\"fileName\":\"message.txt\",\"size\":");
    sbuf_appendf(&sb, "%zu", strlen(text));
    sbuf_append_cstr(&sb, ",\"fileType\":\"text/plain\",\"sha256\":null,\"preview\":");
    json_append_escaped(&sb, text);
    sbuf_append_cstr(&sb, "}}}");

    HttpClientResp resp;
    bool ok = !sb.oom && http_client_json(crypto, NULL, require_trusted, peer->ip, peer->port, "POST",
                                          "/api/localsend/v2/prepare-upload", sb.data, 120000, &resp);
    sbuf_free(&sb);
    if (!ok) {
        snprintf(err_buf, err_sz, "no response from %s", peer->alias);
        return false;
    }
    bool accepted = (resp.status_code == 204 || resp.status_code == 200);
    if (!accepted) {
        if (resp.status_code == 403) snprintf(err_buf, err_sz, "rejected by %s", peer->alias);
        else snprintf(err_buf, err_sz, "HTTP %d", resp.status_code);
    }
    http_client_resp_free(&resp);
    return accepted;
}

static void url_append_encoded(SBuf *sb, const char *s) {
    static const char hex[] = "0123456789ABCDEF";
    if (!s) return;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        unsigned char c = *p;
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
            (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~') {
            sbuf_append_ch(sb, (char)c);
        } else {
            char esc[3] = { '%', hex[(c >> 4) & 0xF], hex[c & 0xF] };
            sbuf_append(sb, esc, 3);
        }
    }
}

static bool send_files_to_peer(LsCrypto *crypto, const PeerInfo *peer, bool require_trusted, const TxList *list,
                               bool use_notify, uint32_t *notify_id, char *err_buf, size_t err_sz) {
    if (use_notify) {
        char body[256];
        char sz_str[32];
        ls_format_bytes(list->total_bytes, sz_str, sizeof(sz_str));
        snprintf(body, sizeof(body), "Waiting for acceptance on %s (%s)...", peer->alias, sz_str);
        *notify_id = notify_replace(*notify_id, "send-to-symbolic", "LocalSend", body, true);
    }

    SBuf req;
    sbuf_init(&req, 512 + (size_t)list->count * 160);
    sbuf_append_cstr(&req, "{\"info\":");
    append_client_info(crypto, LS_DEFAULT_PORT, &req);
    sbuf_append_cstr(&req, ",\"files\":{");
    for (int i = 0; i < list->count; i++) {
        const TxFile *f = &list->items[i];
        if (i > 0) sbuf_append_ch(&req, ',');
        json_append_escaped(&req, f->id);
        sbuf_append_cstr(&req, ":{\"id\":");
        json_append_escaped(&req, f->id);
        sbuf_append_cstr(&req, ",\"fileName\":");
        json_append_escaped(&req, f->rel_name);
        sbuf_appendf(&req, ",\"size\":%lld,\"fileType\":", (long long)f->size);
        json_append_escaped(&req, f->mime);
        sbuf_append_cstr(&req, ",\"sha256\":null,\"preview\":null}");
    }
    sbuf_append_cstr(&req, "}}");

    HttpClientResp resp;
    bool ok = !req.oom && http_client_json(crypto, NULL, require_trusted, peer->ip, peer->port, "POST",
                                           "/api/localsend/v2/prepare-upload", req.data, 120000, &resp);
    sbuf_free(&req);
    if (!ok) {
        snprintf(err_buf, err_sz, "no response from %s", peer->alias);
        return false;
    }
    if (resp.status_code != 200 || !resp.body) {
        if (resp.status_code == 403) snprintf(err_buf, err_sz, "rejected by %s", peer->alias);
        else snprintf(err_buf, err_sz, "HTTP %d", resp.status_code);
        http_client_resp_free(&resp);
        return false;
    }

    JDoc *doc = json_parse(resp.body, resp.body_len);
    http_client_resp_free(&resp);
    if (!doc || !doc->root || doc->root->type != J_OBJECT) {
        json_free(doc);
        snprintf(err_buf, err_sz, "invalid prepare-upload response");
        return false;
    }

    const char *sid = jstr(jobj_get(doc->root, "sessionId"));
    const JVal *tokens = jobj_get(doc->root, "files");
    if (!sid || !*sid || !tokens || tokens->type != J_OBJECT) {
        json_free(doc);
        snprintf(err_buf, err_sz, "empty sessionId");
        return false;
    }

    if (use_notify) {
        char body[256];
        snprintf(body, sizeof(body), "Sending %d files to %s...", list->count, peer->alias);
        *notify_id = notify_replace(*notify_id, "send-to-symbolic", "LocalSend", body, true);
    }

    bool all_ok = true;
    for (int i = 0; i < list->count; i++) {
        const TxFile *f = &list->items[i];
        const char *tok = jstr(jobj_get(tokens, f->id));
        if (!tok || !*tok) continue;

        int fd = open(f->abs_path, O_RDONLY | O_CLOEXEC);
        if (fd < 0) {
            snprintf(err_buf, err_sz, "failed to open %.200s", f->rel_name);
            all_ok = false;
            break;
        }
        SBuf qsb;
        sbuf_init(&qsb, 256);
        sbuf_append_cstr(&qsb, "/api/localsend/v2/upload?sessionId=");
        url_append_encoded(&qsb, sid);
        sbuf_append_cstr(&qsb, "&fileId=");
        url_append_encoded(&qsb, f->id);
        sbuf_append_cstr(&qsb, "&token=");
        url_append_encoded(&qsb, tok);
        int status = 0;
        bool uok = !qsb.oom && http_client_upload_fd(crypto, require_trusted, peer->ip, peer->port,
                                                     qsb.data, fd, f->size, 30000, &status, err_buf, err_sz);
        sbuf_free(&qsb);
        close(fd);
        if (!uok) {
            all_ok = false;
            break;
        }
    }

    if (!all_ok) {
        SBuf csb;
        sbuf_init(&csb, 128);
        sbuf_append_cstr(&csb, "/api/localsend/v2/cancel?sessionId=");
        url_append_encoded(&csb, sid);
        HttpClientResp cr;
        if (!csb.oom && http_client_json(crypto, NULL, require_trusted, peer->ip, peer->port, "POST", csb.data, NULL, 2000, &cr)) {
            http_client_resp_free(&cr);
        }
        sbuf_free(&csb);
    }

    json_free(doc);
    return all_ok;
}

/* ---- Clipboard helper ---- */

static char *run_capture_stdout(char *const argv[], size_t *out_len) {
    int pfd[2];
    if (pipe2(pfd, O_CLOEXEC) != 0) return NULL;
    pid_t pid = fork();
    if (pid == 0) {
        close(pfd[0]);
        dup2(pfd[1], STDOUT_FILENO);
        close(pfd[1]);
        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            dup2(devnull, STDIN_FILENO);
            dup2(devnull, STDERR_FILENO);
            if (devnull > 2) close(devnull);
        }
        execvp(argv[0], argv);
        _exit(127);
    }
    close(pfd[1]);
    SBuf sb;
    sbuf_init(&sb, 1024);
    char buf[4096];
    while (sb.len < 32 * 1024 * 1024) {
        ssize_t r = read(pfd[0], buf, sizeof(buf));
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        sbuf_append(&sb, buf, (size_t)r);
    }
    close(pfd[0]);
    int st = 0;
    if (pid > 0) waitpid(pid, &st, 0);
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0 || sb.oom) {
        sbuf_free(&sb);
        return NULL;
    }
    if (out_len) *out_len = sb.len;
    return sb.data;
}

static void url_decode_str(char *s) {
    char *d = s;
    for (char *p = s; *p; p++) {
        if (p[0] == '%' && p[1] && p[2]) {
            char h[3] = { p[1], p[2], '\0' };
            *d++ = (char)strtol(h, NULL, 16);
            p += 2;
        } else {
            *d++ = *p;
        }
    }
    *d = '\0';
}

static int cmd_status(LsCrypto *crypto, const char *sock_path) {
    char *raw = daemon_query(sock_path, "STATUS");
    if (!raw) {
        printf("localsend-lite daemon is not running (%s)\n", sock_path);
        printf("Fingerprint: %s · trusted devices: %d\n", crypto->fingerprint, crypto->trusted_count);
        return 1;
    }
    JDoc *doc = json_parse(raw, strlen(raw));
    free(raw);
    if (!doc || !doc->root) {
        json_free(doc);
        fprintf(stderr, "send: invalid STATUS response\n");
        return 1;
    }
    int64_t pid = jint(jobj_get(doc->root, "pid"), 0);
    const char *alias = jstr(jobj_get(doc->root, "alias"));
    int64_t port = jint(jobj_get(doc->root, "port"), LS_DEFAULT_PORT);
    const char *dir = jstr(jobj_get(doc->root, "dir"));
    const char *fp = jstr(jobj_get(doc->root, "fingerprint"));
    int64_t peers = jint(jobj_get(doc->root, "peers"), 0);
    int64_t trusted = jint(jobj_get(doc->root, "trusted"), crypto->trusted_count);
    bool pairing = jbool(jobj_get(doc->root, "pairing"), false);
    bool guest = jbool(jobj_get(doc->root, "guest"), false);
    char def_alias[128];
    ls_default_alias(def_alias, sizeof(def_alias));

    printf("Status: active (PID %lld) · mode: stealth mTLS%s%s\n",
           (long long)pid,
           pairing ? " [PAIRING]" : "",
           guest ? " [GUEST]" : "");
    printf("Device: %s · port %lld · trusted: %lld · active peers: %lld\n",
           (alias && *alias) ? alias : def_alias, (long long)port, (long long)trusted, (long long)peers);
    printf("Receive dir: %s\n", dir ? dir : "-");
    printf("Fingerprint: %s\n", fp ? fp : crypto->fingerprint);

    if (pid > 0) {
        char spath[128];
        snprintf(spath, sizeof(spath), "/proc/%lld/smaps_rollup", (long long)pid);
        FILE *f = fopen(spath, "re");
        if (f) {
            char line[256], pss[64] = "", pdirty[64] = "", panon[64] = "";
            while (fgets(line, sizeof(line), f)) {
                char *v = NULL;
                char *dst = NULL;
                if (strncmp(line, "Pss:", 4) == 0) { v = line + 4; dst = pss; }
                else if (strncmp(line, "Pss_Anon:", 9) == 0) { v = line + 9; dst = panon; }
                else if (strncmp(line, "Private_Dirty:", 14) == 0) { v = line + 14; dst = pdirty; }
                if (v && dst) {
                    while (*v == ' ') v++;
                    snprintf(dst, 64, "%.63s", v);
                    dst[strcspn(dst, "\n")] = '\0';
                }
            }
            fclose(f);
            if (*pss || *pdirty) {
                printf("Daemon memory: Private_Dirty %s · Pss_Anon %s · PSS %s\n",
                       *pdirty ? pdirty : "-", *panon ? panon : "-", *pss ? pss : "-");
            }
        }
    }
    json_free(doc);
    return 0;
}

static int cmd_peers(LsCrypto *crypto, const char *sock_path) {
    PeerInfo list[LS_MAX_PEERS];
    int count = 0;

    char *raw = daemon_query(sock_path, "PEERS");
    if (raw) {
        count = parse_peers_json(raw, list, LS_MAX_PEERS);
        free(raw);
    }

    PeerInfo scanned[LS_MAX_PEERS];
    int s_cnt = scan_lan_subnet(crypto, LS_DEFAULT_PORT, NULL, true, scanned, LS_MAX_PEERS, false);
    for (int i = 0; i < s_cnt; i++) {
        bool dup = false;
        for (int j = 0; j < count; j++) {
            if (strcmp(list[j].ip, scanned[i].ip) == 0 && list[j].port == scanned[i].port) {
                dup = true;
                break;
            }
        }
        if (!dup && count < LS_MAX_PEERS) list[count++] = scanned[i];
    }

    if (count == 0) {
        printf("No trusted devices responding on the network.\n");
        return 0;
    }
    ls_sort_peers_by_usage(crypto, list, count);
    for (int i = 0; i < count; i++) {
        const PeerInfo *p = &list[i];
        int64_t cnt = ls_usage_get(crypto, p->fingerprint);
        printf("%d) %s\t%s:%u\tmTLS\t%s\t%s\tsent: %lld\n",
               i + 1, p->alias, p->ip, (unsigned)p->port,
               p->device_type[0] ? p->device_type : "-",
               p->device_model[0] ? p->device_model : "-",
               (long long)cnt);
    }
    return 0;
}

static int cmd_trust(LsCrypto *crypto) {
    ls_trust_reload(crypto);
    if (crypto->trusted_count == 0) {
        printf("Trusted devices list is empty (%s). Run `send pair` to pair a device.\n",
               crypto->trusted_path);
        return 0;
    }
    printf("Trusted devices (%s):\n", crypto->trusted_path);
    for (int i = 0; i < crypto->trusted_count; i++) {
        int64_t cnt = ls_usage_get(crypto, crypto->trusted[i].fp);
        printf("  %s  %s  (sent: %lld)\n", crypto->trusted[i].fp,
               crypto->trusted[i].label[0] ? crypto->trusted[i].label : "-",
               (long long)cnt);
    }
    return 0;
}

static int cmd_pair(const char *sock_path) {
    char *resp = daemon_query(sock_path, "PAIR");
    if (!resp) {
        fprintf(stderr, "send: localsend-lite daemon is not running\n");
        return 1;
    }
    bool ok = (strncmp(resp, "OK", 2) == 0);
    free(resp);
    if (!ok) {
        fprintf(stderr, "send: failed to enable pairing mode\n");
        return 1;
    }
    char def_alias[128];
    ls_default_alias(def_alias, sizeof(def_alias));
    printf("Pairing window open for 3 minutes.\n"
           "Open LocalSend on the new device or send any file to \"%s\".\n", def_alias);
    return 0;
}

static int cmd_guest(const char *sock_path, const char *arg) {
    char cmd[32];
    if (arg) {
        char *endp = NULL;
        long minutes = strtol(arg, &endp, 10);
        if (endp == arg || *endp != '\0' || minutes < 1) {
            fprintf(stderr, "send guest: specify minutes (1..15) or omit to toggle\n");
            return 2;
        }
        if (minutes > 15) minutes = 15;
        snprintf(cmd, sizeof(cmd), "GUEST %ld", minutes * 60);
    } else {
        snprintf(cmd, sizeof(cmd), "GUEST");
    }

    char *resp = daemon_query(sock_path, cmd);
    if (!resp) {
        fprintf(stderr, "send: localsend-lite daemon is not running\n");
        return 1;
    }
    bool is_off = (strncmp(resp, "OFF", 3) == 0);
    bool is_on = (strncmp(resp, "ON", 2) == 0);
    long sec = 180;
    if (is_on && resp[2] == ' ') sec = strtol(resp + 3, NULL, 10);
    free(resp);
    if (!is_off && !is_on) {
        fprintf(stderr, "send: failed to toggle guest mode\n");
        return 1;
    }
    if (is_off) {
        printf("Guest mode disabled.\n");
    } else {
        char def_alias[128];
        ls_default_alias(def_alias, sizeof(def_alias));
        printf("Guest mode open for %ld min (without adding to trusted.conf).\n"
               "Visible on the network as \"%s\"; guest text is saved to a file.\n",
               sec / 60, def_alias);
    }
    return 0;
}

static int cmd_untrust(LsCrypto *crypto, const char *sock_path, const char *query) {
    int removed = ls_remove_trusted(crypto, query);
    if (removed == 0) {
        printf("No matches for \"%s\" in trusted devices.\n", query);
        return 1;
    }
    char *resp = daemon_query(sock_path, "RELOAD");
    free(resp);
    printf("Removed from trusted: %d\n", removed);
    return 0;
}

static void print_usage(void) {
    printf("Usage:\n"
           "  send <path...> [--to <alias|ip>] [--wait <sec>] [--guest] [--notify]\n"
           "  send -t 'text' [--to <alias|ip>] [--wait <sec>] [--guest] [--notify]\n"
           "  send -c             send clipboard contents\n"
           "  send peers          list online trusted devices (sorted by usage)\n"
           "  send status         daemon status, mode, and memory usage\n"
           "  send trust          list trusted certificates (trusted.conf)\n"
           "  send pair           pair a new device (3-minute window)\n"
           "  send guest [min]    toggle temporary untrusted receive (3 min default, 15 max)\n"
           "  send untrust <name> remove a device from trusted list\n"
           "  send daemon         run background receiver (--port N --dir DIR --sock PATH --alias NAME --bind-loopback --no-desktop)\n"
           "Note: --guest sends once to an untrusted device without pairing.\n");
}

int ls_client_main(int argc, char **argv) {
    struct sigaction sa_ign = { .sa_handler = SIG_IGN };
    sigaction(SIGPIPE, &sa_ign, NULL);

    if (argc < 2) {
        print_usage();
        return 1;
    }

    const char *to_filter = NULL;
    const char *text_arg = NULL;
    bool from_clip = false;
    bool use_notify = false;
    bool guest_mode = false;
    int wait_sec = 120;
    char sock_path[512];
    ls_default_sock_path(sock_path, sizeof(sock_path));

    const char *pos_args[256];
    int pos_cnt = 0;
    bool after_ddash = false;

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (!after_ddash && strcmp(a, "--") == 0) {
            after_ddash = true;
            continue;
        }
        if (!after_ddash && (strcmp(a, "-h") == 0 || strcmp(a, "--help") == 0)) {
            print_usage();
            return 0;
        }
        if (!after_ddash && (strcmp(a, "-t") == 0 || strcmp(a, "--text") == 0)) {
            if (i + 1 >= argc) {
                fprintf(stderr, "send: missing argument for %s\n", a);
                return 2;
            }
            text_arg = argv[++i];
        } else if (!after_ddash && (strcmp(a, "-c") == 0 || strcmp(a, "--clipboard") == 0)) {
            from_clip = true;
        } else if (!after_ddash && strcmp(a, "--notify") == 0) {
            use_notify = true;
        } else if (!after_ddash && strcmp(a, "--guest") == 0) {
            guest_mode = true;
        } else if (!after_ddash && strcmp(a, "--to") == 0) {
            if (i + 1 >= argc) return 2;
            to_filter = argv[++i];
        } else if (!after_ddash && strcmp(a, "--wait") == 0) {
            if (i + 1 >= argc) return 2;
            wait_sec = atoi(argv[++i]);
        } else if (!after_ddash && strcmp(a, "--sock") == 0) {
            if (i + 1 >= argc) return 2;
            snprintf(sock_path, sizeof(sock_path), "%s", argv[++i]);
        } else {
            if (pos_cnt < 256) pos_args[pos_cnt++] = a;
        }
    }

    LsCrypto crypto;
    if (!ls_crypto_init(&crypto, false, true)) {
        fprintf(stderr, "send: TLS initialization failed\n");
        return 1;
    }

    if (!text_arg && !from_clip && pos_cnt >= 1) {
        if (pos_cnt == 1 && strcmp(pos_args[0], "status") == 0) {
            int r = cmd_status(&crypto, sock_path);
            ls_crypto_free(&crypto);
            return r;
        }
        if (pos_cnt == 1 && strcmp(pos_args[0], "peers") == 0) {
            int r = cmd_peers(&crypto, sock_path);
            ls_crypto_free(&crypto);
            return r;
        }
        if (pos_cnt == 1 && strcmp(pos_args[0], "trust") == 0) {
            int r = cmd_trust(&crypto);
            ls_crypto_free(&crypto);
            return r;
        }
        if (pos_cnt == 1 && strcmp(pos_args[0], "pair") == 0) {
            int r = cmd_pair(sock_path);
            ls_crypto_free(&crypto);
            return r;
        }
        if ((pos_cnt == 1 || pos_cnt == 2) &&
            (strcmp(pos_args[0], "guest") == 0 || strcmp(pos_args[0], "open") == 0)) {
            int r = cmd_guest(sock_path, pos_cnt == 2 ? pos_args[1] : NULL);
            ls_crypto_free(&crypto);
            return r;
        }
        if (pos_cnt == 2 && strcmp(pos_args[0], "untrust") == 0) {
            int r = cmd_untrust(&crypto, sock_path, pos_args[1]);
            ls_crypto_free(&crypto);
            return r;
        }
    }

    TxList list = { 0 };
    char temp_clip_file[256] = "";
    char *clip_text_alloc = NULL;

    if (from_clip) {
        char *const largv[] = { "wl-paste", "--list-types", NULL };
        size_t tlen = 0;
        char *types = run_capture_stdout(largv, &tlen);
        if (types && strstr(types, "image/png")) {
            char *const pargv[] = { "wl-paste", "--type", "image/png", NULL };
            size_t ilen = 0;
            char *img = run_capture_stdout(pargv, &ilen);
            if (img && ilen > 0) {
                time_t t = time(NULL);
                struct tm tm;
                localtime_r(&t, &tm);
                char clip_name[64];
                snprintf(clip_name, sizeof(clip_name),
                         "clipboard_%04d%02d%02d_%02d%02d%02d.png",
                         tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
                         tm.tm_hour, tm.tm_min, tm.tm_sec);
                const char *rt = getenv("XDG_RUNTIME_DIR");
                snprintf(temp_clip_file, sizeof(temp_clip_file),
                         "%s/localsend-clip-XXXXXX.png",
                         (rt && *rt) ? rt : "/tmp");
                int fd = mkstemps(temp_clip_file, 4);
                if (fd >= 0) {
                    fchmod(fd, 0600);
                    fcntl(fd, F_SETFD, FD_CLOEXEC);
                    size_t off = 0;
                    while (off < ilen) {
                        ssize_t w = write(fd, img + off, ilen - off);
                        if (w <= 0) break;
                        off += (size_t)w;
                    }
                    close(fd);
                    txlist_add(&list, temp_clip_file, clip_name, (int64_t)ilen);
                }
            }
            free(img);
        } else if (types && strstr(types, "text/uri-list")) {
            char *const uargv[] = { "wl-paste", "--type", "text/uri-list", NULL };
            size_t ulen = 0;
            char *uris = run_capture_stdout(uargv, &ulen);
            if (uris) {
                char *save = NULL;
                for (char *ln = strtok_r(uris, "\r\n", &save); ln; ln = strtok_r(NULL, "\r\n", &save)) {
                    if (strncmp(ln, "file://", 7) == 0) {
                        char *path = ln + 7;
                        url_decode_str(path);
                        char *pargv[1] = { path };
                        collect_inputs(&list, 1, pargv, 0);
                    }
                }
                free(uris);
            }
        }
        if (list.count == 0) {
            char *const targv[] = { "wl-paste", "--no-newline", NULL };
            size_t clen = 0;
            clip_text_alloc = run_capture_stdout(targv, &clen);
            if (!clip_text_alloc || clen == 0) {
                free(clip_text_alloc);
                char *const xargv[] = { "xclip", "-o", "-selection", "clipboard", NULL };
                clip_text_alloc = run_capture_stdout(xargv, &clen);
            }
            if (!clip_text_alloc || clen == 0) {
                free(clip_text_alloc);
                char *const sargv[] = { "xsel", "--clipboard", "--output", NULL };
                clip_text_alloc = run_capture_stdout(sargv, &clen);
            }
            if (clip_text_alloc && clen > 0) {
                text_arg = clip_text_alloc;
            }
        }
        free(types);
        if (!text_arg && list.count == 0) {
            fprintf(stderr, "send: clipboard is empty\n");
            if (use_notify) notify_replace(0, "dialog-warning-symbolic", "LocalSend", "Clipboard is empty", false);
            ls_crypto_free(&crypto);
            return 1;
        }
    } else if (!text_arg) {
        if (pos_cnt == 0 || !collect_inputs(&list, pos_cnt, (char **)pos_args, 0)) {
            if (pos_cnt == 0) print_usage();
            if (use_notify) notify_replace(0, "dialog-error-symbolic", "LocalSend", "No files to send", false);
            free(list.items);
            ls_crypto_free(&crypto);
            return 1;
        }
    }

    uint32_t notify_id = 0;
    PeerInfo peer;
    bool cancelled = false;
    if (!resolve_target_peer(&crypto, sock_path, to_filter, wait_sec, guest_mode,
                             use_notify, &notify_id, &peer, &cancelled)) {
        if (cancelled) {
            printf("Transfer cancelled.\n");
        } else {
            const char *msg = guest_mode
                ? "Device not found. Open LocalSend on the target device."
                : "Trusted device not found. Open LocalSend on your device.";
            fprintf(stderr, "send: %s\n", msg);
            if (use_notify) notify_replace(notify_id, "dialog-error-symbolic", "LocalSend", msg, false);
        }
        if (temp_clip_file[0]) unlink(temp_clip_file);
        free(clip_text_alloc);
        free(list.items);
        ls_crypto_free(&crypto);
        return 1;
    }

    char err_buf[256] = "";
    bool ok = false;
    bool peer_trusted = ls_is_trusted_fp(&crypto, peer.fingerprint);
    if (text_arg) {
        ok = send_text_to_peer(&crypto, &peer, !guest_mode, text_arg, err_buf, sizeof(err_buf));
        if (ok) {
            if (peer_trusted) ls_usage_increment(&crypto, peer.fingerprint);
            printf("Sent message to %s (%s)\n", peer.alias, peer.ip);
            if (use_notify) {
                char msg[256];
                snprintf(msg, sizeof(msg), "Text sent to %s", peer.alias);
                notify_replace(notify_id, "emblem-ok-symbolic", "LocalSend", msg, false);
            }
        }
    } else {
        ok = send_files_to_peer(&crypto, &peer, !guest_mode, &list, use_notify, &notify_id, err_buf, sizeof(err_buf));
        if (ok) {
            if (peer_trusted) ls_usage_increment(&crypto, peer.fingerprint);
            char sz_str[32];
            ls_format_bytes(list.total_bytes, sz_str, sizeof(sz_str));
            printf("Sent to %s (%s): %d files, %s\n", peer.alias, peer.ip, list.count, sz_str);
            if (use_notify) {
                char msg[256];
                if (list.count == 1) {
                    snprintf(msg, sizeof(msg), "%.160s (%s) -> %.48s", list.items[0].rel_name, sz_str, peer.alias);
                } else {
                    snprintf(msg, sizeof(msg), "%d files (%s) -> %s", list.count, sz_str, peer.alias);
                }
                char escaped[512];
                ls_escape_markup(msg, escaped, sizeof(escaped));
                notify_replace(notify_id, "emblem-ok-symbolic", "Sent", escaped, false);
            }
        }
    }

    if (!ok) {
        fprintf(stderr, "send: error: %s\n", err_buf[0] ? err_buf : "transfer failed");
        if (use_notify) {
            char escaped[512];
            ls_escape_markup(err_buf[0] ? err_buf : "Transfer failed", escaped, sizeof(escaped));
            notify_replace(notify_id, "dialog-error-symbolic", "LocalSend", escaped, false);
        }
    }

    if (temp_clip_file[0]) unlink(temp_clip_file);
    free(clip_text_alloc);
    free(list.items);
    ls_crypto_free(&crypto);
    return ok ? 0 : 1;
}
