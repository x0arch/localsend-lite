#include "localsend.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#ifdef __GLIBC__
#include <malloc.h>
#endif
#include <netinet/tcp.h>
#include <openssl/crypto.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define LS_MAX_WORKERS 32

static void daemon_trim_heap(void) {
#ifdef __GLIBC__
    malloc_trim(0);
#endif
}

static int64_t ls_max_upload_bytes(void) {
    const char *env = getenv("LS_MAX_UPLOAD_BYTES");
    if (env && *env) {
        char *endp = NULL;
        long long val = strtoll(env, &endp, 10);
        if (endp && *endp == '\0' && val > 0) return (int64_t)val;
    }
    return LS_DEFAULT_MAX_UPLOAD_BYTES;
}

typedef struct {
    char id[128];
    char rel_path[512];
    char sha256_expected[65];
    char token[65];
    int64_t expected_size;
    int64_t received_size;
    bool accepted;
    bool in_progress;
    bool completed;
    char saved_path[1024];
} RxFile;

typedef struct {
    bool active;
    bool cancelled;
    int active_uploads;
    char session_id[65];
    char sender_ip[64];
    char sender_fp[65];
    char sender_alias[128];
    int64_t updated_at;
    int file_count;
    int completed_count;
    int64_t total_bytes;
    RxFile *files;
} RxSession;

typedef struct {
    LsCrypto crypto;
    DaemonOpts opts;
    int tcp_fd;
    int udp_fd;
    int unix_fd;
    int64_t pair_until;
    int64_t guest_until;
    PeerInfo peers[LS_MAX_PEERS];
    int peer_count;
    LanIface mcast_joined[16];
    int mcast_joined_count;
    char reg_inflight[LS_MAX_WORKERS][64];
    int reg_inflight_count;
    RxSession sessions[LS_MAX_SESSIONS];
    pthread_mutex_t mu;
    pthread_cond_t workers_cv;
    int active_workers;
} DaemonState;

static volatile sig_atomic_t g_stop = 0;

static void on_signal(int sig) {
    (void)sig;
    g_stop = 1;
}

static int64_t mono_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec;
}

/* ---- Shared desktop/path utilities ---- */

const char *ls_default_alias(char *buf, size_t sz) {
    if (!buf || sz == 0) return buf;
    const char *env = getenv("LOCALSEND_ALIAS");
    char tmp[128] = "";
    const char *src = NULL;
    if (env && *env) {
        src = env;
    } else if (gethostname(tmp, sizeof(tmp)) == 0) {
        tmp[sizeof(tmp) - 1] = '\0';
        char *dot = strchr(tmp, '.');
        if (dot) *dot = '\0';
        src = tmp;
    }
    size_t j = 0;
    if (src) {
        for (size_t i = 0; src[i] && j + 1 < sz; i++) {
            unsigned char c = (unsigned char)src[i];
            if (c >= 0x20 && c != 0x7F) {
                buf[j++] = (char)c;
            }
        }
    }
    buf[j] = '\0';
    if (j == 0) snprintf(buf, sz, "linux");
    return buf;
}

const char *ls_default_sock_path(char *buf, size_t sz) {
    const char *rt = getenv("XDG_RUNTIME_DIR");
    if (rt && *rt) {
        snprintf(buf, sz, "%s/localsend-lite.sock", rt);
    } else {
        snprintf(buf, sz, "/tmp/localsend-lite-%u.sock", (unsigned)getuid());
    }
    return buf;
}

const char *ls_default_downloads_dir(char *buf, size_t sz) {
    const char *override = getenv("LOCALSEND_DIR");
    if (override && override[0] == '/') {
        snprintf(buf, sz, "%s", override);
        return buf;
    }
    const char *xdg = getenv("XDG_DOWNLOAD_DIR");
    if (xdg && xdg[0] == '/') {
        snprintf(buf, sz, "%s", xdg);
        return buf;
    }
    const char *home = getenv("HOME");
    if (!home || !*home) home = "/tmp";
    char lower[512];
    snprintf(lower, sizeof(lower), "%s/downloads", home);
    char upper[512];
    snprintf(upper, sizeof(upper), "%s/Downloads", home);
    struct stat st;
    if (stat(upper, &st) == 0 && S_ISDIR(st.st_mode)) {
        snprintf(buf, sz, "%s", upper);
    } else if (stat(lower, &st) == 0 && S_ISDIR(st.st_mode)) {
        snprintf(buf, sz, "%s", lower);
    } else {
        snprintf(buf, sz, "%s", upper);
    }
    return buf;
}

void ls_format_bytes(int64_t bytes, char *out, size_t sz) {
    static const char *const units[] = { "B", "KB", "MB", "GB", "TB" };
    double v = (double)(bytes < 0 ? 0 : bytes);
    int u = 0;
    while (v >= 1024.0 && u < 4) {
        v /= 1024.0;
        u++;
    }
    if (u == 0) snprintf(out, sz, "%lld B", (long long)bytes);
    else snprintf(out, sz, "%.1f %s", v, units[u]);
}

void ls_escape_markup(const char *src, char *dst, size_t dst_sz) {
    size_t j = 0;
    if (!src) src = "";
    for (size_t i = 0; src[i] && j + 6 < dst_sz; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c == '&') {
            memcpy(dst + j, "&amp;", 5);
            j += 5;
        } else if (c == '<') {
            memcpy(dst + j, "&lt;", 4);
            j += 4;
        } else if (c == '>') {
            memcpy(dst + j, "&gt;", 4);
            j += 4;
        } else if (c < 0x20 && c != '\n' && c != '\t') {
            dst[j++] = ' ';
        } else {
            dst[j++] = (char)c;
        }
    }
    dst[j] = '\0';
}

size_t ls_sanitize_clipboard_text(const char *src, size_t src_len, char *dst) {
    size_t j = 0;
    for (size_t i = 0; i < src_len; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c == '\n' || c == '\r' || c == '\t' || (c >= 0x20 && c != 0x7F)) {
            dst[j++] = (char)c;
        }
    }
    dst[j] = '\0';
    return j;
}

bool ls_sanitize_relpath(const char *raw, char *out, size_t out_sz) {
    if (!raw || !*raw || out_sz < 8) return false;
    char tmp[512];
    size_t tlen = 0;
    for (size_t i = 0; raw[i] && tlen + 1 < sizeof(tmp); i++) {
        unsigned char c = (unsigned char)raw[i];
        if (c < 0x20 || c == 0x7F) continue;
        tmp[tlen++] = (c == '\\') ? '/' : (char)c;
    }
    tmp[tlen] = '\0';

    size_t olen = 0;
    char *save = NULL;
    for (char *seg = strtok_r(tmp, "/", &save); seg; seg = strtok_r(NULL, "/", &save)) {
        if (strcmp(seg, ".") == 0 || strcmp(seg, "..") == 0 || seg[0] == '\0') continue;
        size_t slen = strlen(seg);
        if (olen + slen + 2 >= out_sz) break;
        if (olen > 0) out[olen++] = '/';
        memcpy(out + olen, seg, slen);
        olen += slen;
    }
    if (olen == 0) {
        snprintf(out, out_sz, "file");
        return true;
    }
    out[olen] = '\0';
    return true;
}

void ls_spawn_notify(const char *app_name, const char *icon, const char *summary, const char *body) {
    pid_t pid = fork();
    if (pid != 0) return;
    int devnull = open("/dev/null", O_RDWR);
    if (devnull >= 0) {
        dup2(devnull, STDIN_FILENO);
        dup2(devnull, STDOUT_FILENO);
        dup2(devnull, STDERR_FILENO);
        if (devnull > 2) close(devnull);
    }
    const char *argv[12];
    int n = 0;
    argv[n++] = "notify-send";
    argv[n++] = "-a";
    argv[n++] = app_name ? app_name : "LocalSend";
    if (icon && *icon) {
        argv[n++] = "-i";
        argv[n++] = icon;
    }
    argv[n++] = "-e";
    argv[n++] = "-t";
    argv[n++] = "4000";
    argv[n++] = "--";
    argv[n++] = summary ? summary : "LocalSend";
    if (body && *body) argv[n++] = body;
    argv[n] = NULL;
    execvp("notify-send", (char *const *)argv);
    _exit(127);
}

void ls_spawn_wl_copy(const char *text, size_t len) {
    if (!text) return;
    int pfd[2];
    if (pipe2(pfd, O_CLOEXEC) != 0) return;
    pid_t pid = fork();
    if (pid == 0) {
        close(pfd[1]);
        dup2(pfd[0], STDIN_FILENO);
        close(pfd[0]);
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            dup2(devnull, STDOUT_FILENO);
            dup2(devnull, STDERR_FILENO);
            if (devnull > 2) close(devnull);
        }
        const char *wl = getenv("WAYLAND_DISPLAY");
        if (wl && *wl) {
            char *const argv[] = { "wl-copy", NULL };
            execvp("wl-copy", argv);
        }
        char *const xargv[] = { "xclip", "-i", "-selection", "clipboard", NULL };
        execvp("xclip", xargv);
        char *const sargv[] = { "xsel", "--clipboard", "--input", NULL };
        execvp("xsel", sargv);
        if (!wl || !*wl) {
            char *const argv[] = { "wl-copy", NULL };
            execvp("wl-copy", argv);
        }
        _exit(127);
    }
    close(pfd[0]);
    if (pid > 0) {
        size_t off = 0;
        while (off < len) {
            ssize_t w = write(pfd[1], text + off, len - off);
            if (w <= 0) {
                if (w < 0 && errno == EINTR) continue;
                break;
            }
            off += (size_t)w;
        }
    }
    close(pfd[1]);
}

/* ---- Peer table & persistence ---- */

static void save_last_peer(const DaemonState *st, const PeerInfo *p) {
    FILE *rf = fopen(st->crypto.last_peer_path, "re");
    if (rf) {
        char buf[1024];
        size_t n = fread(buf, 1, sizeof(buf) - 1, rf);
        fclose(rf);
        buf[n] = '\0';
        JDoc *doc = json_parse(buf, n);
        if (doc) {
            const char *old_ip = jstr(jobj_get(doc->root, "ip"));
            const char *old_alias = jstr(jobj_get(doc->root, "alias"));
            int64_t old_port = jint(jobj_get(doc->root, "port"), 0);
            bool same = old_ip && old_alias && strcmp(old_ip, p->ip) == 0 &&
                        strcmp(old_alias, p->alias) == 0 && old_port == (int64_t)p->port;
            json_free(doc);
            if (same) return;
        }
    }

    SBuf sb;
    sbuf_init(&sb, 256);
    sbuf_append_cstr(&sb, "{\"alias\":");
    json_append_escaped(&sb, p->alias);
    sbuf_append_cstr(&sb, ",\"ip\":");
    json_append_escaped(&sb, p->ip);
    sbuf_appendf(&sb, ",\"port\":%u,\"protocol\":\"https\",\"deviceType\":", (unsigned)p->port);
    json_append_escaped(&sb, p->device_type);
    sbuf_append_cstr(&sb, ",\"deviceModel\":");
    json_append_escaped(&sb, p->device_model);
    sbuf_append_cstr(&sb, ",\"fingerprint\":");
    json_append_escaped(&sb, p->fingerprint);
    sbuf_append_cstr(&sb, "}\n");

    char tmp[600];
    snprintf(tmp, sizeof(tmp), "%s.tmp.%ld", st->crypto.last_peer_path, (long)getpid());
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd >= 0) {
        size_t off = 0;
        while (off < sb.len) {
            ssize_t w = write(fd, sb.data + off, sb.len - off);
            if (w <= 0) break;
            off += (size_t)w;
        }
        close(fd);
        rename(tmp, st->crypto.last_peer_path);
    }
    sbuf_free(&sb);
}

static void upsert_peer(DaemonState *st, const JVal *obj, const char *ip, const char *verified_fp, bool persist) {
    if (!obj || obj->type != J_OBJECT || !ip || !*ip) return;
    const char *fp = (verified_fp && *verified_fp) ? verified_fp : jstr(jobj_get(obj, "fingerprint"));
    if (!fp || strcmp(fp, st->crypto.fingerprint) == 0) return;

    const char *alias = jstr(jobj_get(obj, "alias"));
    if (!alias || !*alias) alias = ip;
    uint16_t port = (uint16_t)jint(jobj_get(obj, "port"), LS_DEFAULT_PORT);
    if (port == 0) port = LS_DEFAULT_PORT;
    const char *model = jstr(jobj_get(obj, "deviceModel"));
    const char *dtype = jstr(jobj_get(obj, "deviceType"));

    int idx = -1;
    for (int i = 0; i < st->peer_count; i++) {
        if ((fp && *fp && strcmp(st->peers[i].fingerprint, fp) == 0) ||
            (strcmp(st->peers[i].ip, ip) == 0 && st->peers[i].port == port)) {
            idx = i;
            break;
        }
    }
    if (idx < 0) {
        if (st->peer_count < LS_MAX_PEERS) {
            idx = st->peer_count++;
        } else {
            int oldest = 0;
            for (int i = 1; i < st->peer_count; i++) {
                if (st->peers[i].last_seen < st->peers[oldest].last_seen) oldest = i;
            }
            idx = oldest;
        }
    }

    PeerInfo *p = &st->peers[idx];
    memset(p, 0, sizeof(*p));
    snprintf(p->alias, sizeof(p->alias), "%s", alias);
    snprintf(p->ip, sizeof(p->ip), "%s", ip);
    p->port = port;
    p->https = true;
    snprintf(p->device_model, sizeof(p->device_model), "%s", model ? model : "");
    snprintf(p->device_type, sizeof(p->device_type), "%s", dtype ? dtype : "");
    snprintf(p->fingerprint, sizeof(p->fingerprint), "%s", fp);
    p->last_seen = mono_sec();

    if (persist && (!*p->device_type || strcmp(p->device_type, "mobile") == 0 || strcmp(p->device_type, "desktop") != 0)) {
        save_last_peer(st, p);
    }
}

/* ---- LocalSend JSON payloads ---- */

static void build_self_info_json(const DaemonState *st, SBuf *sb, bool with_port_proto, int announce_val) {
    sbuf_append_cstr(sb, "{\"alias\":");
    json_append_escaped(sb, st->opts.alias);
    sbuf_append_cstr(sb, ",\"version\":");
    json_append_escaped(sb, LS_PROTO_VERSION);
    sbuf_append_cstr(sb, ",\"deviceModel\":\"Linux\",\"deviceType\":\"desktop\",\"fingerprint\":");
    json_append_escaped(sb, st->crypto.fingerprint);
    if (with_port_proto) {
        sbuf_appendf(sb, ",\"port\":%u,\"protocol\":\"https\"", (unsigned)st->opts.port);
    }
    sbuf_append_cstr(sb, ",\"download\":false");
    if (announce_val >= 0) {
        sbuf_appendf(sb, ",\"announce\":%s", announce_val ? "true" : "false");
    }
    sbuf_append_ch(sb, '}');
}

static void send_mcast_announce(DaemonState *st, bool announce) {
    SBuf sb;
    sbuf_init(&sb, 256);
    build_self_info_json(st, &sb, true, announce ? 1 : 0);
    if (!sb.oom) {
        ls_udp_send_mcast(st->udp_fd, st->opts.port, sb.data, sb.len, st->opts.loopback_only);
    }
    sbuf_free(&sb);
}

/* ---- Session management ---- */

static void free_session(DaemonState *st, RxSession *s) {
    if (!s->active) return;
    if (s->files) {
        for (int i = 0; i < s->file_count; i++) {
            if (!s->files[i].completed && s->files[i].token[0]) {
                char part[1200];
                snprintf(part, sizeof(part), "%s/.localsend-%s.part", st->opts.dest_dir, s->files[i].token);
                unlink(part);
            }
        }
        free(s->files);
        s->files = NULL;
    }
    memset(s, 0, sizeof(*s));
}

static void prune_expired_sessions(DaemonState *st) {
    int64_t now = mono_sec();
    for (int i = 0; i < LS_MAX_SESSIONS; i++) {
        if (st->sessions[i].active &&
            st->sessions[i].active_uploads == 0 &&
            (now - st->sessions[i].updated_at) > 600) {
            free_session(st, &st->sessions[i]);
        }
    }
}

static RxSession *alloc_session(DaemonState *st) {
    prune_expired_sessions(st);
    int oldest = -1;
    for (int i = 0; i < LS_MAX_SESSIONS; i++) {
        if (!st->sessions[i].active) return &st->sessions[i];
        if (st->sessions[i].active_uploads == 0) {
            if (oldest < 0 || st->sessions[i].updated_at < st->sessions[oldest].updated_at) {
                oldest = i;
            }
        }
    }
    if (oldest < 0) return NULL;
    free_session(st, &st->sessions[oldest]);
    return &st->sessions[oldest];
}

static RxSession *find_session(DaemonState *st, const char *sid) {
    if (!sid || !*sid) return NULL;
    for (int i = 0; i < LS_MAX_SESSIONS; i++) {
        if (st->sessions[i].active && strcmp(st->sessions[i].session_id, sid) == 0) {
            return &st->sessions[i];
        }
    }
    return NULL;
}

static void mkdir_p_dir(const char *dir, mode_t mode) {
    char tmp[1024];
    snprintf(tmp, sizeof(tmp), "%s", dir);
    size_t len = strlen(tmp);
    while (len > 1 && tmp[len - 1] == '/') tmp[--len] = '\0';
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            mkdir(tmp, mode);
            *p = '/';
        }
    }
    mkdir(tmp, mode);
}

static int open_safe_subdir(const char *dest_dir, const char *rel_dir) {
    int dfd = open(dest_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0) return -1;
    if (!rel_dir || !*rel_dir) return dfd;

    char buf[512];
    snprintf(buf, sizeof(buf), "%s", rel_dir);
    char *save = NULL;
    for (char *seg = strtok_r(buf, "/", &save); seg; seg = strtok_r(NULL, "/", &save)) {
        if (strcmp(seg, ".") == 0 || strcmp(seg, "..") == 0 || !*seg) {
            close(dfd);
            return -1;
        }
        int next = openat(dfd, seg, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (next < 0 && errno == ENOENT) {
            if (mkdirat(dfd, seg, 0700) == 0 || errno == EEXIST) {
                next = openat(dfd, seg, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            }
        }
        close(dfd);
        if (next < 0) return -1;
        dfd = next;
    }
    return dfd;
}

static bool commit_noreplace_at(const char *part_path, int dirfd, const char *name) {
    if (renameat2(AT_FDCWD, part_path, dirfd, name, RENAME_NOREPLACE) == 0) {
        return true;
    }
    if (errno == ENOSYS || errno == EINVAL) {
        if (linkat(AT_FDCWD, part_path, dirfd, name, 0) == 0) {
            unlink(part_path);
            return true;
        }
    }
    return false;
}

static bool publish_unique_file(const char *part_path, const char *dest_dir, const char *rel_path,
                                char *final_out, size_t final_sz) {
    char desired[1024];
    snprintf(desired, sizeof(desired), "%s/%s", dest_dir, rel_path);

    char rel_copy[512];
    snprintf(rel_copy, sizeof(rel_copy), "%s", rel_path);
    char *rslash = strrchr(rel_copy, '/');
    const char *base_name = rel_copy;
    const char *rel_dir = "";
    if (rslash) {
        *rslash = '\0';
        rel_dir = rel_copy;
        base_name = rslash + 1;
    }
    if (!*base_name || strcmp(base_name, ".") == 0 || strcmp(base_name, "..") == 0) return false;

    int dirfd = open_safe_subdir(dest_dir, rel_dir);
    if (dirfd < 0) return false;

    if (commit_noreplace_at(part_path, dirfd, base_name)) {
        close(dirfd);
        snprintf(final_out, final_sz, "%s", desired);
        return true;
    }
    if (errno != EEXIST) {
        close(dirfd);
        return false;
    }

    const char *dot = strrchr(base_name, '.');
    size_t stem_len = (dot && dot != base_name) ? (size_t)(dot - base_name) : strlen(base_name);
    const char *ext = (dot && dot != base_name) ? dot : "";

    char cand_name[512];
    for (int n = 2; n < 10000; n++) {
        snprintf(cand_name, sizeof(cand_name), "%.*s (%d)%s",
                 (int)stem_len, base_name, n, ext);
        if (commit_noreplace_at(part_path, dirfd, cand_name)) {
            close(dirfd);
            if (*rel_dir) {
                snprintf(final_out, final_sz, "%.511s/%.255s/%.255s", dest_dir, rel_dir, cand_name);
            } else {
                snprintf(final_out, final_sz, "%.511s/%.511s", dest_dir, cand_name);
            }
            return true;
        }
        if (errno != EEXIST) {
            close(dirfd);
            return false;
        }
    }
    close(dirfd);
    return false;
}

static void maybe_pair_device(DaemonState *st, const JVal *info, const char *peer_fp,
                              char *paired_label, size_t label_sz) {
    if (paired_label && label_sz > 0) paired_label[0] = '\0';
    if (mono_sec() >= st->pair_until) return;
    if (ls_is_trusted_fp(&st->crypto, peer_fp)) {
        st->pair_until = 0;
        return;
    }
    const char *alias = info ? jstr(jobj_get(info, "alias")) : NULL;
    const char *model = info ? jstr(jobj_get(info, "deviceModel")) : NULL;
    char label[128];
    if (alias && *alias && model && *model) {
        snprintf(label, sizeof(label), "%.60s (%.60s)", alias, model);
    } else {
        snprintf(label, sizeof(label), "%.120s", (alias && *alias) ? alias : "Paired Device");
    }
    if (ls_add_trusted_fp(&st->crypto, peer_fp, label)) {
        st->pair_until = 0;
        if (paired_label && label_sz > 0) {
            snprintf(paired_label, label_sz, "%s", label);
        }
    }
}

static void notify_paired_device(bool no_desktop, const char *paired_label) {
    if (no_desktop || !paired_label || !*paired_label) return;
    char esc[256];
    ls_escape_markup(paired_label, esc, sizeof(esc));
    ls_spawn_notify("LocalSend", "security-high-symbolic", "Device paired", esc);
}

/* ---- HTTP request handler ---- */

static bool handle_prepare_upload(DaemonState *st, Conn *c, HttpReq *req,
                                  const char *peer_ip, const char *peer_fp) {
    char *body = NULL;
    size_t blen = 0;
    if (!http_read_body_mem(c, req, &body, &blen, 16 * 1024 * 1024)) {
        http_send_response_ex(c, 400, "Bad Request", NULL, NULL, 0, false);
        return false;
    }
    JDoc *doc = json_parse(body, blen);
    free(body);
    if (!doc || !doc->root || doc->root->type != J_OBJECT) {
        json_free(doc);
        return http_send_response_ex(c, 400, "Bad Request", NULL, NULL, 0, req->keep_alive) && req->keep_alive;
    }

    const JVal *info = jobj_get(doc->root, "info");
    const JVal *files = jobj_get(doc->root, "files");
    if (!files || files->type != J_OBJECT || files->u.obj.count == 0 || files->u.obj.count > LS_MAX_FILES) {
        json_free(doc);
        return http_send_response_ex(c, 400, "Bad Request", NULL, NULL, 0, req->keep_alive) && req->keep_alive;
    }

    char paired_label[128] = "";
    char dest_dir[512];
    bool no_desktop = false;
    bool peer_trusted = false;

    pthread_mutex_lock(&st->mu);
    maybe_pair_device(st, info, peer_fp, paired_label, sizeof(paired_label));
    peer_trusted = ls_is_trusted_fp(&st->crypto, peer_fp);
    if (info && info->type == J_OBJECT && peer_trusted) upsert_peer(st, info, peer_ip, peer_fp, true);
    snprintf(dest_dir, sizeof(dest_dir), "%s", st->opts.dest_dir);
    no_desktop = st->opts.no_desktop;
    pthread_mutex_unlock(&st->mu);

    notify_paired_device(no_desktop, paired_label);

    const char *sender_alias = info ? jstr(jobj_get(info, "alias")) : NULL;
    if (!sender_alias || !*sender_alias) sender_alias = peer_ip;

    /* Single text/plain message transfer */
    if (files->u.obj.count == 1) {
        const JVal *fobj = files->u.obj.items[0].val;
        const char *ftype = jstr(jobj_get(fobj, "fileType"));
        const char *preview = jstr(jobj_get(fobj, "preview"));
        if (ftype && preview && *preview &&
            (strcmp(ftype, "text") == 0 || strncmp(ftype, "text/plain", 10) == 0)) {
            size_t plen = strlen(preview);
            if (!peer_trusted || plen > LS_CLIP_MAX_BYTES) {
                char tok[33];
                ls_random_hex(tok, 16);
                char part_path[1200], final_path[1024];
                snprintf(part_path, sizeof(part_path), "%s/.localsend-%s.part", dest_dir, tok);
                int fd = open(part_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
                if (fd >= 0) {
                    size_t off = 0;
                    while (off < plen) {
                        ssize_t w = write(fd, preview + off, plen - off);
                        if (w <= 0) break;
                        off += (size_t)w;
                    }
                    fsync(fd);
                    close(fd);
                    publish_unique_file(part_path, dest_dir, "message.txt",
                                        final_path, sizeof(final_path));
                }
                if (!no_desktop) {
                    char summary[256], sz_str[32];
                    ls_format_bytes((int64_t)plen, sz_str, sizeof(sz_str));
                    snprintf(summary, sizeof(summary), "%s · %s",
                             peer_trusted ? "Large text saved" : "Guest text saved",
                             sender_alias);
                    ls_spawn_notify("LocalSend", "folder-download-symbolic", summary, sz_str);
                }
            } else if (!no_desktop) {
                char *clean = malloc(plen + 1);
                if (clean) {
                    size_t clen = ls_sanitize_clipboard_text(preview, plen, clean);
                    ls_spawn_wl_copy(clean, clen);
                    char summary[256];
                    snprintf(summary, sizeof(summary), "Text received · %s", sender_alias);
                    char snippet[205];
                    snprintf(snippet, sizeof(snippet), "%.200s%s", clean, clen > 200 ? "…" : "");
                    char escaped[512];
                    ls_escape_markup(snippet, escaped, sizeof(escaped));
                    ls_spawn_notify("LocalSend", "edit-paste-symbolic", summary, escaped);
                    free(clean);
                }
            }
            json_free(doc);
            bool sent_ok = http_send_response_ex(c, 204, "No Content", NULL, NULL, 0, req->keep_alive);
            daemon_trim_heap();
            return sent_ok && req->keep_alive;
        }
    }

    int file_count = (int)files->u.obj.count;
    RxFile *rfiles = calloc((size_t)file_count, sizeof(RxFile));
    if (!rfiles) {
        json_free(doc);
        return http_send_response_ex(c, 500, "Internal Server Error", NULL, NULL, 0, req->keep_alive) && req->keep_alive;
    }

    SBuf resp;
    sbuf_init(&resp, 512);
    char sid[65];
    ls_random_hex(sid, 16);
    sbuf_append_cstr(&resp, "{\"sessionId\":");
    json_append_escaped(&resp, sid);
    sbuf_append_cstr(&resp, ",\"files\":{");

    int valid_cnt = 0;
    for (int i = 0; i < file_count; i++) {
        const char *key_id = files->u.obj.items[i].key;
        const JVal *fobj = files->u.obj.items[i].val;
        const char *fid = jstr(jobj_get(fobj, "id"));
        if (!fid || !*fid) fid = key_id;
        const char *fname = jstr(jobj_get(fobj, "fileName"));
        const char *sha = jstr(jobj_get(fobj, "sha256"));
        int64_t fsz = jint(jobj_get(fobj, "size"), -1);

        RxFile *rf = &rfiles[i];
        snprintf(rf->id, sizeof(rf->id), "%s", fid);
        ls_sanitize_relpath(fname ? fname : "file", rf->rel_path, sizeof(rf->rel_path));
        if (sha && strlen(sha) == 64) {
            snprintf(rf->sha256_expected, sizeof(rf->sha256_expected), "%s", sha);
        }
        rf->expected_size = fsz;
        rf->accepted = true;
        ls_random_hex(rf->token, 16);

        if (valid_cnt++ > 0) sbuf_append_ch(&resp, ',');
        json_append_escaped(&resp, rf->id);
        sbuf_append_ch(&resp, ':');
        json_append_escaped(&resp, rf->token);
    }
    sbuf_append_cstr(&resp, "}}");

    if (resp.oom) {
        free(rfiles);
        sbuf_free(&resp);
        json_free(doc);
        return http_send_response_ex(c, 500, "Internal Server Error", NULL, NULL, 0, req->keep_alive) && req->keep_alive;
    }

    pthread_mutex_lock(&st->mu);
    RxSession *s = alloc_session(st);
    if (!s) {
        pthread_mutex_unlock(&st->mu);
        free(rfiles);
        sbuf_free(&resp);
        json_free(doc);
        return http_send_response_ex(c, 503, "Service Unavailable", NULL, NULL, 0, req->keep_alive) && req->keep_alive;
    }
    memset(s, 0, sizeof(*s));
    s->active = true;
    snprintf(s->session_id, sizeof(s->session_id), "%s", sid);
    snprintf(s->sender_ip, sizeof(s->sender_ip), "%s", peer_ip);
    snprintf(s->sender_fp, sizeof(s->sender_fp), "%s", peer_fp);
    snprintf(s->sender_alias, sizeof(s->sender_alias), "%s", sender_alias);
    s->updated_at = mono_sec();
    s->file_count = file_count;
    s->files = rfiles;
    pthread_mutex_unlock(&st->mu);

    json_free(doc);
    bool sent_ok = http_send_response_ex(c, 200, "OK", "application/json", resp.data, resp.len, req->keep_alive);
    sbuf_free(&resp);
    return sent_ok && req->keep_alive;
}

static RxFile *find_rx_file(RxSession *s, const char *fid) {
    if (!s || !s->files || !fid) return NULL;
    for (int i = 0; i < s->file_count; i++) {
        if (strcmp(s->files[i].id, fid) == 0) return &s->files[i];
    }
    return NULL;
}

static void abort_upload_slot(DaemonState *st, const char *sid, const char *fid) {
    pthread_mutex_lock(&st->mu);
    RxSession *s = find_session(st, sid);
    if (s) {
        RxFile *rf = find_rx_file(s, fid);
        if (rf) rf->in_progress = false;
        if (s->active_uploads > 0) s->active_uploads--;
        s->updated_at = mono_sec();
        if (s->cancelled && s->active_uploads == 0) {
            free_session(st, s);
        }
    }
    pthread_mutex_unlock(&st->mu);
}

static bool handle_upload(DaemonState *st, Conn *c, HttpReq *req,
                          const char *peer_ip, const char *peer_fp) {
    char sid[128] = "", fid[128] = "", token[128] = "";
    if (!http_query_param(req->query, "sessionId", sid, sizeof(sid)) ||
        !http_query_param(req->query, "fileId", fid, sizeof(fid)) ||
        !http_query_param(req->query, "token", token, sizeof(token))) {
        http_send_response_ex(c, 400, "Bad Request", NULL, NULL, 0, false);
        return false;
    }

    char dest_dir[512];
    char rel_path[512];
    char token_copy[65];
    char sha_expected[65];
    int64_t expected_size = -1;

    pthread_mutex_lock(&st->mu);
    RxSession *s = find_session(st, sid);
    RxFile *rf = (s && !s->cancelled &&
                  strcmp(s->sender_ip, peer_ip) == 0 &&
                  strcmp(s->sender_fp, peer_fp) == 0)
                     ? find_rx_file(s, fid)
                     : NULL;
    if (!rf || !rf->accepted || rf->completed || rf->in_progress ||
        strlen(rf->token) != 32 || strlen(token) != 32 ||
        CRYPTO_memcmp(rf->token, token, 32) != 0) {
        pthread_mutex_unlock(&st->mu);
        http_send_response_ex(c, 403, "Forbidden", NULL, NULL, 0, false);
        return false;
    }
    rf->in_progress = true;
    s->active_uploads++;
    s->updated_at = mono_sec();
    expected_size = rf->expected_size;
    int64_t session_bytes = s->total_bytes;
    snprintf(dest_dir, sizeof(dest_dir), "%s", st->opts.dest_dir);
    snprintf(rel_path, sizeof(rel_path), "%s", rf->rel_path);
    snprintf(token_copy, sizeof(token_copy), "%s", rf->token);
    snprintf(sha_expected, sizeof(sha_expected), "%s", rf->sha256_expected);
    pthread_mutex_unlock(&st->mu);

    if (!req->chunked && req->content_length < 0 && expected_size == 0) {
        req->content_length = 0;
    }

    int64_t max_total = ls_max_upload_bytes();
    int64_t max_bytes = max_total - session_bytes;
    if (max_bytes < 0) max_bytes = 0;
    if (expected_size >= 0 && expected_size < max_bytes) {
        max_bytes = expected_size;
    }
    if ((expected_size >= 0 && expected_size > max_total) ||
        (!req->chunked && req->content_length > max_bytes)) {
        abort_upload_slot(st, sid, fid);
        http_send_response_ex(c, 413, "Payload Too Large", NULL, NULL, 0, false);
        return false;
    }

    mkdir_p_dir(dest_dir, 0700);
    char part_path[1200];
    snprintf(part_path, sizeof(part_path), "%s/.localsend-%s.part", dest_dir, token_copy);
    int fd = open(part_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        abort_upload_slot(st, sid, fid);
        http_send_response_ex(c, 500, "Internal Server Error", NULL, NULL, 0, false);
        return false;
    }

    uint8_t digest[32];
    int64_t written = 0;
    int rc = http_stream_body_to_fd_limit(c, req, fd, max_bytes, sha_expected[0] ? digest : NULL, &written);
    if (rc != 0) {
        close(fd);
        unlink(part_path);
        abort_upload_slot(st, sid, fid);
        if (rc == -2) {
            http_send_response_ex(c, 413, "Payload Too Large", NULL, NULL, 0, false);
        } else {
            http_send_response_ex(c, 500, "Internal Server Error", NULL, NULL, 0, false);
        }
        return false;
    }

    if (sha_expected[0]) {
        char got_hex[65];
        ls_sha256_hex_lower(digest, got_hex);
        if (strcasecmp(got_hex, sha_expected) != 0) {
            close(fd);
            unlink(part_path);
            abort_upload_slot(st, sid, fid);
            return http_send_response_ex(c, 422, "Unprocessable Entity", NULL, NULL, 0, req->keep_alive) &&
                   req->keep_alive;
        }
    }

    (void)posix_fadvise(fd, 0, 0, POSIX_FADV_DONTNEED);
    close(fd);

    pthread_mutex_lock(&st->mu);
    s = find_session(st, sid);
    bool is_cancelled = (!s || s->cancelled);
    if (is_cancelled) {
        if (s) {
            rf = find_rx_file(s, fid);
            if (rf) rf->in_progress = false;
            if (s->active_uploads > 0) s->active_uploads--;
            if (s->active_uploads == 0) free_session(st, s);
        }
        pthread_mutex_unlock(&st->mu);
        unlink(part_path);
        return http_send_response_ex(c, 409, "Conflict", NULL, NULL, 0, req->keep_alive) && req->keep_alive;
    }
    pthread_mutex_unlock(&st->mu);

    char saved_path[1024] = "";
    if (!publish_unique_file(part_path, dest_dir, rel_path, saved_path, sizeof(saved_path))) {
        unlink(part_path);
        abort_upload_slot(st, sid, fid);
        return http_send_response_ex(c, 500, "Internal Server Error", NULL, NULL, 0, req->keep_alive) &&
               req->keep_alive;
    }

    bool done = false;
    bool no_desktop = false;
    int notify_file_count = 0;
    int64_t notify_total_bytes = 0;
    char notify_alias[128] = "";
    char notify_saved_path[1024] = "";
    char notify_rel_path[512] = "";

    pthread_mutex_lock(&st->mu);
    s = find_session(st, sid);
    rf = s ? find_rx_file(s, fid) : NULL;
    if (s && rf) {
        snprintf(rf->saved_path, sizeof(rf->saved_path), "%s", saved_path);
        rf->received_size = written;
        rf->completed = true;
        rf->in_progress = false;
        s->completed_count++;
        s->total_bytes += written;
        if (s->active_uploads > 0) s->active_uploads--;
        s->updated_at = mono_sec();

        done = (!s->cancelled && s->completed_count == s->file_count && s->active_uploads == 0);
        bool cancelled_now = (s->cancelled && s->active_uploads == 0);
        if (done) {
            no_desktop = st->opts.no_desktop;
            notify_file_count = s->file_count;
            notify_total_bytes = s->total_bytes;
            snprintf(notify_alias, sizeof(notify_alias), "%s", s->sender_alias);
            snprintf(notify_saved_path, sizeof(notify_saved_path), "%s", s->files[0].saved_path);
            snprintf(notify_rel_path, sizeof(notify_rel_path), "%s", s->files[0].rel_path);
            free_session(st, s);
        } else if (cancelled_now) {
            free_session(st, s);
        }
    }
    pthread_mutex_unlock(&st->mu);

    bool sent_ok = http_send_response_ex(c, 200, "OK", NULL, NULL, 0, req->keep_alive);

    if (done) {
        if (!no_desktop) {
            char size_str[32];
            ls_format_bytes(notify_total_bytes, size_str, sizeof(size_str));
            char summary[256], body[1024], escaped[1280];
            if (notify_file_count == 1) {
                const char *base = strrchr(notify_saved_path, '/');
                base = base ? base + 1 : notify_rel_path;
                snprintf(summary, sizeof(summary), "File received · %s", notify_alias);
                snprintf(body, sizeof(body), "%.400s (%s)", base, size_str);
            } else {
                snprintf(summary, sizeof(summary), "Received %d files · %s",
                         notify_file_count, notify_alias);
                snprintf(body, sizeof(body), "Saved to %s (%s)", dest_dir, size_str);
            }
            ls_escape_markup(body, escaped, sizeof(escaped));
            ls_spawn_notify("LocalSend", "folder-download-symbolic", summary, escaped);
        }
        daemon_trim_heap();
    }
    return sent_ok && req->keep_alive;
}

static void handle_tcp_client(DaemonState *st, int client_fd, const struct sockaddr_storage *peer_ss) {
    struct timeval tv = { .tv_sec = 30, .tv_usec = 0 };
    setsockopt(client_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(client_fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    int one = 1;
    setsockopt(client_fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

    /* Zero-Trust: plain HTTP disabled; require TLS ClientHello (0x16) */
    uint8_t first = 0;
    if (recv(client_fd, &first, 1, MSG_PEEK) <= 0 || first != 0x16) {
        close(client_fd);
        return;
    }

    Conn conn = { .fd = client_fd, .ssl = SSL_new(st->crypto.server_ctx) };
    if (!conn.ssl) {
        close(client_fd);
        return;
    }
    SSL_set_fd(conn.ssl, client_fd);
    if (SSL_accept(conn.ssl) != 1) {
        SSL_free(conn.ssl);
        close(client_fd);
        return;
    }

    /* Verify peer presented a valid self-signed client certificate */
    char peer_fp[65];
    if (!ls_peer_cert_fingerprint(conn.ssl, peer_fp)) {
        SSL_shutdown(conn.ssl);
        SSL_free(conn.ssl);
        close(client_fd);
        return;
    }

    pthread_mutex_lock(&st->mu);
    bool trusted = ls_is_trusted_fp(&st->crypto, peer_fp);
    int64_t now = mono_sec();
    bool pairing = (now < st->pair_until);
    bool guest = (now < st->guest_until);
    pthread_mutex_unlock(&st->mu);

    if (!trusted && !pairing && !guest) {
        /* Drop untrusted peers immediately before reading HTTP or leaking /info */
        SSL_shutdown(conn.ssl);
        SSL_free(conn.ssl);
        close(client_fd);
        return;
    }

    char peer_ip[64];
    ls_normalize_ip(peer_ss, peer_ip, sizeof(peer_ip));

    for (int req_idx = 0; req_idx < 256 && !g_stop; req_idx++) {
        if (req_idx > 0 && SSL_pending(conn.ssl) == 0) {
            struct pollfd pfd = { .fd = client_fd, .events = POLLIN };
            int pr = poll(&pfd, 1, 5000);
            if (pr <= 0 || !(pfd.revents & POLLIN)) break;
        }

        HttpReq req;
        if (!http_read_request(&conn, &req)) break;

        bool keep = false;
        if (strcmp(req.method, "GET") == 0 &&
            (strcmp(req.path, "/api/localsend/v2/info") == 0 ||
             strcmp(req.path, "/api/localsend/v1/info") == 0)) {
            SBuf sb;
            sbuf_init(&sb, 256);
            pthread_mutex_lock(&st->mu);
            build_self_info_json(st, &sb, false, -1);
            pthread_mutex_unlock(&st->mu);
            keep = http_send_response_ex(&conn, 200, "OK", "application/json",
                                         sb.data, sb.len, req.keep_alive) && req.keep_alive;
            sbuf_free(&sb);
        } else if (strcmp(req.method, "POST") == 0 &&
                   (strcmp(req.path, "/api/localsend/v2/register") == 0 ||
                    strcmp(req.path, "/api/localsend/v1/register") == 0)) {
            char *body = NULL;
            size_t blen = 0;
            if (http_read_body_mem(&conn, &req, &body, &blen, 65536)) {
                JDoc *doc = json_parse(body, blen);
                free(body);
                char paired_label[128] = "";
                bool no_desktop = false;
                SBuf sb;
                sbuf_init(&sb, 256);

                pthread_mutex_lock(&st->mu);
                if (doc && doc->root && doc->root->type == J_OBJECT) {
                    maybe_pair_device(st, doc->root, peer_fp, paired_label, sizeof(paired_label));
                    if (ls_is_trusted_fp(&st->crypto, peer_fp)) {
                        upsert_peer(st, doc->root, peer_ip, peer_fp, true);
                    }
                }
                no_desktop = st->opts.no_desktop;
                build_self_info_json(st, &sb, false, -1);
                pthread_mutex_unlock(&st->mu);

                json_free(doc);
                notify_paired_device(no_desktop, paired_label);
                keep = http_send_response_ex(&conn, 200, "OK", "application/json",
                                             sb.data, sb.len, req.keep_alive) && req.keep_alive;
                sbuf_free(&sb);
            } else {
                http_send_response_ex(&conn, 400, "Bad Request", NULL, NULL, 0, false);
                keep = false;
            }
        } else if (strcmp(req.method, "POST") == 0 &&
                   strcmp(req.path, "/api/localsend/v2/prepare-upload") == 0) {
            keep = handle_prepare_upload(st, &conn, &req, peer_ip, peer_fp);
        } else if (strcmp(req.method, "POST") == 0 &&
                   strcmp(req.path, "/api/localsend/v2/upload") == 0) {
            keep = handle_upload(st, &conn, &req, peer_ip, peer_fp);
        } else if (strcmp(req.method, "POST") == 0 &&
                   strcmp(req.path, "/api/localsend/v2/cancel") == 0) {
            char sid[128] = "";
            if (http_query_param(req.query, "sessionId", sid, sizeof(sid))) {
                pthread_mutex_lock(&st->mu);
                RxSession *s = find_session(st, sid);
                if (s && strcmp(s->sender_ip, peer_ip) == 0 && strcmp(s->sender_fp, peer_fp) == 0) {
                    if (s->active_uploads > 0) {
                        s->cancelled = true;
                    } else {
                        free_session(st, s);
                    }
                }
                pthread_mutex_unlock(&st->mu);
            }
            keep = http_send_response_ex(&conn, 200, "OK", NULL, NULL, 0, req.keep_alive) && req.keep_alive;
            daemon_trim_heap();
        } else {
            http_send_response_ex(&conn, 404, "Not Found", NULL, NULL, 0, false);
            keep = false;
        }

        if (!keep) break;
    }

    SSL_shutdown(conn.ssl);
    SSL_free(conn.ssl);
    close(client_fd);
}

typedef struct {
    DaemonState *st;
    LsCrypto crypto_snap;
    char ip[64];
    uint16_t port;
    bool pairing;
    bool guest;
} RegTask;

static void remove_reg_inflight(DaemonState *st, const char *ip) {
    for (int i = 0; i < st->reg_inflight_count; i++) {
        if (strcmp(st->reg_inflight[i], ip) == 0) {
            if (i + 1 < st->reg_inflight_count) {
                memmove(st->reg_inflight[i], st->reg_inflight[i + 1],
                        (size_t)(st->reg_inflight_count - i - 1) * sizeof(st->reg_inflight[0]));
            }
            st->reg_inflight_count--;
            break;
        }
    }
}

static void *register_worker_main(void *arg) {
    RegTask *task = (RegTask *)arg;
    DaemonState *st = task->st;

    SSL_CTX *cctx = ls_make_client_ctx(&task->crypto_snap);
    if (cctx) {
        SBuf sb;
        sbuf_init(&sb, 256);
        pthread_mutex_lock(&st->mu);
        build_self_info_json(st, &sb, true, -1);
        pthread_mutex_unlock(&st->mu);

        if (!sb.oom) {
            HttpClientResp resp;
            bool require_trusted = !(task->pairing || task->guest);
            bool ok = http_client_json(&task->crypto_snap, cctx, require_trusted, task->ip, task->port,
                                       "POST", "/api/localsend/v2/register", sb.data, 2000, &resp);
            if (!ok && !g_stop) {
                usleep(250000);
                if (!g_stop) {
                    ok = http_client_json(&task->crypto_snap, cctx, require_trusted, task->ip, task->port,
                                          "POST", "/api/localsend/v2/register", sb.data, 2000, &resp);
                }
            }
            if (ok) {
                if (task->pairing && resp.body && ls_is_valid_hex64(resp.peer_fp)) {
                    JDoc *rdoc = json_parse(resp.body, resp.body_len);
                    if (rdoc && rdoc->root) {
                        char paired_label[128] = "";
                        bool no_desktop = false;
                        pthread_mutex_lock(&st->mu);
                        maybe_pair_device(st, rdoc->root, resp.peer_fp, paired_label, sizeof(paired_label));
                        upsert_peer(st, rdoc->root, task->ip, resp.peer_fp, true);
                        no_desktop = st->opts.no_desktop;
                        pthread_mutex_unlock(&st->mu);
                        notify_paired_device(no_desktop, paired_label);
                    }
                    json_free(rdoc);
                }
                http_client_resp_free(&resp);
            }
        }
        sbuf_free(&sb);
        SSL_CTX_free(cctx);
        daemon_trim_heap();
    }

    pthread_mutex_lock(&st->mu);
    remove_reg_inflight(st, task->ip);
    st->active_workers--;
    pthread_cond_broadcast(&st->workers_cv);
    pthread_mutex_unlock(&st->mu);
    free(task);
    return NULL;
}

static void handle_udp_mcast(DaemonState *st) {
    char buf[4096];
    struct sockaddr_in src;
    socklen_t slen = sizeof(src);
    ssize_t n = recvfrom(st->udp_fd, buf, sizeof(buf) - 1, 0, (struct sockaddr *)&src, &slen);
    if (n <= 0) return;
    buf[n] = '\0';

    char ip[64];
    inet_ntop(AF_INET, &src.sin_addr, ip, sizeof(ip));

    JDoc *doc = json_parse(buf, (size_t)n);
    if (!doc || !doc->root || doc->root->type != J_OBJECT) {
        json_free(doc);
        return;
    }

    const char *fp = jstr(jobj_get(doc->root, "fingerprint"));
    if (!fp || strcmp(fp, st->crypto.fingerprint) == 0) {
        json_free(doc);
        return;
    }

    pthread_mutex_lock(&st->mu);
    bool trusted = ls_is_trusted_fp(&st->crypto, fp);
    int64_t now = mono_sec();
    bool pairing = (now < st->pair_until);
    bool guest = (now < st->guest_until);
    if (!trusted && !pairing && !guest) {
        /* Stealth mode: ignore any untrusted UDP multicast completely */
        pthread_mutex_unlock(&st->mu);
        json_free(doc);
        return;
    }

    bool announce = jbool(jobj_get(doc->root, "announce"), false);
    uint16_t pport = (uint16_t)jint(jobj_get(doc->root, "port"), LS_DEFAULT_PORT);

    if (trusted) upsert_peer(st, doc->root, ip, fp, true);
    LsCrypto crypto_snap = st->crypto;
    pthread_mutex_unlock(&st->mu);
    json_free(doc);

    /* Never broadcast UDP multicast back; connect only via unicast mTLS HTTPS in a worker */
    if (announce && pport > 0) {
        pthread_mutex_lock(&st->mu);
        bool inflight = false;
        for (int i = 0; i < st->reg_inflight_count; i++) {
            if (strcmp(st->reg_inflight[i], ip) == 0) {
                inflight = true;
                break;
            }
        }
        bool can_spawn = !inflight &&
                         st->active_workers < LS_MAX_WORKERS &&
                         st->reg_inflight_count < LS_MAX_WORKERS;
        RegTask *task = can_spawn ? calloc(1, sizeof(*task)) : NULL;
        if (task) {
            snprintf(st->reg_inflight[st->reg_inflight_count++], sizeof(st->reg_inflight[0]), "%s", ip);
            st->active_workers++;
        }
        pthread_mutex_unlock(&st->mu);

        if (task) {
            task->st = st;
            task->crypto_snap = crypto_snap;
            snprintf(task->ip, sizeof(task->ip), "%s", ip);
            task->port = pport;
            task->pairing = pairing;
            task->guest = guest;

            pthread_t tid;
            pthread_attr_t attr;
            bool spawned = false;
            if (pthread_attr_init(&attr) == 0) {
                pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
                pthread_attr_setstacksize(&attr, 512 * 1024);
                if (pthread_create(&tid, &attr, register_worker_main, task) == 0) {
                    spawned = true;
                }
                pthread_attr_destroy(&attr);
            }
            if (!spawned) {
                pthread_mutex_lock(&st->mu);
                remove_reg_inflight(st, ip);
                st->active_workers--;
                pthread_cond_broadcast(&st->workers_cv);
                pthread_mutex_unlock(&st->mu);
                free(task);
            }
        }
    }
}

static void handle_unix_client(DaemonState *st, int cfd) {
    struct timeval tv = { .tv_sec = 2, .tv_usec = 0 };
    setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    char cmd[64];
    ssize_t n = read(cfd, cmd, sizeof(cmd) - 1);
    if (n <= 0) {
        close(cfd);
        return;
    }
    cmd[n] = '\0';
    while (n > 0 && (cmd[n - 1] == '\n' || cmd[n - 1] == '\r')) cmd[--n] = '\0';

    SBuf out;
    sbuf_init(&out, 512);
    bool do_mcast = false;

    pthread_mutex_lock(&st->mu);
    if (strcmp(cmd, "PAIR") == 0) {
        st->pair_until = mono_sec() + 180;
        do_mcast = true;
        sbuf_append_cstr(&out, "OK\n");
    } else if (strncmp(cmd, "GUEST", 5) == 0) {
        if (cmd[5] == ' ') {
            long sec = strtol(cmd + 6, NULL, 10);
            if (sec <= 0) {
                st->guest_until = 0;
                sbuf_append_cstr(&out, "OFF\n");
            } else {
                if (sec > 900) sec = 900;
                st->guest_until = mono_sec() + sec;
                do_mcast = true;
                sbuf_appendf(&out, "ON %ld\n", sec);
            }
        } else {
            if (mono_sec() < st->guest_until) {
                st->guest_until = 0;
                sbuf_append_cstr(&out, "OFF\n");
            } else {
                st->guest_until = mono_sec() + 180;
                do_mcast = true;
                sbuf_append_cstr(&out, "ON 180\n");
            }
        }
    } else if (strcmp(cmd, "RELOAD") == 0) {
        st->crypto.trusted_mtime = 0;
        st->crypto.trusted_mtime_nsec = 0;
        st->crypto.trusted_ino = 0;
        ls_trust_reload(&st->crypto);
        sbuf_append_cstr(&out, "OK\n");
    } else if (strcmp(cmd, "ANNOUNCE") == 0) {
        if (mono_sec() < st->pair_until) do_mcast = true;
        sbuf_append_cstr(&out, "OK\n");
    } else if (strcmp(cmd, "PEERS") == 0) {
        int64_t now = mono_sec();
        sbuf_append_ch(&out, '[');
        int printed = 0;
        for (int i = 0; i < st->peer_count; i++) {
            const PeerInfo *p = &st->peers[i];
            if (now - p->last_seen > 600) continue;
            if (!ls_is_trusted_fp(&st->crypto, p->fingerprint)) continue;
            if (printed++ > 0) sbuf_append_ch(&out, ',');
            sbuf_append_cstr(&out, "{\"alias\":");
            json_append_escaped(&out, p->alias);
            sbuf_append_cstr(&out, ",\"ip\":");
            json_append_escaped(&out, p->ip);
            sbuf_appendf(&out, ",\"port\":%u,\"protocol\":\"https\",\"deviceType\":", (unsigned)p->port);
            json_append_escaped(&out, p->device_type);
            sbuf_append_cstr(&out, ",\"deviceModel\":");
            json_append_escaped(&out, p->device_model);
            sbuf_append_cstr(&out, ",\"fingerprint\":");
            json_append_escaped(&out, p->fingerprint);
            sbuf_appendf(&out, ",\"age\":%lld}", (long long)(now - p->last_seen));
        }
        sbuf_append_cstr(&out, "]\n");
    } else if (strcmp(cmd, "STATUS") == 0) {
        ls_trust_reload(&st->crypto);
        sbuf_appendf(&out, "{\"pid\":%ld,\"alias\":", (long)getpid());
        json_append_escaped(&out, st->opts.alias);
        sbuf_appendf(&out, ",\"port\":%u,\"dir\":", (unsigned)st->opts.port);
        json_append_escaped(&out, st->opts.dest_dir);
        sbuf_append_cstr(&out, ",\"fingerprint\":");
        json_append_escaped(&out, st->crypto.fingerprint);
        sbuf_appendf(&out, ",\"peers\":%d,\"trusted\":%d,\"mcast_ifaces\":%d,\"pairing\":%s,\"guest\":%s}\n",
                     st->peer_count, st->crypto.trusted_count, st->mcast_joined_count,
                     (mono_sec() < st->pair_until) ? "true" : "false",
                     (mono_sec() < st->guest_until) ? "true" : "false");
    } else {
        sbuf_append_cstr(&out, "ERR\n");
    }
    pthread_mutex_unlock(&st->mu);

    if (do_mcast) send_mcast_announce(st, true);

    Conn c = { .fd = cfd, .ssl = NULL };
    conn_write_all(&c, out.data, out.len);
    sbuf_free(&out);
    close(cfd);
}

typedef struct {
    DaemonState *st;
    int client_fd;
    struct sockaddr_storage peer_ss;
} TcpTask;

static void *tcp_worker_main(void *arg) {
    TcpTask *task = (TcpTask *)arg;
    DaemonState *st = task->st;
    int cfd = task->client_fd;
    struct sockaddr_storage ss = task->peer_ss;
    free(task);

    handle_tcp_client(st, cfd, &ss);

    pthread_mutex_lock(&st->mu);
    st->active_workers--;
    pthread_cond_broadcast(&st->workers_cv);
    pthread_mutex_unlock(&st->mu);
    return NULL;
}

int ls_daemon_run(const DaemonOpts *opts) {
    umask(0077);
    struct sigaction sa_ign = { .sa_handler = SIG_IGN };
    sigaction(SIGPIPE, &sa_ign, NULL);

    struct sigaction sa_chld = { .sa_handler = SIG_DFL, .sa_flags = SA_NOCLDWAIT | SA_RESTART };
    sigaction(SIGCHLD, &sa_chld, NULL);

    struct sigaction sa_stop = { .sa_handler = on_signal };
    sigaction(SIGINT, &sa_stop, NULL);
    sigaction(SIGTERM, &sa_stop, NULL);

    DaemonState st;
    memset(&st, 0, sizeof(st));
    pthread_mutex_init(&st.mu, NULL);
    pthread_cond_init(&st.workers_cv, NULL);
    st.opts = *opts;
    if (!st.opts.port) st.opts.port = LS_DEFAULT_PORT;
    if (!st.opts.dest_dir[0]) ls_default_downloads_dir(st.opts.dest_dir, sizeof(st.opts.dest_dir));
    if (!st.opts.sock_path[0]) ls_default_sock_path(st.opts.sock_path, sizeof(st.opts.sock_path));
    if (!st.opts.alias[0]) ls_default_alias(st.opts.alias, sizeof(st.opts.alias));

    /* Only allocate server_ctx at rest to keep idle heap minimal */
    if (!ls_crypto_init(&st.crypto, true, false)) {
        fprintf(stderr, "localsend-lite: failed to initialize TLS certificate\n");
        pthread_cond_destroy(&st.workers_cv);
        pthread_mutex_destroy(&st.mu);
        return 1;
    }

    mkdir_p_dir(st.opts.dest_dir, 0700);
    char def_dl[512];
    ls_default_downloads_dir(def_dl, sizeof(def_dl));
    if (strcmp(st.opts.dest_dir, def_dl) == 0) {
        chmod(st.opts.dest_dir, 0700);
    }

    st.tcp_fd = ls_tcp_listen(st.opts.port, st.opts.loopback_only);
    if (st.tcp_fd < 0) {
        fprintf(stderr, "localsend-lite: failed to bind TCP port %u (%s)\n",
                (unsigned)st.opts.port, strerror(errno));
        ls_crypto_free(&st.crypto);
        pthread_cond_destroy(&st.workers_cv);
        pthread_mutex_destroy(&st.mu);
        return 1;
    }

    st.udp_fd = ls_udp_open(st.opts.port, st.opts.loopback_only);
    if (st.udp_fd < 0) {
        fprintf(stderr, "localsend-lite: failed to bind UDP port %u (%s)\n",
                (unsigned)st.opts.port, strerror(errno));
        close(st.tcp_fd);
        ls_crypto_free(&st.crypto);
        pthread_cond_destroy(&st.workers_cv);
        pthread_mutex_destroy(&st.mu);
        return 1;
    }

    st.unix_fd = ls_unix_listen(st.opts.sock_path);
    if (st.unix_fd < 0) {
        fprintf(stderr, "localsend-lite: failed to create %s (%s)\n",
                st.opts.sock_path, strerror(errno));
        close(st.udp_fd);
        close(st.tcp_fd);
        ls_crypto_free(&st.crypto);
        pthread_cond_destroy(&st.workers_cv);
        pthread_mutex_destroy(&st.mu);
        return 1;
    }

    /* Stealth mode: do NOT broadcast multicast announce on startup */
    ls_udp_sync_mcast(st.udp_fd, st.opts.loopback_only, st.mcast_joined, &st.mcast_joined_count, 16, false);
    int nl_fd = st.opts.loopback_only ? -1 : ls_netlink_open();
    daemon_trim_heap();

    struct pollfd pfds[4] = {
        { .fd = st.tcp_fd, .events = POLLIN },
        { .fd = st.udp_fd, .events = POLLIN },
        { .fd = st.unix_fd, .events = POLLIN },
        { .fd = nl_fd, .events = POLLIN },
    };
    nfds_t nfds = (nl_fd >= 0) ? 4 : 3;

    while (!g_stop) {
        int poll_ms = (!st.opts.loopback_only && st.mcast_joined_count == 0) ? 2000 : 15000;
        int pr = poll(pfds, nfds, poll_ms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pr == 0) {
            pthread_mutex_lock(&st.mu);
            prune_expired_sessions(&st);
            if (!st.opts.loopback_only) {
                ls_udp_sync_mcast(st.udp_fd, false, st.mcast_joined, &st.mcast_joined_count, 16, false);
            }
            pthread_mutex_unlock(&st.mu);
            continue;
        }
        if (pfds[0].revents & POLLIN) {
            struct sockaddr_storage ss;
            socklen_t slen = sizeof(ss);
            int cfd = accept4(st.tcp_fd, (struct sockaddr *)&ss, &slen, SOCK_CLOEXEC);
            if (cfd >= 0) {
                pthread_mutex_lock(&st.mu);
                bool can_spawn = (st.active_workers < LS_MAX_WORKERS);
                if (can_spawn) st.active_workers++;
                pthread_mutex_unlock(&st.mu);

                TcpTask *task = can_spawn ? malloc(sizeof(*task)) : NULL;
                pthread_t tid;
                pthread_attr_t attr;
                bool spawned = false;
                if (task && pthread_attr_init(&attr) == 0) {
                    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
                    pthread_attr_setstacksize(&attr, 512 * 1024);
                    task->st = &st;
                    task->client_fd = cfd;
                    task->peer_ss = ss;
                    if (pthread_create(&tid, &attr, tcp_worker_main, task) == 0) {
                        spawned = true;
                    }
                    pthread_attr_destroy(&attr);
                }
                if (!spawned) {
                    free(task);
                    if (can_spawn) {
                        pthread_mutex_lock(&st.mu);
                        st.active_workers--;
                        pthread_cond_broadcast(&st.workers_cv);
                        pthread_mutex_unlock(&st.mu);
                    }
                    close(cfd);
                }
            }
        }
        if (pfds[1].revents & POLLIN) {
            handle_udp_mcast(&st);
        }
        if (pfds[2].revents & POLLIN) {
            int cfd = accept4(st.unix_fd, NULL, NULL, SOCK_CLOEXEC);
            if (cfd >= 0) {
                struct ucred cred;
                socklen_t clen = sizeof(cred);
                if (getsockopt(cfd, SOL_SOCKET, SO_PEERCRED, &cred, &clen) != 0 ||
                    cred.uid != getuid()) {
                    close(cfd);
                } else {
                    handle_unix_client(&st, cfd);
                }
            }
        }
        if (nl_fd >= 0 && (pfds[3].revents & (POLLIN | POLLERR))) {
            char nlbuf[4096];
            while (recv(nl_fd, nlbuf, sizeof(nlbuf), MSG_DONTWAIT) > 0) {}
            pthread_mutex_lock(&st.mu);
            ls_udp_sync_mcast(st.udp_fd, false, st.mcast_joined, &st.mcast_joined_count, 16, true);
            pthread_mutex_unlock(&st.mu);
        }
    }

    struct timespec wait_dl;
    clock_gettime(CLOCK_REALTIME, &wait_dl);
    wait_dl.tv_sec += 3;
    pthread_mutex_lock(&st.mu);
    while (st.active_workers > 0) {
        if (pthread_cond_timedwait(&st.workers_cv, &st.mu, &wait_dl) == ETIMEDOUT) break;
    }
    for (int i = 0; i < LS_MAX_SESSIONS; i++) {
        if (st.sessions[i].active && st.sessions[i].active_uploads == 0) {
            free_session(&st, &st.sessions[i]);
        }
    }
    pthread_mutex_unlock(&st.mu);

    unlink(st.opts.sock_path);
    if (nl_fd >= 0) close(nl_fd);
    close(st.unix_fd);
    close(st.udp_fd);
    close(st.tcp_fd);
    pthread_cond_destroy(&st.workers_cv);
    pthread_mutex_destroy(&st.mu);
    ls_crypto_free(&st.crypto);
    return 0;
}
