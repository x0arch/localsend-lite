#include "localsend.h"

#include <ctype.h>
#include <openssl/crypto.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LS_MAX_WORKERS 32

static int64_t ls_max_upload_bytes(void) {
    char env[64];
    if (ls_getenv_utf8("LS_MAX_UPLOAD_BYTES", env, sizeof(env))) {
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
    ls_sock_t tcp_sock;
    ls_sock_t udp_sock;
    LsIpcServer *ipc_srv;
    int64_t pair_until;
    int64_t guest_until;
    int64_t last_announce_ms;
    PeerInfo peers[LS_MAX_PEERS];
    int peer_count;
    LanIface mcast_joined[16];
    int mcast_joined_count;
    char reg_inflight[LS_MAX_WORKERS][64];
    int reg_inflight_count;
    RxSession sessions[LS_MAX_SESSIONS];
    ls_mutex_t mu;
    ls_cond_t workers_cv;
    int active_workers;
} DaemonState;

static volatile int g_stop = 0;

static const char *path_basename(const char *p) {
    if (!p) return "";
    const char *s1 = strrchr(p, '/');
    const char *s2 = strrchr(p, '\\');
    const char *s = (s1 && s2) ? (s1 > s2 ? s1 : s2) : (s1 ? s1 : s2);
    return (s && s[1]) ? s + 1 : p;
}

/* ---- Shared desktop/path utilities ---- */

const char *ls_default_alias(char *buf, size_t sz) {
    if (!buf || sz == 0) return buf;
    char env_alias[128] = "";
    char file_alias[128] = "";
    char host_buf[128] = "";
    const char *src = NULL;

    if (ls_getenv_utf8("LOCALSEND_ALIAS", env_alias, sizeof(env_alias))) {
        src = env_alias;
    } else {
        char cfg[512];
        if (ls_get_config_dir(cfg, sizeof(cfg))) {
            char apath[560];
            snprintf(apath, sizeof(apath), "%s" LS_PATH_SEP "alias", cfg);
            char *raw = NULL;
            size_t rlen = 0;
            if (ls_read_file_small(apath, &raw, &rlen, 256)) {
                raw[strcspn(raw, "\r\n")] = '\0';
                snprintf(file_alias, sizeof(file_alias), "%s", raw);
                free(raw);
                if (file_alias[0]) src = file_alias;
            }
        }
        if (!src) {
            ls_platform_hostname(host_buf, sizeof(host_buf));
            src = host_buf;
        }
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
    if (j == 0) snprintf(buf, sz, "localsend");
    return buf;
}

const char *ls_default_sock_path(char *buf, size_t sz) {
    return ls_platform_sock_path(buf, sz);
}

const char *ls_default_downloads_dir(char *buf, size_t sz) {
    return ls_platform_downloads_dir(buf, sz);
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

static bool is_win_reserved_stem(const char *seg) {
    char stem[16];
    size_t n = 0;
    while (seg[n] && seg[n] != '.' && n + 1 < sizeof(stem)) {
        stem[n] = (char)toupper((unsigned char)seg[n]);
        n++;
    }
    if (seg[n] && seg[n] != '.') return false;
    stem[n] = '\0';
    if (strcmp(stem, "CON") == 0 || strcmp(stem, "PRN") == 0 ||
        strcmp(stem, "AUX") == 0 || strcmp(stem, "NUL") == 0) {
        return true;
    }
    if ((strncmp(stem, "COM", 3) == 0 || strncmp(stem, "LPT", 3) == 0) &&
        stem[3] >= '1' && stem[3] <= '9' && stem[4] == '\0') {
        return true;
    }
    return false;
}

bool ls_sanitize_relpath(const char *raw, char *out, size_t out_sz) {
    if (!raw || !*raw || out_sz < 8) return false;
    char tmp[512];
    size_t tlen = 0;
    for (size_t i = 0; raw[i] && tlen + 1 < sizeof(tmp); i++) {
        unsigned char c = (unsigned char)raw[i];
        if (c < 0x20 || c == 0x7F) continue;
        if (c == '\\') {
            tmp[tlen++] = '/';
        } else if (c == '<' || c == '>' || c == ':' || c == '"' ||
                   c == '|' || c == '?' || c == '*') {
            tmp[tlen++] = '_';
        } else {
            tmp[tlen++] = (char)c;
        }
    }
    tmp[tlen] = '\0';

    size_t olen = 0;
    char *save = NULL;
    for (char *seg = ls_strtok_r(tmp, "/", &save); seg; seg = ls_strtok_r(NULL, "/", &save)) {
        if (strcmp(seg, ".") == 0 || strcmp(seg, "..") == 0 || seg[0] == '\0') continue;
        size_t slen = strlen(seg);
        while (slen > 0 && (seg[slen - 1] == ' ' || seg[slen - 1] == '.')) {
            seg[--slen] = '\0';
        }
        if (slen == 0) continue;

        bool need_prefix = is_win_reserved_stem(seg);
        size_t extra = need_prefix ? 1 : 0;
        if (olen + slen + extra + 2 >= out_sz) break;
        if (olen > 0) out[olen++] = '/';
        if (need_prefix) out[olen++] = '_';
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

/* ---- Peer table & persistence ---- */

static void save_last_peer(const DaemonState *st, const PeerInfo *p) {
    char *old_raw = NULL;
    size_t old_len = 0;
    if (ls_read_file_small(st->crypto.last_peer_path, &old_raw, &old_len, 4096)) {
        JDoc *doc = json_parse(old_raw, old_len);
        free(old_raw);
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

    if (!sb.oom) {
        ls_write_atomic_file(st->crypto.last_peer_path, sb.data, sb.len, true);
    }
    sbuf_free(&sb);
}

static void upsert_peer(DaemonState *st, const JVal *obj, const char *ip,
                        const char *verified_fp, uint16_t default_port, bool persist) {
    if (!obj || obj->type != J_OBJECT || !ip || !*ip) return;
    const char *fp = (verified_fp && *verified_fp) ? verified_fp : jstr(jobj_get(obj, "fingerprint"));
    if (!fp || strcmp(fp, st->crypto.fingerprint) == 0) return;

    const char *alias = jstr(jobj_get(obj, "alias"));
    if (!alias || !*alias) alias = ip;
    int64_t json_port = jint(jobj_get(obj, "port"), 0);
    const char *model = jstr(jobj_get(obj, "deviceModel"));
    const char *dtype = jstr(jobj_get(obj, "deviceType"));

    uint16_t match_port = (json_port > 0 && json_port <= 65535)
        ? (uint16_t)json_port
        : (default_port > 0 ? default_port : LS_DEFAULT_PORT);

    int idx = -1;
    for (int i = 0; i < st->peer_count; i++) {
        if ((fp && *fp && strcmp(st->peers[i].fingerprint, fp) == 0) ||
            (strcmp(st->peers[i].ip, ip) == 0 && st->peers[i].port == match_port)) {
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

    uint16_t prev_port = st->peers[idx].port;
    uint16_t port = (json_port > 0 && json_port <= 65535)
        ? (uint16_t)json_port
        : (default_port > 0 ? default_port : (prev_port > 0 ? prev_port : LS_DEFAULT_PORT));

    PeerInfo *p = &st->peers[idx];
    memset(p, 0, sizeof(*p));
    snprintf(p->alias, sizeof(p->alias), "%s", alias);
    snprintf(p->ip, sizeof(p->ip), "%s", ip);
    p->port = port;
    p->https = true;
    snprintf(p->device_model, sizeof(p->device_model), "%s", model ? model : "");
    snprintf(p->device_type, sizeof(p->device_type), "%s", dtype ? dtype : "");
    snprintf(p->fingerprint, sizeof(p->fingerprint), "%s", fp);
    p->last_seen = ls_mono_sec();

    if (persist && (!*p->device_type || strcmp(p->device_type, "mobile") == 0 || strcmp(p->device_type, "desktop") != 0)) {
        save_last_peer(st, p);
    }
}

static void record_daemon_history(DaemonState *st, const char *kind, bool ok,
                                  const char *peer_alias, const char *peer_ip, const char *peer_fp,
                                  int count, int64_t bytes, const char *item, const char *err) {
    LsHistoryEntry he;
    memset(&he, 0, sizeof(he));
    he.ts = ls_wall_sec();
    snprintf(he.dir, sizeof(he.dir), "in");
    snprintf(he.kind, sizeof(he.kind), "%s", kind ? kind : "file");
    he.ok = ok;
    snprintf(he.peer, sizeof(he.peer), "%s", (peer_alias && *peer_alias) ? peer_alias : (peer_ip ? peer_ip : "-"));
    snprintf(he.ip, sizeof(he.ip), "%s", peer_ip ? peer_ip : "");
    snprintf(he.fp, sizeof(he.fp), "%s", peer_fp ? peer_fp : "");
    he.count = count > 0 ? count : 1;
    he.bytes = bytes >= 0 ? bytes : 0;
    snprintf(he.item, sizeof(he.item), "%s", item ? item : "file");
    if (err && *err) snprintf(he.err, sizeof(he.err), "%s", err);

    ls_mutex_lock(&st->mu);
    ls_history_append(&st->crypto, &he);
    ls_mutex_unlock(&st->mu);
}

/* ---- LocalSend JSON payloads ---- */

static void build_self_info_json(const DaemonState *st, SBuf *sb, bool with_port_proto, int announce_val) {
    char model[64];
    ls_platform_device_model(model, sizeof(model));
    sbuf_append_cstr(sb, "{\"alias\":");
    json_append_escaped(sb, st->opts.alias);
    sbuf_append_cstr(sb, ",\"version\":");
    json_append_escaped(sb, LS_PROTO_VERSION);
    sbuf_append_cstr(sb, ",\"deviceModel\":");
    json_append_escaped(sb, model);
    sbuf_append_cstr(sb, ",\"deviceType\":\"desktop\",\"fingerprint\":");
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
        ls_udp_send_mcast(st->udp_sock, st->opts.port, sb.data, sb.len, st->opts.loopback_only);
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
                snprintf(part, sizeof(part), "%s" LS_PATH_SEP ".localsend-%s.part", st->opts.dest_dir, s->files[i].token);
                ls_unlink_file(part);
            }
        }
        free(s->files);
        s->files = NULL;
    }
    memset(s, 0, sizeof(*s));
}

static void prune_expired_sessions(DaemonState *st) {
    int64_t now = ls_mono_sec();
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

static void maybe_pair_device(DaemonState *st, const JVal *info, const char *peer_fp,
                              char *paired_label, size_t label_sz) {
    if (paired_label && label_sz > 0) paired_label[0] = '\0';
    if (ls_mono_sec() >= st->pair_until) return;
    if (ls_is_trusted_fp(&st->crypto, peer_fp)) {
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
    ls_notify_simple("LocalSend", "security-high-symbolic",
                     LS_TR("Привязано устройство", "Device paired"), paired_label);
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

    ls_mutex_lock(&st->mu);
    maybe_pair_device(st, info, peer_fp, paired_label, sizeof(paired_label));
    peer_trusted = ls_is_trusted_fp(&st->crypto, peer_fp);
    if (info && info->type == J_OBJECT && peer_trusted) upsert_peer(st, info, peer_ip, peer_fp, 0, true);
    snprintf(dest_dir, sizeof(dest_dir), "%s", st->opts.dest_dir);
    no_desktop = st->opts.no_desktop;
    ls_mutex_unlock(&st->mu);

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
                ls_mkdir_p(dest_dir, false);
                snprintf(part_path, sizeof(part_path), "%s" LS_PATH_SEP ".localsend-%s.part", dest_dir, tok);
                ls_file_t f = ls_create_part_file(part_path);
                bool saved = false;
                if (ls_file_valid(f)) {
                    saved = ls_file_write_all(f, preview, plen) && ls_file_sync_and_close(f, false);
                    if (saved) {
                        saved = ls_publish_unique_file(part_path, dest_dir, "message.txt",
                                                       final_path, sizeof(final_path));
                    }
                    if (!saved) ls_unlink_file(part_path);
                }
                record_daemon_history(st, "text", saved, sender_alias, peer_ip, peer_fp,
                                      1, (int64_t)plen,
                                      saved ? path_basename(final_path) : "message.txt",
                                      saved ? "" : "write failed");
                if (!saved) {
                    json_free(doc);
                    return http_send_response_ex(c, 500, "Internal Server Error", NULL, NULL, 0,
                                                 req->keep_alive) && req->keep_alive;
                }
                if (!no_desktop) {
                    char summary[256], sz_str[32];
                    ls_format_bytes((int64_t)plen, sz_str, sizeof(sz_str));
                    snprintf(summary, sizeof(summary), "%s · %s",
                             peer_trusted
                                 ? LS_TR("Большой текст сохранён", "Large text saved")
                                 : LS_TR("Текст от гостя сохранён", "Guest text saved"),
                             sender_alias);
                    ls_notify_received(summary, sz_str, dest_dir, final_path);
                }
            } else {
                record_daemon_history(st, "text", true, sender_alias, peer_ip, peer_fp,
                                      1, (int64_t)plen, "[text]", "");
                if (!no_desktop) {
                    char *clean = malloc(plen + 1);
                    if (clean) {
                        size_t clen = ls_sanitize_clipboard_text(preview, plen, clean);
                        ls_clipboard_write_text(clean, clen);
                        char summary[256];
                        snprintf(summary, sizeof(summary), "%s · %s",
                                 LS_TR("Получен текст", "Text received"), sender_alias);
                        char snippet[205];
                        snprintf(snippet, sizeof(snippet), "%.200s%s", clean, clen > 200 ? "…" : "");
                        ls_notify_simple("LocalSend", "edit-paste-symbolic", summary, snippet);
                        free(clean);
                    }
                }
            }
            json_free(doc);
            bool sent_ok = http_send_response_ex(c, 204, "No Content", NULL, NULL, 0, req->keep_alive);
            ls_trim_heap();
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

    ls_mutex_lock(&st->mu);
    RxSession *s = alloc_session(st);
    if (!s) {
        ls_mutex_unlock(&st->mu);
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
    s->updated_at = ls_mono_sec();
    s->file_count = file_count;
    s->files = rfiles;
    ls_mutex_unlock(&st->mu);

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
    ls_mutex_lock(&st->mu);
    RxSession *s = find_session(st, sid);
    if (s) {
        RxFile *rf = find_rx_file(s, fid);
        if (rf) rf->in_progress = false;
        if (s->active_uploads > 0) s->active_uploads--;
        s->updated_at = ls_mono_sec();
        if (s->cancelled && s->active_uploads == 0) {
            free_session(st, s);
        }
    }
    ls_mutex_unlock(&st->mu);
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
    char sender_alias_copy[128] = "";
    int64_t expected_size = -1;

    ls_mutex_lock(&st->mu);
    RxSession *s = find_session(st, sid);
    RxFile *rf = (s && !s->cancelled &&
                  strcmp(s->sender_ip, peer_ip) == 0 &&
                  strcmp(s->sender_fp, peer_fp) == 0)
                     ? find_rx_file(s, fid)
                     : NULL;
    if (!rf || !rf->accepted || rf->completed || rf->in_progress ||
        strlen(rf->token) != 32 || strlen(token) != 32 ||
        CRYPTO_memcmp(rf->token, token, 32) != 0) {
        ls_mutex_unlock(&st->mu);
        http_send_response_ex(c, 403, "Forbidden", NULL, NULL, 0, false);
        return false;
    }
    rf->in_progress = true;
    s->active_uploads++;
    s->updated_at = ls_mono_sec();
    expected_size = rf->expected_size;
    int64_t session_bytes = s->total_bytes;
    snprintf(dest_dir, sizeof(dest_dir), "%s", st->opts.dest_dir);
    snprintf(rel_path, sizeof(rel_path), "%s", rf->rel_path);
    snprintf(token_copy, sizeof(token_copy), "%s", rf->token);
    snprintf(sha_expected, sizeof(sha_expected), "%s", rf->sha256_expected);
    snprintf(sender_alias_copy, sizeof(sender_alias_copy), "%s", s->sender_alias);
    ls_mutex_unlock(&st->mu);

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
        record_daemon_history(st, "file", false, sender_alias_copy, peer_ip, peer_fp,
                              1, expected_size, rel_path, "HTTP 413");
        http_send_response_ex(c, 413, "Payload Too Large", NULL, NULL, 0, false);
        return false;
    }

    ls_mkdir_p(dest_dir, false);
    char part_path[1200];
    snprintf(part_path, sizeof(part_path), "%s" LS_PATH_SEP ".localsend-%s.part", dest_dir, token_copy);
    ls_file_t f = ls_create_part_file(part_path);
    if (!ls_file_valid(f)) {
        abort_upload_slot(st, sid, fid);
        http_send_response_ex(c, 500, "Internal Server Error", NULL, NULL, 0, false);
        return false;
    }

    uint8_t digest[32];
    int64_t written = 0;
    int rc = http_stream_body_to_file_limit(c, req, f, max_bytes, sha_expected[0] ? digest : NULL, &written);
    if (rc != 0) {
        ls_file_close(f);
        ls_unlink_file(part_path);
        abort_upload_slot(st, sid, fid);
        record_daemon_history(st, "file", false, sender_alias_copy, peer_ip, peer_fp,
                              1, written, rel_path, rc == -2 ? "HTTP 413" : "stream error");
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
        if (ls_strcasecmp(got_hex, sha_expected) != 0) {
            ls_file_close(f);
            ls_unlink_file(part_path);
            abort_upload_slot(st, sid, fid);
            record_daemon_history(st, "file", false, sender_alias_copy, peer_ip, peer_fp,
                                  1, written, rel_path, "SHA-256 mismatch");
            return http_send_response_ex(c, 422, "Unprocessable Entity", NULL, NULL, 0, req->keep_alive) &&
                   req->keep_alive;
        }
    }

    if (!ls_file_sync_and_close(f, true)) {
        ls_unlink_file(part_path);
        abort_upload_slot(st, sid, fid);
        http_send_response_ex(c, 500, "Internal Server Error", NULL, NULL, 0, false);
        return false;
    }

    ls_mutex_lock(&st->mu);
    s = find_session(st, sid);
    bool is_cancelled = (!s || s->cancelled);
    if (is_cancelled) {
        if (s) {
            rf = find_rx_file(s, fid);
            if (rf) rf->in_progress = false;
            if (s->active_uploads > 0) s->active_uploads--;
            if (s->active_uploads == 0) free_session(st, s);
        }
        ls_mutex_unlock(&st->mu);
        ls_unlink_file(part_path);
        return http_send_response_ex(c, 409, "Conflict", NULL, NULL, 0, req->keep_alive) && req->keep_alive;
    }
    ls_mutex_unlock(&st->mu);

    char saved_path[1024] = "";
    if (!ls_publish_unique_file(part_path, dest_dir, rel_path, saved_path, sizeof(saved_path))) {
        ls_unlink_file(part_path);
        abort_upload_slot(st, sid, fid);
        record_daemon_history(st, "file", false, sender_alias_copy, peer_ip, peer_fp,
                              1, written, rel_path, "publish blocked");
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

    ls_mutex_lock(&st->mu);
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
        s->updated_at = ls_mono_sec();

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
    ls_mutex_unlock(&st->mu);

    bool sent_ok = http_send_response_ex(c, 200, "OK", NULL, NULL, 0, req->keep_alive);

    if (done) {
        const char *first_base = path_basename(notify_saved_path);
        if (!*first_base) first_base = notify_rel_path;
        char hist_item[256];
        if (notify_file_count == 1) {
            snprintf(hist_item, sizeof(hist_item), "%.255s", first_base);
        } else {
            snprintf(hist_item, sizeof(hist_item), "%.220s (+%d)", first_base, notify_file_count - 1);
        }
        record_daemon_history(st, notify_file_count > 1 ? "files" : "file", true,
                              notify_alias, peer_ip, peer_fp,
                              notify_file_count, notify_total_bytes, hist_item, "");

        if (!no_desktop) {
            char size_str[32];
            ls_format_bytes(notify_total_bytes, size_str, sizeof(size_str));
            char summary[256], body[1024];
            if (notify_file_count == 1) {
                snprintf(summary, sizeof(summary), "%s · %s",
                         LS_TR("Принят файл", "File received"), notify_alias);
                snprintf(body, sizeof(body), "%.400s (%s)", first_base, size_str);
            } else {
                snprintf(summary, sizeof(summary),
                         LS_TR("Принято файлов: %d · %s", "Received %d files · %s"),
                         notify_file_count, notify_alias);
                snprintf(body, sizeof(body),
                         LS_TR("Сохранено в %s (%s)", "Saved to %s (%s)"),
                         dest_dir, size_str);
            }
            ls_notify_received(summary, body, dest_dir,
                               notify_file_count == 1 ? notify_saved_path : NULL);
        }
        ls_trim_heap();
    }
    return sent_ok && req->keep_alive;
}

static void handle_tcp_client(DaemonState *st, ls_sock_t client_sock, const struct sockaddr_storage *peer_ss) {
    ls_sock_set_timeouts(client_sock, 30000);
    ls_sock_set_nodelay(client_sock);

    /* Zero-Trust: plain HTTP disabled; require TLS ClientHello (0x16) */
    uint8_t first = 0;
    if (ls_sock_recv(client_sock, &first, 1, true) <= 0 || first != 0x16) {
        ls_sock_close(client_sock);
        return;
    }

    Conn conn = { .sock = client_sock, .ssl = SSL_new(st->crypto.server_ctx) };
    if (!conn.ssl) {
        ls_sock_close(client_sock);
        return;
    }
    SSL_set_fd(conn.ssl, (int)client_sock);
    if (SSL_accept(conn.ssl) != 1) {
        SSL_free(conn.ssl);
        ls_sock_close(client_sock);
        return;
    }

    char peer_fp[65];
    if (!ls_peer_cert_fingerprint(conn.ssl, peer_fp)) {
        SSL_shutdown(conn.ssl);
        SSL_free(conn.ssl);
        ls_sock_close(client_sock);
        return;
    }

    ls_mutex_lock(&st->mu);
    bool trusted = ls_is_trusted_fp(&st->crypto, peer_fp);
    int64_t now = ls_mono_sec();
    bool pairing = (now < st->pair_until);
    bool guest = (now < st->guest_until);
    ls_mutex_unlock(&st->mu);

    if (!trusted && !pairing && !guest) {
        SSL_shutdown(conn.ssl);
        SSL_free(conn.ssl);
        ls_sock_close(client_sock);
        return;
    }

    char peer_ip[64];
    ls_normalize_ip(peer_ss, peer_ip, sizeof(peer_ip));

    for (int req_idx = 0; req_idx < 256 && !g_stop; req_idx++) {
        if (req_idx > 0 && SSL_pending(conn.ssl) == 0) {
            if (!ls_sock_wait_readable(client_sock, 5000)) break;
        }

        HttpReq req;
        if (!http_read_request(&conn, &req)) break;

        bool keep = false;
        if (strcmp(req.method, "GET") == 0 &&
            (strcmp(req.path, "/api/localsend/v2/info") == 0 ||
             strcmp(req.path, "/api/localsend/v1/info") == 0)) {
            SBuf sb;
            sbuf_init(&sb, 256);
            ls_mutex_lock(&st->mu);
            build_self_info_json(st, &sb, false, -1);
            ls_mutex_unlock(&st->mu);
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

                ls_mutex_lock(&st->mu);
                if (doc && doc->root && doc->root->type == J_OBJECT) {
                    maybe_pair_device(st, doc->root, peer_fp, paired_label, sizeof(paired_label));
                    if (ls_is_trusted_fp(&st->crypto, peer_fp)) {
                        upsert_peer(st, doc->root, peer_ip, peer_fp, 0, true);
                    }
                }
                no_desktop = st->opts.no_desktop;
                build_self_info_json(st, &sb, false, -1);
                ls_mutex_unlock(&st->mu);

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
                ls_mutex_lock(&st->mu);
                RxSession *s = find_session(st, sid);
                if (s && strcmp(s->sender_ip, peer_ip) == 0 && strcmp(s->sender_fp, peer_fp) == 0) {
                    if (s->active_uploads > 0) {
                        s->cancelled = true;
                    } else {
                        free_session(st, s);
                    }
                }
                ls_mutex_unlock(&st->mu);
            }
            keep = http_send_response_ex(&conn, 200, "OK", NULL, NULL, 0, req.keep_alive) && req.keep_alive;
            ls_trim_heap();
        } else {
            http_send_response_ex(&conn, 404, "Not Found", NULL, NULL, 0, false);
            keep = false;
        }

        if (!keep) break;
    }

    SSL_shutdown(conn.ssl);
    SSL_free(conn.ssl);
    ls_sock_close(client_sock);
}

typedef struct {
    DaemonState *st;
    LsCrypto crypto_snap;
    char ip[64];
    uint16_t port;
    bool pairing;
    bool guest;
} RegTask;

static void remove_reg_inflight(DaemonState *st, const char *key) {
    for (int i = 0; i < st->reg_inflight_count; i++) {
        if (strcmp(st->reg_inflight[i], key) == 0) {
            if (i + 1 < st->reg_inflight_count) {
                memmove(st->reg_inflight[i], st->reg_inflight[i + 1],
                        (size_t)(st->reg_inflight_count - i - 1) * sizeof(st->reg_inflight[0]));
            }
            st->reg_inflight_count--;
            break;
        }
    }
}

static void register_worker_main(void *arg) {
    RegTask *task = (RegTask *)arg;
    DaemonState *st = task->st;
    char inflight_key[64];
    snprintf(inflight_key, sizeof(inflight_key), "%.48s:%u", task->ip, (unsigned)task->port);

    SSL_CTX *cctx = ls_make_client_ctx(&task->crypto_snap);
    if (cctx) {
        SBuf sb;
        sbuf_init(&sb, 256);
        ls_mutex_lock(&st->mu);
        build_self_info_json(st, &sb, true, -1);
        ls_mutex_unlock(&st->mu);

        if (!sb.oom) {
            HttpClientResp resp;
            bool require_trusted = !(task->pairing || task->guest);
            bool ok = http_client_json(&task->crypto_snap, cctx, require_trusted, task->ip, task->port,
                                       "POST", "/api/localsend/v2/register", sb.data, 2000, &resp);
            if (!ok && !g_stop) {
                ls_sleep_ms(250);
                if (!g_stop) {
                    ok = http_client_json(&task->crypto_snap, cctx, require_trusted, task->ip, task->port,
                                          "POST", "/api/localsend/v2/register", sb.data, 2000, &resp);
                }
            }
            if (ok) {
                if (resp.body && ls_is_valid_hex64(resp.peer_fp)) {
                    JDoc *rdoc = json_parse(resp.body, resp.body_len);
                    if (rdoc && rdoc->root && rdoc->root->type == J_OBJECT) {
                        char paired_label[128] = "";
                        bool no_desktop = false;
                        ls_mutex_lock(&st->mu);
                        if (task->pairing) {
                            maybe_pair_device(st, rdoc->root, resp.peer_fp, paired_label, sizeof(paired_label));
                        }
                        if (ls_is_trusted_fp(&st->crypto, resp.peer_fp)) {
                            upsert_peer(st, rdoc->root, task->ip, resp.peer_fp, task->port, true);
                        }
                        no_desktop = st->opts.no_desktop;
                        ls_mutex_unlock(&st->mu);
                        notify_paired_device(no_desktop, paired_label);
                    }
                    json_free(rdoc);
                }
                http_client_resp_free(&resp);
            }
        }
        sbuf_free(&sb);
        SSL_CTX_free(cctx);
        ls_trim_heap();
    }

    ls_mutex_lock(&st->mu);
    remove_reg_inflight(st, inflight_key);
    st->active_workers--;
    ls_cond_broadcast(&st->workers_cv);
    ls_mutex_unlock(&st->mu);
    free(task);
}

static void handle_udp_mcast(DaemonState *st) {
    char buf[4096];
    struct sockaddr_in src;
    socklen_t slen = sizeof(src);
    int n = (int)recvfrom(st->udp_sock, buf, sizeof(buf) - 1, 0, (struct sockaddr *)&src, &slen);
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

    ls_mutex_lock(&st->mu);
    bool trusted = ls_is_trusted_fp(&st->crypto, fp);
    int64_t now = ls_mono_sec();
    bool pairing = (now < st->pair_until);
    bool guest = (now < st->guest_until);
    if (!trusted && !pairing && !guest) {
        ls_mutex_unlock(&st->mu);
        json_free(doc);
        return;
    }

    bool announce = jbool(jobj_get(doc->root, "announce"), false);
    uint16_t pport = (uint16_t)jint(jobj_get(doc->root, "port"), LS_DEFAULT_PORT);

    if (trusted) upsert_peer(st, doc->root, ip, fp, pport, true);
    LsCrypto crypto_snap = st->crypto;
    ls_mutex_unlock(&st->mu);
    json_free(doc);

    if ((announce || (pairing && !trusted)) && pport > 0) {
        char inflight_key[64];
        snprintf(inflight_key, sizeof(inflight_key), "%.48s:%u", ip, (unsigned)pport);
        ls_mutex_lock(&st->mu);
        bool inflight = false;
        for (int i = 0; i < st->reg_inflight_count; i++) {
            if (strcmp(st->reg_inflight[i], inflight_key) == 0) {
                inflight = true;
                break;
            }
        }
        bool can_spawn = !inflight &&
                         st->active_workers < LS_MAX_WORKERS &&
                         st->reg_inflight_count < LS_MAX_WORKERS;
        RegTask *task = can_spawn ? calloc(1, sizeof(*task)) : NULL;
        if (task) {
            snprintf(st->reg_inflight[st->reg_inflight_count++], sizeof(st->reg_inflight[0]), "%s", inflight_key);
            st->active_workers++;
        }
        ls_mutex_unlock(&st->mu);

        if (task) {
            task->st = st;
            task->crypto_snap = crypto_snap;
            snprintf(task->ip, sizeof(task->ip), "%s", ip);
            task->port = pport;
            task->pairing = pairing;
            task->guest = guest;

            if (!ls_thread_spawn_detached(register_worker_main, task)) {
                ls_mutex_lock(&st->mu);
                remove_reg_inflight(st, inflight_key);
                st->active_workers--;
                ls_cond_broadcast(&st->workers_cv);
                ls_mutex_unlock(&st->mu);
                free(task);
            }
        }
    }
}

static void handle_ipc_client(DaemonState *st, ls_ipc_conn_t c) {
    char cmd[64];
    ssize_t n = ls_ipc_read(c, cmd, sizeof(cmd) - 1);
    if (n <= 0) {
        ls_ipc_close(c);
        return;
    }
    cmd[n] = '\0';
    while (n > 0 && (cmd[n - 1] == '\n' || cmd[n - 1] == '\r')) cmd[--n] = '\0';

    SBuf out;
    sbuf_init(&out, 512);
    bool do_mcast = false;
    bool do_stop = false;

    ls_mutex_lock(&st->mu);
    if (strcmp(cmd, "PAIR") == 0) {
        st->pair_until = ls_mono_sec() + 180;
        do_mcast = true;
        sbuf_append_cstr(&out, "OK\n");
    } else if (strcmp(cmd, "PAIR_DONE") == 0) {
        st->pair_until = 0;
        st->crypto.trusted_mtime_sec = 0;
        st->crypto.trusted_mtime_nsec = 0;
        st->crypto.trusted_file_id = 0;
        ls_trust_reload(&st->crypto);
        sbuf_append_cstr(&out, "OK\n");
    } else if (strncmp(cmd, "GUEST", 5) == 0) {
        if (cmd[5] == ' ') {
            long sec = strtol(cmd + 6, NULL, 10);
            if (sec <= 0) {
                st->guest_until = 0;
                sbuf_append_cstr(&out, "OFF\n");
            } else {
                if (sec > 900) sec = 900;
                st->guest_until = ls_mono_sec() + sec;
                do_mcast = true;
                sbuf_appendf(&out, "ON %ld\n", sec);
            }
        } else {
            if (ls_mono_sec() < st->guest_until) {
                st->guest_until = 0;
                sbuf_append_cstr(&out, "OFF\n");
            } else {
                st->guest_until = ls_mono_sec() + 180;
                do_mcast = true;
                sbuf_append_cstr(&out, "ON 180\n");
            }
        }
    } else if (strcmp(cmd, "RELOAD") == 0) {
        st->crypto.trusted_mtime_sec = 0;
        st->crypto.trusted_mtime_nsec = 0;
        st->crypto.trusted_file_id = 0;
        ls_trust_reload(&st->crypto);
        sbuf_append_cstr(&out, "OK\n");
    } else if (strcmp(cmd, "ANNOUNCE") == 0) {
        if (ls_mono_sec() < st->pair_until) do_mcast = true;
        sbuf_append_cstr(&out, "OK\n");
    } else if (strcmp(cmd, "STOP") == 0) {
        do_stop = true;
        sbuf_append_cstr(&out, "OK\n");
    } else if (strcmp(cmd, "PEERS") == 0) {
        int64_t now = ls_mono_sec();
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
    } else if (strncmp(cmd, "HISTORY", 7) == 0) {
        int limit = 20;
        if (cmd[7] == ' ') limit = atoi(cmd + 8);
        LsHistoryEntry *items = NULL;
        int cnt = ls_history_load(&st->crypto, &items);
        int start = (limit > 0 && cnt > limit) ? (cnt - limit) : 0;
        sbuf_append_ch(&out, '[');
        for (int i = start; i < cnt; i++) {
            if (i > start) sbuf_append_ch(&out, ',');
            ls_history_entry_to_json(&items[i], &out);
        }
        sbuf_append_cstr(&out, "]\n");
        free(items);
    } else if (strcmp(cmd, "STATUS") == 0) {
        ls_trust_reload(&st->crypto);
        char mem_str[128] = "";
        ls_get_memory_summary(ls_getpid(), true, mem_str, sizeof(mem_str));
        char model[64] = "";
        ls_platform_device_model(model, sizeof(model));
        int h_sent = 0, h_recv = 0, h_fail = 0;
        ls_history_stats(&st->crypto, &h_sent, &h_recv, &h_fail);

        sbuf_appendf(&out, "{\"pid\":%lld,\"alias\":", (long long)ls_getpid());
        json_append_escaped(&out, st->opts.alias);
        sbuf_append_cstr(&out, ",\"model\":");
        json_append_escaped(&out, model);
        sbuf_appendf(&out, ",\"port\":%u,\"dir\":", (unsigned)st->opts.port);
        json_append_escaped(&out, st->opts.dest_dir);
        sbuf_append_cstr(&out, ",\"fingerprint\":");
        json_append_escaped(&out, st->crypto.fingerprint);
        sbuf_append_cstr(&out, ",\"memory\":");
        json_append_escaped(&out, mem_str);
        sbuf_appendf(&out,
                     ",\"peers\":%d,\"trusted\":%d,\"mcast_ifaces\":%d,"
                     "\"hist_sent\":%d,\"hist_recv\":%d,\"hist_fail\":%d,"
                     "\"pairing\":%s,\"guest\":%s}\n",
                     st->peer_count, st->crypto.trusted_count, st->mcast_joined_count,
                     h_sent, h_recv, h_fail,
                     (ls_mono_sec() < st->pair_until) ? "true" : "false",
                     (ls_mono_sec() < st->guest_until) ? "true" : "false");
    } else {
        sbuf_append_cstr(&out, "ERR\n");
    }
    ls_mutex_unlock(&st->mu);

    if (do_mcast) {
        ls_mutex_lock(&st->mu);
        st->last_announce_ms = ls_mono_ms();
        ls_mutex_unlock(&st->mu);
        send_mcast_announce(st, true);
    }

    ls_ipc_write_all(c, out.data, out.len);
    sbuf_free(&out);
    ls_ipc_close(c);

    if (do_stop) {
        g_stop = 1;
        ls_signal_daemon_stop();
    }
}

typedef struct {
    DaemonState *st;
    ls_sock_t client_sock;
    struct sockaddr_storage peer_ss;
} TcpTask;

static void tcp_worker_main(void *arg) {
    TcpTask *task = (TcpTask *)arg;
    DaemonState *st = task->st;
    ls_sock_t csock = task->client_sock;
    struct sockaddr_storage ss = task->peer_ss;
    free(task);

    handle_tcp_client(st, csock, &ss);

    ls_mutex_lock(&st->mu);
    st->active_workers--;
    ls_cond_broadcast(&st->workers_cv);
    ls_mutex_unlock(&st->mu);
}

bool ls_stop_daemon_sync(const char *sock_path, int timeout_ms) {
    if (!sock_path || !*sock_path) return false;
    int64_t deadline = ls_mono_ms() + (timeout_ms > 0 ? timeout_ms : 4000);
    int64_t pid = 0;

    char *sraw = ls_ipc_query(sock_path, "STATUS");
    if (!sraw) return true;
    JDoc *doc = json_parse(sraw, strlen(sraw));
    free(sraw);
    if (doc && doc->root) {
        pid = jint(jobj_get(doc->root, "pid"), 0);
    }
    json_free(doc);

    char *resp = ls_ipc_query(sock_path, "STOP");
    bool ok = (resp && strncmp(resp, "OK", 2) == 0);
    free(resp);
    if (!ok) {
        char *chk = ls_ipc_query(sock_path, "STATUS");
        if (!chk) return true;
        free(chk);
        return false;
    }

    while (ls_mono_ms() < deadline) {
        char *chk = ls_ipc_query(sock_path, "STATUS");
        if (!chk) break;
        free(chk);
        ls_sleep_ms(50);
    }
    if (pid > 0) {
        int64_t rem = deadline - ls_mono_ms();
        if (rem < 200) rem = 200;
        return ls_wait_pid_exit(pid, (int)rem);
    }
    return true;
}

int ls_daemon_run(const DaemonOpts *opts) {
    if (opts->no_console) ls_detach_console_if_needed();
    g_stop = 0;
    ls_install_daemon_signals(&g_stop);

    DaemonState st;
    memset(&st, 0, sizeof(st));
    st.tcp_sock = LS_INVALID_SOCK;
    st.udp_sock = LS_INVALID_SOCK;
    ls_mutex_init(&st.mu);
    ls_cond_init(&st.workers_cv);
    st.opts = *opts;
    if (!st.opts.port) st.opts.port = LS_DEFAULT_PORT;
    if (!st.opts.dest_dir[0]) ls_default_downloads_dir(st.opts.dest_dir, sizeof(st.opts.dest_dir));
    if (!st.opts.sock_path[0]) ls_default_sock_path(st.opts.sock_path, sizeof(st.opts.sock_path));
    if (!st.opts.alias[0]) ls_default_alias(st.opts.alias, sizeof(st.opts.alias));

    ls_abspath(st.opts.dest_dir, st.opts.dest_dir, sizeof(st.opts.dest_dir));
    ls_abspath(st.opts.sock_path, st.opts.sock_path, sizeof(st.opts.sock_path));
    ls_chdir_safe_dir();

    if (!ls_crypto_init(&st.crypto, true, false)) {
        ls_eprintf("%s\n", LS_TR("localsend-lite: ошибка инициализации TLS-сертификата",
                                 "localsend-lite: failed to initialize TLS certificate"));
        ls_cond_destroy(&st.workers_cv);
        ls_mutex_destroy(&st.mu);
        return 1;
    }

    ls_mkdir_p(st.opts.dest_dir, false);
    st.tcp_sock = ls_tcp_listen(st.opts.port, st.opts.loopback_only);
    if (!ls_sock_valid(st.tcp_sock)) {
        ls_eprintf(LS_TR("localsend-lite: не удалось занять TCP порт %u\n",
                         "localsend-lite: failed to bind TCP port %u\n"),
                   (unsigned)st.opts.port);
        ls_crypto_free(&st.crypto);
        ls_cond_destroy(&st.workers_cv);
        ls_mutex_destroy(&st.mu);
        return 1;
    }

    st.udp_sock = ls_udp_open(st.opts.port, st.opts.loopback_only);
    if (!ls_sock_valid(st.udp_sock)) {
        ls_eprintf(LS_TR("localsend-lite: не удалось занять UDP порт %u\n",
                         "localsend-lite: failed to bind UDP port %u\n"),
                   (unsigned)st.opts.port);
        ls_sock_close(st.tcp_sock);
        ls_crypto_free(&st.crypto);
        ls_cond_destroy(&st.workers_cv);
        ls_mutex_destroy(&st.mu);
        return 1;
    }

    st.ipc_srv = ls_ipc_listen(st.opts.sock_path);
    if (!st.ipc_srv) {
        ls_eprintf(LS_TR("localsend-lite: не удалось создать локальный канал %s\n",
                         "localsend-lite: failed to bind control channel %s\n"),
                   st.opts.sock_path);
        ls_sock_close(st.udp_sock);
        ls_sock_close(st.tcp_sock);
        ls_crypto_free(&st.crypto);
        ls_cond_destroy(&st.workers_cv);
        ls_mutex_destroy(&st.mu);
        return 1;
    }

    /* Stealth mode: do NOT broadcast multicast announce on startup */
    ls_udp_sync_mcast(st.udp_sock, st.opts.loopback_only, st.mcast_joined, &st.mcast_joined_count, 16, false);
    LsPoller *poller = ls_poller_create(st.tcp_sock, st.udp_sock, st.ipc_srv, !st.opts.loopback_only);
    if (!poller) {
        ls_ipc_server_close(st.ipc_srv);
        ls_sock_close(st.udp_sock);
        ls_sock_close(st.tcp_sock);
        ls_crypto_free(&st.crypto);
        ls_cond_destroy(&st.workers_cv);
        ls_mutex_destroy(&st.mu);
        return 1;
    }
    ls_trim_heap();

    if (!st.opts.no_console && !st.opts.no_desktop) {
        if (ls_stdout_is_tty()) {
            ls_printf(LS_TR("Приёмник localsend-lite запущен (порт %u, имя \"%s\", папка %s)\n"
                            "Это консольный режим (Ctrl+C остановит его). Для фона: `send start` или `send autostart on`.\n",
                            "localsend-lite daemon listening on port %u (alias: \"%s\", dir: %s)\n"
                            "Foreground mode (Ctrl+C stops it). For background: `send start` or `send autostart on`.\n"),
                      (unsigned)st.opts.port, st.opts.alias, st.opts.dest_dir);
        } else {
            ls_printf("localsend-lite daemon listening on port %u (alias: \"%s\", dir: %s)\n",
                      (unsigned)st.opts.port, st.opts.alias, st.opts.dest_dir);
        }
    }

    while (!g_stop) {
        int64_t now_s = ls_mono_sec();
        ls_mutex_lock(&st.mu);
        bool active_window = (now_s < st.pair_until || now_s < st.guest_until);
        ls_mutex_unlock(&st.mu);

        int poll_ms = active_window
            ? 2500
            : ((!st.opts.loopback_only && st.mcast_joined_count == 0) ? 2000 : 15000);
        LsPollEvents ev;
        int pr = ls_poller_wait(poller, poll_ms, &ev);
        if (pr < 0) {
            if (!st.opts.no_console) {
                ls_eprintf("%s\n", LS_TR("localsend-lite: ошибка цикла ожидания событий",
                                         "localsend-lite: event poller failed"));
            }
            break;
        }
        if (pr == 0) {
            if (g_stop) break;
            bool reannounce = false;
            ls_mutex_lock(&st.mu);
            prune_expired_sessions(&st);
            if (!st.opts.loopback_only) {
                ls_udp_sync_mcast(st.udp_sock, false, st.mcast_joined, &st.mcast_joined_count, 16, false);
            }
            int64_t ns = ls_mono_sec();
            int64_t nms = ls_mono_ms();
            if ((ns < st.pair_until || ns < st.guest_until) &&
                (nms - st.last_announce_ms >= 2500)) {
                st.last_announce_ms = nms;
                reannounce = true;
            }
            ls_mutex_unlock(&st.mu);
            if (reannounce) send_mcast_announce(&st, true);
            continue;
        }
        if (ev.tcp_ready) {
            struct sockaddr_storage ss;
            ls_sock_t csock = ls_platform_tcp_accept(st.tcp_sock, &ss);
            if (ls_sock_valid(csock)) {
                ls_mutex_lock(&st.mu);
                bool can_spawn = (st.active_workers < LS_MAX_WORKERS);
                if (can_spawn) st.active_workers++;
                ls_mutex_unlock(&st.mu);

                TcpTask *task = can_spawn ? malloc(sizeof(*task)) : NULL;
                bool spawned = false;
                if (task) {
                    task->st = &st;
                    task->client_sock = csock;
                    task->peer_ss = ss;
                    spawned = ls_thread_spawn_detached(tcp_worker_main, task);
                }
                if (!spawned) {
                    free(task);
                    if (can_spawn) {
                        ls_mutex_lock(&st.mu);
                        st.active_workers--;
                        ls_cond_broadcast(&st.workers_cv);
                        ls_mutex_unlock(&st.mu);
                    }
                    ls_sock_close(csock);
                }
            }
        }
        if (ev.udp_ready) {
            handle_udp_mcast(&st);
        }
        if (ev.ipc_ready) {
            ls_ipc_conn_t c = ls_ipc_accept(st.ipc_srv);
            if (ls_ipc_valid(c)) {
                handle_ipc_client(&st, c);
            }
        }
        if (ev.net_changed) {
            ls_mutex_lock(&st.mu);
            ls_udp_sync_mcast(st.udp_sock, false, st.mcast_joined, &st.mcast_joined_count, 16, true);
            ls_mutex_unlock(&st.mu);
        }
    }

    /* Release listening sockets and IPC endpoint immediately before draining workers */
    ls_poller_destroy(poller);
    ls_ipc_server_close(st.ipc_srv);
    ls_sock_close(st.udp_sock);
    ls_sock_close(st.tcp_sock);

    int64_t dl_ms = ls_mono_ms() + 3000;
    ls_mutex_lock(&st.mu);
    while (st.active_workers > 0) {
        int64_t rem = dl_ms - ls_mono_ms();
        if (rem <= 0) break;
        if (!ls_cond_wait_ms(&st.workers_cv, &st.mu, (int)rem)) break;
    }
    for (int i = 0; i < LS_MAX_SESSIONS; i++) {
        if (st.sessions[i].active && st.sessions[i].active_uploads == 0) {
            free_session(&st, &st.sessions[i]);
        }
    }
    ls_mutex_unlock(&st.mu);

    ls_cond_destroy(&st.workers_cv);
    ls_mutex_destroy(&st.mu);
    ls_crypto_free(&st.crypto);
    return 0;
}
