#include "localsend.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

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
    if (ls_strcasecmp(dot, ".png") == 0) return "image/png";
    if (ls_strcasecmp(dot, ".jpg") == 0 || ls_strcasecmp(dot, ".jpeg") == 0) return "image/jpeg";
    if (ls_strcasecmp(dot, ".webp") == 0) return "image/webp";
    if (ls_strcasecmp(dot, ".gif") == 0) return "image/gif";
    if (ls_strcasecmp(dot, ".mp4") == 0) return "video/mp4";
    if (ls_strcasecmp(dot, ".mov") == 0) return "video/quicktime";
    if (ls_strcasecmp(dot, ".mkv") == 0) return "video/x-matroska";
    if (ls_strcasecmp(dot, ".mp3") == 0) return "audio/mpeg";
    if (ls_strcasecmp(dot, ".m4a") == 0) return "audio/mp4";
    if (ls_strcasecmp(dot, ".pdf") == 0) return "application/pdf";
    if (ls_strcasecmp(dot, ".zip") == 0) return "application/zip";
    if (ls_strcasecmp(dot, ".ipa") == 0) return "application/octet-stream";
    if (ls_strcasecmp(dot, ".txt") == 0 || ls_strcasecmp(dot, ".md") == 0) return "text/plain";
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

static bool tx_walk_cb(const char *abs_path, const char *rel_name, int64_t size, void *ctx) {
    return txlist_add((TxList *)ctx, abs_path, rel_name, size);
}

static bool collect_inputs(TxList *list, int argc, const char *const *argv, int start_idx) {
    for (int i = start_idx; i < argc; i++) {
        if (!ls_walk_path(argv[i], tx_walk_cb, list)) {
            ls_eprintf(LS_TR("send: не найден или недоступен путь: %s\n",
                             "send: path not found or unreadable: %s\n"),
                       argv[i]);
            return false;
        }
    }
    return list->count > 0;
}

static void record_client_history(const LsCrypto *crypto, const char *kind, bool ok,
                                  const PeerInfo *peer, int count, int64_t bytes,
                                  const char *item, const char *err) {
    LsHistoryEntry he;
    memset(&he, 0, sizeof(he));
    he.ts = ls_wall_sec();
    snprintf(he.dir, sizeof(he.dir), "out");
    snprintf(he.kind, sizeof(he.kind), "%s", kind ? kind : "file");
    he.ok = ok;
    if (peer) {
        snprintf(he.peer, sizeof(he.peer), "%s", peer->alias[0] ? peer->alias : peer->ip);
        snprintf(he.ip, sizeof(he.ip), "%s", peer->ip);
        snprintf(he.fp, sizeof(he.fp), "%.64s", peer->fingerprint);
    }
    he.count = count > 0 ? count : 1;
    he.bytes = bytes >= 0 ? bytes : 0;
    snprintf(he.item, sizeof(he.item), "%s", item ? item : "file");
    if (err && *err) snprintf(he.err, sizeof(he.err), "%s", err);
    ls_history_append(crypto, &he);
}

/* ---- Peer discovery & verification ---- */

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
    return ls_strcasestr(p->alias, to_filter) != NULL || strcmp(p->ip, to_filter) == 0;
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

    char *raw_peers = ls_ipc_query(sock_path, "PEERS");
    if (raw_peers) {
        n = parse_peers_json(raw_peers, candidates, LS_MAX_PEERS);
        free(raw_peers);
    }

    char *last_raw = NULL;
    size_t last_len = 0;
    if (ls_read_file_small(crypto->last_peer_path, &last_raw, &last_len, 4096)) {
        PeerInfo last;
        if (parse_peers_json(last_raw, &last, 1) == 1) {
            bool dup = false;
            for (int i = 0; i < n; i++) {
                if (strcmp(candidates[i].ip, last.ip) == 0 && candidates[i].port == last.port) {
                    dup = true;
                    break;
                }
            }
            if (!dup && n < LS_MAX_PEERS + 1) candidates[n++] = last;
        }
        free(last_raw);
    }

    ls_sort_peers_by_usage(crypto, candidates, n);
    int found = 0;
    for (int i = 0; i < n && found < max_out; i++) {
        if (!peer_matches(&candidates[i], to_filter)) continue;
        ls_sock_t s = ls_tcp_connect_timeout(candidates[i].ip, candidates[i].port, 180);
        if (ls_sock_valid(s)) {
            ls_sock_close(s);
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
            uint32_t ips[64];
            bool open_flags[64];
            int batch = 0;
            while (batch < 64 && next_host <= host_count) {
                uint32_t cand = net_h + next_host++;
                if (cand == ip_h) continue;
                ips[batch++] = cand;
            }
            if (batch > 0 && ls_platform_tcp_probe_batch(ips, batch, port, 120, open_flags) > 0) {
                for (int i = 0; i < batch && found < max_out; i++) {
                    if (!open_flags[i]) continue;
                    struct in_addr addr = { .s_addr = htonl(ips[i]) };
                    char ip_str[64];
                    inet_ntop(AF_INET, &addr, ip_str, sizeof(ip_str));
                    PeerInfo pi;
                    if (probe_peer_info(crypto, ip_str, port, require_trusted, &pi, 400) &&
                        peer_matches(&pi, to_filter)) {
                        out_peers[found++] = pi;
                        if (stop_on_first) break;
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
    ls_printf(LS_TR("Найдено %d активных устройств (сверху чаще используемые):\n",
                    "Found %d active devices (most used first):\n"),
              count);
    for (int i = 0; i < count; i++) {
        int64_t cnt = ls_usage_get(crypto, peers[i].fingerprint);
        bool tr = ls_is_trusted_fp((LsCrypto *)crypto, peers[i].fingerprint);
        const char *tag = tr ? "" : LS_TR(" [гость]", " [guest]");
        if (peers[i].device_model[0]) {
            ls_printf(LS_TR("  %d) %s (%s, %s:%u)%s — отправок: %lld\n",
                            "  %d) %s (%s, %s:%u)%s — sent: %lld\n"),
                      i + 1, peers[i].alias, peers[i].device_model,
                      peers[i].ip, (unsigned)peers[i].port, tag, (long long)cnt);
        } else {
            ls_printf(LS_TR("  %d) %s (%s:%u)%s — отправок: %lld\n",
                            "  %d) %s (%s:%u)%s — sent: %lld\n"),
                      i + 1, peers[i].alias,
                      peers[i].ip, (unsigned)peers[i].port, tag, (long long)cnt);
        }
    }
    while (true) {
        ls_printf("%s", LS_TR("Выбери получателя [1] (q — отмена): ",
                              "Select recipient [1] (q to cancel): "));
        char line[64];
        if (!ls_readline(line, sizeof(line))) return false;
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
        ls_printf(LS_TR("Введи номер от 1 до %d или q для отмены.\n",
                        "Enter a number from 1 to %d or q to cancel.\n"),
                  count);
    }
}

static void append_client_info(const LsCrypto *crypto, uint16_t port, int announce_val, SBuf *sb) {
    char alias[128], model[64];
    ls_default_alias(alias, sizeof(alias));
    ls_platform_device_model(model, sizeof(model));
    sbuf_append_cstr(sb, "{\"alias\":");
    json_append_escaped(sb, alias);
    sbuf_append_cstr(sb, ",\"version\":\"" LS_PROTO_VERSION "\",\"deviceModel\":");
    json_append_escaped(sb, model);
    sbuf_append_cstr(sb, ",\"deviceType\":\"desktop\",\"fingerprint\":");
    json_append_escaped(sb, crypto->fingerprint);
    sbuf_appendf(sb, ",\"port\":%u,\"protocol\":\"https\",\"download\":false", (unsigned)port);
    if (announce_val >= 0) {
        sbuf_appendf(sb, ",\"announce\":%s", announce_val ? "true" : "false");
    }
    sbuf_append_ch(sb, '}');
}

static bool daemon_is_pairing(const char *sock_path) {
    char *sraw = ls_ipc_query(sock_path, "STATUS");
    if (!sraw) return false;
    JDoc *doc = json_parse(sraw, strlen(sraw));
    free(sraw);
    bool pairing = (doc && doc->root) ? jbool(jobj_get(doc->root, "pairing"), false) : false;
    json_free(doc);
    return pairing;
}

static bool resolve_target_peer(LsCrypto *crypto, const char *sock_path, const char *to_filter,
                                int wait_sec, bool guest_mode, bool allow_untrusted, bool use_notify,
                                uint32_t *notify_id, PeerInfo *out, bool *cancelled) {
    if (cancelled) *cancelled = false;
    bool require_trusted = !(guest_mode || allow_untrusted);

    char direct_ip[64];
    uint16_t direct_port = LS_DEFAULT_PORT;
    if (parse_direct_target(to_filter, direct_ip, sizeof(direct_ip), &direct_port)) {
        if (probe_peer_info(crypto, direct_ip, direct_port, require_trusted, out, 1000)) return true;
    }

    PeerInfo found[LS_MAX_PEERS];
    int found_count = 0;
    bool need_all = guest_mode || allow_untrusted || (to_filter == NULL && crypto->trusted_count > 1);

    if (!guest_mode && !allow_untrusted) {
        found_count = fast_collect_cached_peers(crypto, sock_path, to_filter, found, LS_MAX_PEERS, !need_all);
        if (!need_all && found_count == 1) {
            *out = found[0];
            return true;
        }
    }

    ls_sock_t udp_sock = LS_INVALID_SOCK;
    SBuf mcast_msg;
    memset(&mcast_msg, 0, sizeof(mcast_msg));
    if (guest_mode || allow_untrusted) {
        udp_sock = ls_udp_open(0, false);
        sbuf_init(&mcast_msg, 256);
        append_client_info(crypto, LS_DEFAULT_PORT, 1, &mcast_msg);
    }

    int64_t start_ms = ls_mono_ms();
    int64_t deadline_ms = (int64_t)wait_sec * 1000;
    if (deadline_ms <= 0) deadline_ms = 500;

    bool announced_wait = false;
    int iter = 0;
    while (true) {
        if ((guest_mode || allow_untrusted) && ls_sock_valid(udp_sock) && !mcast_msg.oom) {
            ls_udp_send_mcast(udp_sock, LS_DEFAULT_PORT, mcast_msg.data, mcast_msg.len, false);
        }
        if (iter == 0 || (iter % 3) == 0) {
            PeerInfo scanned[LS_MAX_PEERS];
            int sc = scan_lan_subnet(crypto, LS_DEFAULT_PORT, to_filter, require_trusted, scanned, LS_MAX_PEERS, !need_all);
            for (int i = 0; i < sc; i++) {
                add_unique_peer(found, &found_count, LS_MAX_PEERS, &scanned[i]);
            }
        }

        if (found_count > 0) break;

        if (!guest_mode) {
            char *raw = ls_ipc_query(sock_path, "PEERS");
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
                *notify_id = ls_notify_status(*notify_id, "phone-symbolic",
                                              LS_TR("Ожидание устройства…", "Waiting for device..."),
                                              LS_TR("Открой LocalSend на устройстве",
                                                    "Open LocalSend on the target device"),
                                              true);
            } else if (!use_notify && wait_sec > 1) {
                if (ls_is_ru()) {
                    ls_eprintf("Ожидание %sустройства (до %d с)...\n",
                               (guest_mode || allow_untrusted) ? "гостевого/нового " : "доверенного ", wait_sec);
                } else {
                    ls_eprintf("Waiting for %s device (up to %d s)...\n",
                               (guest_mode || allow_untrusted) ? "new/guest" : "trusted", wait_sec);
                }
            }
        }

        if (ls_mono_ms() - start_ms >= deadline_ms) break;
        ls_sleep_ms(250);
        iter++;
    }

    if (guest_mode || allow_untrusted) {
        sbuf_free(&mcast_msg);
        if (ls_sock_valid(udp_sock)) ls_sock_close(udp_sock);
    }

    if (found_count == 0) return false;
    ls_sort_peers_by_usage(crypto, found, found_count);
    if (found_count == 1 || !ls_stdin_is_tty()) {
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

static bool send_text_to_peer(LsCrypto *crypto, const PeerInfo *peer, bool require_trusted,
                              const char *text, char *err_buf, size_t err_sz) {
    SBuf sb;
    sbuf_init(&sb, 512 + strlen(text));
    sbuf_append_cstr(&sb, "{\"info\":");
    append_client_info(crypto, LS_DEFAULT_PORT, -1, &sb);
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
        snprintf(err_buf, err_sz, LS_TR("нет ответа от %s", "no response from %s"), peer->alias);
        return false;
    }
    bool accepted = (resp.status_code == 204 || resp.status_code == 200);
    if (!accepted) {
        if (resp.status_code == 403) {
            snprintf(err_buf, err_sz, LS_TR("отклонено на %s", "rejected by %s"), peer->alias);
        } else {
            snprintf(err_buf, err_sz, "HTTP %d", resp.status_code);
        }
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
        snprintf(body, sizeof(body),
                 LS_TR("Ожидание подтверждения на %s (%s)…", "Waiting for acceptance on %s (%s)..."),
                 peer->alias, sz_str);
        *notify_id = ls_notify_status(*notify_id, "send-to-symbolic", "LocalSend", body, true);
    }

    SBuf req;
    sbuf_init(&req, 512 + (size_t)list->count * 160);
    sbuf_append_cstr(&req, "{\"info\":");
    append_client_info(crypto, LS_DEFAULT_PORT, -1, &req);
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
        snprintf(err_buf, err_sz, LS_TR("нет ответа от %s", "no response from %s"), peer->alias);
        return false;
    }
    if (resp.status_code != 200 || !resp.body) {
        if (resp.status_code == 403) {
            snprintf(err_buf, err_sz, LS_TR("отклонено на %s", "rejected by %s"), peer->alias);
        } else {
            snprintf(err_buf, err_sz, "HTTP %d", resp.status_code);
        }
        http_client_resp_free(&resp);
        return false;
    }

    JDoc *doc = json_parse(resp.body, resp.body_len);
    http_client_resp_free(&resp);
    if (!doc || !doc->root || doc->root->type != J_OBJECT) {
        json_free(doc);
        snprintf(err_buf, err_sz, "%s",
                 LS_TR("некорректный ответ prepare-upload", "invalid prepare-upload response"));
        return false;
    }

    const char *sid = jstr(jobj_get(doc->root, "sessionId"));
    const JVal *tokens = jobj_get(doc->root, "files");
    if (!sid || !*sid || !tokens || tokens->type != J_OBJECT) {
        json_free(doc);
        snprintf(err_buf, err_sz, "%s", LS_TR("пустой sessionId", "empty sessionId"));
        return false;
    }

    if (use_notify) {
        char body[256];
        snprintf(body, sizeof(body),
                 LS_TR("Отправка %d шт. на %s…", "Sending %d files to %s..."),
                 list->count, peer->alias);
        *notify_id = ls_notify_status(*notify_id, "send-to-symbolic", "LocalSend", body, true);
    }

    bool all_ok = true;
    for (int i = 0; i < list->count; i++) {
        const TxFile *f = &list->items[i];
        const char *tok = jstr(jobj_get(tokens, f->id));
        if (!tok || !*tok) continue;

        ls_file_t file = ls_open_read_seq(f->abs_path);
        if (!ls_file_valid(file)) {
            snprintf(err_buf, err_sz,
                     LS_TR("не удалось открыть %.200s", "failed to open %.200s"),
                     f->rel_name);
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
        bool uok = !qsb.oom && http_client_upload_file(crypto, require_trusted, peer->ip, peer->port,
                                                       qsb.data, file, f->size, 30000, &status, err_buf, err_sz);
        sbuf_free(&qsb);
        ls_file_close(file);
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

/* ---- Subcommands ---- */

static int cmd_status(LsCrypto *crypto, const char *sock_path) {
    ls_trust_reload(crypto);
    int h_sent = 0, h_recv = 0, h_fail = 0;
    ls_history_stats(crypto, &h_sent, &h_recv, &h_fail);
    bool auto_en = false;
    char auto_detail[512] = "";
    ls_autostart_status(&auto_en, auto_detail, sizeof(auto_detail));

    char fail_buf[48] = "";
    if (h_fail > 0) {
        snprintf(fail_buf, sizeof(fail_buf), LS_TR(" · ошибок: %d", " · failed: %d"), h_fail);
    }

    char *raw = ls_ipc_query(sock_path, "STATUS");
    if (!raw) {
        ls_printf(LS_TR("Демон localsend-lite не запущен (%s)\n",
                        "localsend-lite daemon is not running (%s)\n"),
                  sock_path);
        ls_printf(LS_TR("Отпечаток: %s · доверенных устройств: %d\n",
                        "Fingerprint: %s · trusted devices: %d\n"),
                  crypto->fingerprint, crypto->trusted_count);
        ls_printf(LS_TR("Автозапуск: %s · история: отправлено %d · принято %d%s\n",
                        "Autostart: %s · history: sent %d · received %d%s\n"),
                  auto_en ? LS_TR("включён", "enabled") : LS_TR("выключен", "disabled"),
                  h_sent, h_recv, fail_buf);
        return 1;
    }
    JDoc *doc = json_parse(raw, strlen(raw));
    free(raw);
    if (!doc || !doc->root) {
        json_free(doc);
        ls_eprintf("%s\n", LS_TR("send: некорректный ответ STATUS", "send: invalid STATUS response"));
        return 1;
    }
    int64_t pid = jint(jobj_get(doc->root, "pid"), 0);
    const char *alias = jstr(jobj_get(doc->root, "alias"));
    const char *model = jstr(jobj_get(doc->root, "model"));
    int64_t port = jint(jobj_get(doc->root, "port"), LS_DEFAULT_PORT);
    const char *dir = jstr(jobj_get(doc->root, "dir"));
    const char *fp = jstr(jobj_get(doc->root, "fingerprint"));
    const char *mem_from_daemon = jstr(jobj_get(doc->root, "memory"));
    int64_t peers = jint(jobj_get(doc->root, "peers"), 0);
    int64_t trusted = jint(jobj_get(doc->root, "trusted"), crypto->trusted_count);
    bool pairing = jbool(jobj_get(doc->root, "pairing"), false);
    bool guest = jbool(jobj_get(doc->root, "guest"), false);
    char def_alias[128];
    ls_default_alias(def_alias, sizeof(def_alias));

    ls_printf(LS_TR("Статус: активен (PID %lld) · режим: stealth mTLS%s%s\n",
                    "Status: active (PID %lld) · mode: stealth mTLS%s%s\n"),
              (long long)pid,
              pairing ? LS_TR(" [ОЖИДАНИЕ ПРИВЯЗКИ]", " [PAIRING]") : "",
              guest ? LS_TR(" [ГОСТЕВОЙ ДОСТУП]", " [GUEST]") : "");
    ls_printf(LS_TR("Устройство: %s (%s) · порт %lld · доверенных: %lld · активных пиров: %lld\n",
                    "Device: %s (%s) · port %lld · trusted: %lld · active peers: %lld\n"),
              (alias && *alias) ? alias : def_alias,
              (model && *model) ? model : "Desktop",
              (long long)port, (long long)trusted, (long long)peers);
    ls_printf(LS_TR("Папка приёма: %s\n", "Receive dir: %s\n"), dir ? dir : "-");
    ls_printf(LS_TR("Отпечаток: %s\n", "Fingerprint: %s\n"), fp ? fp : crypto->fingerprint);
    ls_printf(LS_TR("Автозапуск: %s · история: отправлено %d · принято %d%s\n",
                    "Autostart: %s · history: sent %d · received %d%s\n"),
              auto_en ? LS_TR("включён", "enabled") : LS_TR("выключен", "disabled"),
              h_sent, h_recv, fail_buf);

    char mem_local[128] = "";
    const char *mem_show = (mem_from_daemon && *mem_from_daemon) ? mem_from_daemon : NULL;
    if (!mem_show && pid > 0 && ls_get_memory_summary(pid, false, mem_local, sizeof(mem_local))) {
        mem_show = mem_local;
    }
    if (mem_show && *mem_show) {
        ls_printf(LS_TR("ОЗУ демона: %s\n", "Daemon memory: %s\n"), mem_show);
    }

    json_free(doc);
    return 0;
}

static int cmd_peers(LsCrypto *crypto, const char *sock_path) {
    PeerInfo list[LS_MAX_PEERS];
    int count = 0;

    char *raw = ls_ipc_query(sock_path, "PEERS");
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
        ls_printf("%s\n", LS_TR("Доверенные устройства в сети сейчас не отвечают.",
                                "No trusted devices responding on the network."));
        return 0;
    }
    ls_sort_peers_by_usage(crypto, list, count);
    for (int i = 0; i < count; i++) {
        const PeerInfo *p = &list[i];
        int64_t cnt = ls_usage_get(crypto, p->fingerprint);
        ls_printf(LS_TR("%d) %s\t%s:%u\tmTLS\t%s\t%s\tотправок: %lld\n",
                        "%d) %s\t%s:%u\tmTLS\t%s\t%s\tsent: %lld\n"),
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
        ls_printf(LS_TR("Список доверенных устройств пуст (%s). Выполни `send pair` для привязки.\n",
                        "Trusted devices list is empty (%s). Run `send pair` to pair a device.\n"),
                  crypto->trusted_path);
        return 0;
    }
    ls_printf(LS_TR("Доверенные устройства (%s):\n", "Trusted devices (%s):\n"), crypto->trusted_path);
    for (int i = 0; i < crypto->trusted_count; i++) {
        int64_t cnt = ls_usage_get(crypto, crypto->trusted[i].fp);
        ls_printf(LS_TR("  %s  %s  (отправок: %lld)\n",
                        "  %s  %s  (sent: %lld)\n"),
                  crypto->trusted[i].fp,
                  crypto->trusted[i].label[0] ? crypto->trusted[i].label : "-",
                  (long long)cnt);
    }
    return 0;
}

static void resolve_daemon_alias(const char *sock_path, char *out, size_t out_sz) {
    ls_default_alias(out, out_sz);
    char *sraw = ls_ipc_query(sock_path, "STATUS");
    if (!sraw) return;
    JDoc *doc = json_parse(sraw, strlen(sraw));
    free(sraw);
    if (doc && doc->root) {
        const char *a = jstr(jobj_get(doc->root, "alias"));
        if (a && *a) snprintf(out, out_sz, "%s", a);
    }
    json_free(doc);
}

static int cmd_pair(const char *sock_path) {
    char *resp = ls_ipc_query(sock_path, "PAIR");
    if (!resp) {
        ls_eprintf("%s\n", LS_TR("send: демон localsend-lite не запущен (запусти `send start` или `send install`)",
                                 "send: localsend-lite daemon is not running (run `send start` or `send install`)"));
        return 1;
    }
    bool ok = (strncmp(resp, "OK", 2) == 0);
    free(resp);
    if (!ok) {
        ls_eprintf("%s\n", LS_TR("send: не удалось включить режим привязки",
                                 "send: failed to enable pairing mode"));
        return 1;
    }
    char def_alias[128];
    resolve_daemon_alias(sock_path, def_alias, sizeof(def_alias));
    ls_printf(LS_TR("Привязка включена на 3 минуты.\n"
                    "Откройте LocalSend на новом устройстве или отправьте любой файл на \"%s\".\n",
                    "Pairing window open for 3 minutes.\n"
                    "Open LocalSend on the new device or send any file to \"%s\".\n"),
              def_alias);
#ifdef _WIN32
    ls_printf("%s\n", LS_TR("Если появится запрос Брандмауэра Windows — разреши доступ для send.exe.",
                            "If Windows Firewall prompts, allow access for send.exe on your network."));
#endif
    return 0;
}

static int cmd_guest(const char *sock_path, const char *arg) {
    char cmd[32];
    if (arg) {
        char *endp = NULL;
        long minutes = strtol(arg, &endp, 10);
        if (endp == arg || *endp != '\0' || minutes < 1) {
            ls_eprintf("%s\n", LS_TR("send guest: укажи число минут (1..15) или вызови без аргументов для вкл/выкл",
                                     "send guest: specify minutes (1..15) or omit to toggle"));
            return 2;
        }
        if (minutes > 15) minutes = 15;
        snprintf(cmd, sizeof(cmd), "GUEST %ld", minutes * 60);
    } else {
        snprintf(cmd, sizeof(cmd), "GUEST");
    }

    char *resp = ls_ipc_query(sock_path, cmd);
    if (!resp) {
        ls_eprintf("%s\n", LS_TR("send: демон localsend-lite не запущен (запусти `send start` или `send install`)",
                                 "send: localsend-lite daemon is not running (run `send start` or `send install`)"));
        return 1;
    }
    bool is_off = (strncmp(resp, "OFF", 3) == 0);
    bool is_on = (strncmp(resp, "ON", 2) == 0);
    long sec = 180;
    if (is_on && resp[2] == ' ') sec = strtol(resp + 3, NULL, 10);
    free(resp);
    if (!is_off && !is_on) {
        ls_eprintf("%s\n", LS_TR("send: не удалось переключить гостевой режим",
                                 "send: failed to toggle guest mode"));
        return 1;
    }
    if (is_off) {
        ls_printf("%s\n", LS_TR("Гостевой режим выключен.", "Guest mode disabled."));
    } else {
        char def_alias[128];
        resolve_daemon_alias(sock_path, def_alias, sizeof(def_alias));
        ls_printf(LS_TR("Гостевой режим включён на %ld мин без добавления в trusted.conf.\n"
                        "Имя в сети \"%s\". Текст от гостей сохраняется в файл.\n",
                        "Guest mode enabled for %ld min without modifying trusted.conf.\n"
                        "Visible as \"%s\". Guest text messages are saved to a file.\n"),
                  sec / 60, def_alias);
    }
    return 0;
}

static int cmd_untrust(LsCrypto *crypto, const char *sock_path, const char *query) {
    int removed = ls_remove_trusted(crypto, query);
    if (removed == 0) {
        ls_printf(LS_TR("Совпадений для «%s» в доверенных не найдено.\n",
                        "No trusted devices matching \"%s\".\n"),
                  query);
        return 1;
    }
    char *resp = ls_ipc_query(sock_path, "RELOAD");
    free(resp);
    ls_printf(LS_TR("Удалено из доверенных: %d\n", "Removed from trusted list: %d\n"), removed);
    return 0;
}

static int cmd_stop(const char *sock_path) {
    char *chk = ls_ipc_query(sock_path, "STATUS");
    if (!chk) {
        ls_printf("%s\n", LS_TR("Демон localsend-lite уже остановлен.",
                                "localsend-lite daemon is not running."));
        return 0;
    }
    free(chk);
    if (!ls_stop_daemon_sync(sock_path, 4000)) {
        ls_eprintf("%s\n", LS_TR("send: не удалось остановить демон",
                                 "send: failed to stop daemon"));
        return 1;
    }
    ls_printf("%s\n", LS_TR("Демон localsend-lite остановлен.",
                            "localsend-lite daemon stopped."));
    return 0;
}

static int cmd_history(LsCrypto *crypto, int argc, char **argv) {
    int limit = 20;
    bool only_sent = false;
    bool only_recv = false;
    bool only_fail = false;
    bool as_json = false;
    bool do_clear = false;

    for (int i = 2; i < argc; i++) {
        const char *a = argv[i];
        if (strcmp(a, "clear") == 0 || strcmp(a, "--clear") == 0) {
            do_clear = true;
        } else if (strcmp(a, "all") == 0 || strcmp(a, "--all") == 0) {
            limit = 0;
        } else if (strcmp(a, "--sent") == 0 || strcmp(a, "--out") == 0) {
            only_sent = true;
        } else if (strcmp(a, "--received") == 0 || strcmp(a, "--in") == 0) {
            only_recv = true;
        } else if (strcmp(a, "--failed") == 0) {
            only_fail = true;
        } else if (strcmp(a, "--json") == 0) {
            as_json = true;
        } else if ((strcmp(a, "-n") == 0 || strcmp(a, "--limit") == 0) && i + 1 < argc) {
            limit = atoi(argv[++i]);
        } else if (a[0] >= '0' && a[0] <= '9') {
            limit = atoi(a);
        }
    }

    if (do_clear) {
        if (!ls_history_clear(crypto)) {
            ls_eprintf("%s\n", LS_TR("send: не удалось очистить историю", "send: failed to clear history"));
            return 1;
        }
        ls_printf("%s\n", LS_TR("История отправок и приёмов очищена.",
                                "Transfer history cleared."));
        return 0;
    }

    LsHistoryEntry *items = NULL;
    int total = ls_history_load(crypto, &items);

    /* Filter matching entries */
    int *matched = total > 0 ? malloc((size_t)total * sizeof(int)) : NULL;
    int mcnt = 0;
    for (int i = 0; i < total && matched; i++) {
        bool is_in = (strcmp(items[i].dir, "in") == 0);
        if (only_sent && is_in) continue;
        if (only_recv && !is_in) continue;
        if (only_fail && items[i].ok) continue;
        matched[mcnt++] = i;
    }

    int start = (limit > 0 && mcnt > limit) ? (mcnt - limit) : 0;

    if (as_json) {
        SBuf sb;
        sbuf_init(&sb, 512);
        sbuf_append_ch(&sb, '[');
        for (int k = start; k < mcnt; k++) {
            if (k > start) sbuf_append_ch(&sb, ',');
            ls_history_entry_to_json(&items[matched[k]], &sb);
        }
        sbuf_append_cstr(&sb, "]\n");
        if (!sb.oom) ls_printf("%s", sb.data);
        sbuf_free(&sb);
        free(matched);
        free(items);
        return 0;
    }

    if (mcnt == 0) {
        ls_printf(LS_TR("История передач пуста (%s).\n",
                        "Transfer history is empty (%s).\n"),
                  crypto->history_path);
        free(matched);
        free(items);
        return 0;
    }

    ls_printf(LS_TR("История передач (%d из %d, %s):\n",
                    "Transfer history (%d of %d, %s):\n"),
              mcnt - start, mcnt, crypto->history_path);

    for (int k = start; k < mcnt; k++) {
        const LsHistoryEntry *e = &items[matched[k]];
        char ts_str[80] = "-";
        if (e->ts > 0) {
            struct tm tm_loc;
            if (ls_localtime((time_t)e->ts, &tm_loc)) {
                snprintf(ts_str, sizeof(ts_str), "%04d-%02d-%02d %02d:%02d",
                         tm_loc.tm_year + 1900, tm_loc.tm_mon + 1, tm_loc.tm_mday,
                         tm_loc.tm_hour, tm_loc.tm_min);
            }
        }
        bool is_in = (strcmp(e->dir, "in") == 0);
        const char *dir_lbl = is_in
            ? LS_TR("<- ПРИЁМ", "<- RECV ")
            : LS_TR("-> ОТПР ", "-> SENT ");
        const char *st_lbl = e->ok ? "OK " : "ERR";

        char sz_str[32];
        ls_format_bytes(e->bytes, sz_str, sizeof(sz_str));

        const char *disp_item = e->item;
        if (strcmp(e->item, "[text]") == 0) {
            disp_item = (strcmp(e->kind, "clip") == 0)
                ? LS_TR("[буфер обмена]", "[clipboard]")
                : LS_TR("[текст]", "[text]");
        }

        char peer_str[196];
        if (e->ip[0] && strcmp(e->peer, e->ip) != 0) {
            snprintf(peer_str, sizeof(peer_str), "%s (%s)", e->peer, e->ip);
        } else {
            snprintf(peer_str, sizeof(peer_str), "%s", e->peer[0] ? e->peer : "-");
        }

        if (e->ok) {
            ls_printf(" %s %s %s %-20s %s (%s)\n",
                      ts_str, dir_lbl, st_lbl, peer_str, disp_item, sz_str);
        } else {
            ls_printf(" %s %s %s %-20s %s (%s) [%s]\n",
                      ts_str, dir_lbl, st_lbl, peer_str, disp_item, sz_str,
                      e->err[0] ? e->err : "failed");
        }
    }

    free(matched);
    free(items);
    return 0;
}

static int cmd_autostart(int argc, char **argv) {
    const char *sub = (argc >= 3 && argv[2][0] != '-') ? argv[2] : "status";
    const char *extra_argv[16];
    int extra_argc = 0;
    bool no_start = false;

    for (int i = (argc >= 3 && argv[2][0] != '-') ? 3 : 2; i < argc; i++) {
        if (strcmp(argv[i], "--no-start") == 0) {
            no_start = true;
            continue;
        }
        if ((strcmp(argv[i], "--dir") == 0 || strcmp(argv[i], "--port") == 0 ||
             strcmp(argv[i], "--alias") == 0) && i + 1 < argc) {
            if (extra_argc + 2 <= 16) {
                extra_argv[extra_argc++] = argv[i];
                extra_argv[extra_argc++] = argv[i + 1];
            }
            i++;
        } else {
            ls_eprintf(LS_TR("send autostart: неизвестный или неполный флаг %s\n",
                             "send autostart: unknown or incomplete flag %s\n"),
                       argv[i]);
            return 2;
        }
    }

    char detail[640] = "";
    if (strcmp(sub, "on") == 0 || strcmp(sub, "enable") == 0) {
        if (!ls_autostart_enable(extra_argc, extra_argv, detail, sizeof(detail))) {
            ls_eprintf(LS_TR("send: не удалось включить автозапуск (%s)\n",
                             "send: failed to enable autostart (%s)\n"),
                       detail[0] ? detail : "error");
            return 1;
        }
        ls_printf(LS_TR("Автозапуск включён: %s\n", "Autostart enabled: %s\n"), detail);
#ifdef _WIN32
        if (!no_start) {
            char sock_path[512];
            ls_default_sock_path(sock_path, sizeof(sock_path));
            char *alive = ls_ipc_query(sock_path, "STATUS");
            if (alive) {
                free(alive);
            } else {
                char *bg_argv[24];
                int bg_argc = 0;
                bg_argv[bg_argc++] = argv[0];
                bg_argv[bg_argc++] = "daemon";
                int skip_idx = bg_argc;
                bg_argv[bg_argc++] = "--background";
                for (int k = 0; k < extra_argc && bg_argc < 23; k++) {
                    bg_argv[bg_argc++] = (char *)extra_argv[k];
                }
                bg_argv[bg_argc] = NULL;
                int64_t bg_pid = 0;
                if (ls_spawn_background_daemon(bg_argc, bg_argv, skip_idx, &bg_pid)) {
                    bool ready = false;
                    for (int w = 0; w < 100; w++) {
                        char *probe = ls_ipc_query(sock_path, "STATUS");
                        if (probe) {
                            free(probe);
                            ready = true;
                            break;
                        }
                        ls_sleep_ms(50);
                    }
                    if (ready) {
                        ls_printf(LS_TR("Фоновый приёмник запущен (PID %lld).\n",
                                        "Background receiver started (PID %lld).\n"),
                                  (long long)bg_pid);
                    } else {
                        ls_eprintf(LS_TR("Предупреждение: фоновый процесс (PID %lld) не отвечает — возможно, порт занят.\n",
                                         "Warning: background receiver (PID %lld) did not respond — port may be in use.\n"),
                                   (long long)bg_pid);
                    }
                }
            }
        }
#else
        (void)no_start;
#endif
        return 0;
    }

    if (strcmp(sub, "off") == 0 || strcmp(sub, "disable") == 0) {
        if (!ls_autostart_disable(detail, sizeof(detail))) {
            ls_eprintf(LS_TR("send: не удалось выключить автозапуск (%s)\n",
                             "send: failed to disable autostart (%s)\n"),
                       detail[0] ? detail : "error");
            return 1;
        }
        ls_printf(LS_TR("Автозапуск выключен: %s\n", "Autostart disabled: %s\n"), detail);
        return 0;
    }

    if (strcmp(sub, "status") == 0) {
        bool en = false;
        ls_autostart_status(&en, detail, sizeof(detail));
        ls_printf(LS_TR("Автозапуск: %s (%s)\n", "Autostart: %s (%s)\n"),
                  en ? LS_TR("включён", "enabled") : LS_TR("выключен", "disabled"),
                  detail);
        return 0;
    }

    ls_eprintf("%s\n", LS_TR("Использование: send autostart [on|off|status] [--dir DIR] [--port N] [--alias NAME]",
                             "Usage: send autostart [on|off|status] [--dir DIR] [--port N] [--alias NAME]"));
    return 2;
}

static int cmd_install_ex(int argc, char **argv, char *installed_out, size_t installed_sz) {
    const char *extra_argv[16];
    int extra_argc = 0;
    for (int i = 2; i < argc; i++) {
        if ((strcmp(argv[i], "--dir") == 0 || strcmp(argv[i], "--port") == 0 ||
             strcmp(argv[i], "--alias") == 0) && i + 1 < argc) {
            if (extra_argc + 2 <= 16) {
                extra_argv[extra_argc++] = argv[i];
                extra_argv[extra_argc++] = argv[i + 1];
            }
            i++;
        } else {
            ls_eprintf(LS_TR("send install: неизвестный или неполный флаг %s\n",
                             "send install: unknown or incomplete flag %s\n"),
                       argv[i]);
            return 2;
        }
    }
    char installed[1024] = "", detail[640] = "";
    if (!ls_install_self(extra_argc, extra_argv, installed, sizeof(installed), detail, sizeof(detail))) {
        ls_eprintf(LS_TR("send: ошибка установки (%s)\n", "send: install failed (%s)\n"),
                   detail[0] ? detail : "error");
        return 1;
    }
    if (installed_out && installed_sz) snprintf(installed_out, installed_sz, "%s", installed);
    ls_printf(LS_TR("Установлено: %s\n", "Installed: %s\n"), installed);
    if (detail[0]) ls_printf("%s\n", detail);
#ifdef _WIN32
    ls_printf("%s\n", LS_TR("Готово! Скачанную папку можно удалить. В новом окне cmd/PowerShell команда `send` доступна везде.",
                            "Done! You can delete the downloaded folder. Open a new cmd/PowerShell window to run `send` anywhere."));
#else
    ls_printf("%s\n", LS_TR("Готово! Скачанную папку можно удалить и запускать `send` из любого каталога.",
                            "Done! You can delete the downloaded folder and run `send` from any directory."));
#endif
    return 0;
}

static int cmd_install(int argc, char **argv) {
    return cmd_install_ex(argc, argv, NULL, 0);
}

static int cmd_uninstall(void) {
    char detail[640] = "";
    if (!ls_uninstall_self(detail, sizeof(detail))) {
        ls_eprintf(LS_TR("send: ошибка удаления (%s)\n", "send: uninstall failed (%s)\n"),
                   detail[0] ? detail : "error");
        return 1;
    }
    ls_printf(LS_TR("Удалено: %s\n", "Uninstalled: %s\n"), detail);
    return 0;
}

static void print_usage(void) {
    if (ls_is_ru()) {
        ls_printf(
            "Использование:\n"
            "  send <путь...> [--to <имя|ip>] [--wait <сек>] [--guest] [--notify]\n"
            "  send -t 'текст' [--to <имя|ip>] [--wait <сек>] [--guest] [--notify]\n"
            "  send -c                 отправить буфер обмена (текст, файлы, PNG)\n"
            "  send history [N|clear]  история передач (--sent, --received, --json)\n"
            "  send peers              доверенные устройства (по частоте отправок)\n"
            "  send status             статус демона, автозапуск, история и ОЗУ\n"
            "  send trust              список доверенных сертификатов (trusted.conf)\n"
            "  send pair               привязать новое устройство (окно 3 мин)\n"
            "  send guest [мин]        временный приём без привязки (3..15 мин)\n"
            "  send untrust <имя>      удалить устройство из доверенных\n"
            "  send install / uninstall установить в PATH + автозапуск / удалить\n"
            "  send autostart [on|off] автозапуск фонового приёмника при входе\n"
            "  send start / stop       запустить или остановить приёмник в фоне\n"
            "  send daemon [-d]        запустить приёмник (--port, --dir, --alias)\n"
            "Флаг --guest позволяет разово отправить файл чужому устройству.\n");
    } else {
        ls_printf(
            "Usage:\n"
            "  send <path...> [--to <alias|ip>] [--wait <sec>] [--guest] [--notify]\n"
            "  send -t 'text' [--to <alias|ip>] [--wait <sec>] [--guest] [--notify]\n"
            "  send -c                 send clipboard (text, files, or PNG image)\n"
            "  send history [N|clear]  transfer history (--sent, --received, --json)\n"
            "  send peers              list online trusted devices (by usage)\n"
            "  send status             daemon status, autostart, history, and RAM\n"
            "  send trust              list trusted fingerprints (trusted.conf)\n"
            "  send pair               pair a new device (3-minute window)\n"
            "  send guest [min]        toggle temporary untrusted receive (3..15m)\n"
            "  send untrust <name>     remove matching entries from trusted.conf\n"
            "  send install / uninstall install into PATH + autostart / uninstall\n"
            "  send autostart [on|off] manage login autostart (Run/launchd/systemd)\n"
            "  send start / stop       start or stop background receiver\n"
            "  send daemon [-d]        run receiver (--port, --dir, --alias)\n"
            "Note: --guest sends once to an unpaired device without pairing.\n");
    }
}

static int run_interactive_launcher(const char *argv0, bool just_installed) {
    ls_chdir_safe_dir();
    char sock_path[512];
    ls_default_sock_path(sock_path, sizeof(sock_path));

    ls_printf("LocalSend Lite\n\n");
    if (just_installed) {
        ls_printf("%s\n\n", LS_TR(
            "Установка завершена! Это окно работает из установленной копии.\n"
            "Скачанную папку теперь можно безопасно удалить.",
            "Installation complete! This window is running from the installed copy.\n"
            "You can safely delete the downloaded folder now."));
    }
    print_usage();

    LsCrypto crypto;
    bool has_crypto = ls_crypto_init(&crypto, false, false);
    if (has_crypto) {
        ls_printf("\n");
        cmd_status(&crypto, sock_path);
    }

    while (true) {
        ls_printf(LS_TR(
            "\nДействия:\n"
            "  1) Установить `send` в систему (PATH + автозапуск + запуск в фоне)\n"
            "  2) Привязать устройство (pair, 3 мин)\n"
            "  3) Гостевой режим (guest, вкл/выкл)\n"
            "  4) История передач (history)\n"
            "  5) Показать статус (status)\n"
            "  6) Очистить историю передач (history clear)\n"
            "  7) Удалить из системы и автозапуска (uninstall)\n"
            "  Enter) Выход\n"
            "Выбор: ",
            "\nQuick actions:\n"
            "  1) Install `send` globally (PATH + autostart + start receiver)\n"
            "  2) Pair a new device (3 min window)\n"
            "  3) Toggle guest receive mode (3 min)\n"
            "  4) Show transfer history\n"
            "  5) Show status\n"
            "  6) Clear transfer history\n"
            "  7) Uninstall (remove PATH, autostart, and binary)\n"
            "  Enter) Exit\n"
            "Choice: "));

        char line[64];
        if (!ls_readline(line, sizeof(line))) break;
        char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '\0' || *p == '\r' || *p == '\n' || *p == '0' || *p == 'q' || *p == 'Q') {
            break;
        }
        ls_printf("\n");
        if (*p == '1') {
            char installed_path[1024] = "";
            char *a[] = { (char *)argv0, "install", NULL };
            if (cmd_install_ex(2, a, installed_path, sizeof(installed_path)) == 0 &&
                installed_path[0] && ls_handoff_to_installed_launcher(installed_path)) {
                break;
            }
        } else if (*p == '2') {
            cmd_pair(sock_path);
        } else if (*p == '3') {
            cmd_guest(sock_path, NULL);
        } else if (*p == '4' && has_crypto) {
            char *a[] = { (char *)argv0, "history", "20", NULL };
            cmd_history(&crypto, 3, a);
        } else if (*p == '5' && has_crypto) {
            cmd_status(&crypto, sock_path);
        } else if (*p == '6' && has_crypto) {
            char *a[] = { (char *)argv0, "history", "clear", NULL };
            cmd_history(&crypto, 3, a);
        } else if (*p == '7') {
            if (cmd_uninstall() == 0) {
#ifdef _WIN32
                ls_printf("%s", LS_TR("\nНажми Enter, чтобы завершить удаление и закрыть окно...",
                                      "\nPress Enter to finish uninstall and close this window..."));
                char wait_buf[32];
                ls_readline(wait_buf, sizeof(wait_buf));
                break;
#endif
            }
        } else {
            ls_printf("%s\n", LS_TR("Введи цифру 1-7 или Enter для выхода.",
                                    "Enter 1-7 or press Enter to exit."));
        }
    }

    if (has_crypto) ls_crypto_free(&crypto);
    return 0;
}

int ls_client_main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "--launcher-installed") == 0) {
        return run_interactive_launcher(argv[0], true);
    }
    if (argc < 2) {
        if (ls_launched_standalone_console()) {
            return run_interactive_launcher(argv[0], false);
        }
        print_usage();
        return 1;
    }

    if (strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "help") == 0) {
        print_usage();
        return 0;
    }

    if (strcmp(argv[1], "install") == 0) {
        return cmd_install(argc, argv);
    }

    if (strcmp(argv[1], "uninstall") == 0) {
        return cmd_uninstall();
    }

    if (strcmp(argv[1], "autostart") == 0) {
        return cmd_autostart(argc, argv);
    }

    if (strcmp(argv[1], "history") == 0) {
        LsCrypto crypto;
        if (!ls_crypto_init(&crypto, false, false)) {
            ls_eprintf("%s\n", LS_TR("send: ошибка инициализации конфигурации",
                                     "send: failed to initialize configuration"));
            return 1;
        }
        int r = cmd_history(&crypto, argc, argv);
        ls_crypto_free(&crypto);
        return r;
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
                ls_eprintf(LS_TR("send: нужен аргумент для %s\n", "send: missing argument for %s\n"), a);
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

    if (!text_arg && !from_clip && pos_cnt == 1 && strcmp(pos_args[0], "stop") == 0) {
        return cmd_stop(sock_path);
    }

    LsCrypto crypto;
    if (!ls_crypto_init(&crypto, false, true)) {
        ls_eprintf("%s\n", LS_TR("send: ошибка инициализации TLS", "send: failed to initialize TLS"));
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
    char temp_clip_file[512] = "";
    LsClipData clip_data = { 0 };

    if (from_clip) {
        if (ls_clipboard_read(&clip_data)) {
            if (clip_data.kind == LS_CLIP_PNG && clip_data.len > 0) {
                time_t t = time(NULL);
                struct tm tm_loc;
                memset(&tm_loc, 0, sizeof(tm_loc));
                ls_localtime(t, &tm_loc);
                char clip_name[64];
                snprintf(clip_name, sizeof(clip_name),
                         "clipboard_%04d%02d%02d_%02d%02d%02d.png",
                         tm_loc.tm_year + 1900, tm_loc.tm_mon + 1, tm_loc.tm_mday,
                         tm_loc.tm_hour, tm_loc.tm_min, tm_loc.tm_sec);
                if (ls_create_temp_png(clip_data.data, clip_data.len,
                                       temp_clip_file, sizeof(temp_clip_file))) {
                    txlist_add(&list, temp_clip_file, clip_name, (int64_t)clip_data.len);
                }
            } else if (clip_data.kind == LS_CLIP_FILES && clip_data.data) {
                char *save = NULL;
                for (char *ln = ls_strtok_r(clip_data.data, "\r\n", &save);
                     ln; ln = ls_strtok_r(NULL, "\r\n", &save)) {
                    if (*ln) {
                        const char *one[1] = { ln };
                        collect_inputs(&list, 1, one, 0);
                    }
                }
            } else if (clip_data.kind == LS_CLIP_TEXT && clip_data.data && clip_data.len > 0) {
                text_arg = clip_data.data;
            }
        }
        if (!text_arg && list.count == 0) {
            const char *emsg = LS_TR("буфер обмена пуст", "clipboard is empty");
            ls_eprintf("send: %s\n", emsg);
            if (use_notify) {
                ls_notify_status(0, "dialog-warning-symbolic", "LocalSend",
                                 LS_TR("Буфер обмена пуст", "Clipboard is empty"), false);
            }
            ls_clip_data_free(&clip_data);
            ls_crypto_free(&crypto);
            return 1;
        }
    } else if (!text_arg) {
        if (pos_cnt == 0 || !collect_inputs(&list, pos_cnt, pos_args, 0)) {
            if (pos_cnt == 0) print_usage();
            if (use_notify) {
                ls_notify_status(0, "dialog-error-symbolic", "LocalSend",
                                 LS_TR("Нет файлов для отправки", "No files to send"), false);
            }
            free(list.items);
            ls_crypto_free(&crypto);
            return 1;
        }
    }

    uint32_t notify_id = 0;
    PeerInfo peer;
    bool cancelled = false;
    bool pairing_active = (!guest_mode && daemon_is_pairing(sock_path));
    if (!resolve_target_peer(&crypto, sock_path, to_filter, wait_sec, guest_mode, pairing_active,
                             use_notify, &notify_id, &peer, &cancelled)) {
        if (cancelled) {
            ls_printf("%s\n", LS_TR("Отправка отменена.", "Transfer cancelled."));
        } else {
            const char *msg = guest_mode
                ? LS_TR("Устройство не найдено. Открой LocalSend на устройстве.",
                        "Device not found. Open LocalSend on the target device.")
                : LS_TR("Доверенное устройство не найдено. Открой LocalSend на телефоне.",
                        "Trusted device not found. Open LocalSend on your device.");
            ls_eprintf("send: %s\n", msg);
            if (use_notify) ls_notify_status(notify_id, "dialog-error-symbolic", "LocalSend", msg, false);
        }
        if (temp_clip_file[0]) ls_unlink_file(temp_clip_file);
        ls_clip_data_free(&clip_data);
        free(list.items);
        ls_crypto_free(&crypto);
        return 1;
    }

    char err_buf[256] = "";
    bool ok = false;
    bool peer_trusted = ls_is_trusted_fp(&crypto, peer.fingerprint);
    bool newly_paired = false;
    char paired_label[128] = "";
    if (!guest_mode && pairing_active && !peer_trusted && ls_is_valid_hex64(peer.fingerprint)) {
        if (peer.alias[0] && peer.device_model[0]) {
            snprintf(paired_label, sizeof(paired_label), "%.60s (%.60s)", peer.alias, peer.device_model);
        } else {
            snprintf(paired_label, sizeof(paired_label), "%.120s", peer.alias[0] ? peer.alias : "Paired Device");
        }
        newly_paired = true;
    }
    bool require_trusted = !(guest_mode || pairing_active);
    if (text_arg) {
        ok = send_text_to_peer(&crypto, &peer, require_trusted, text_arg, err_buf, sizeof(err_buf));
        record_client_history(&crypto, from_clip ? "clip" : "text", ok, &peer,
                              1, (int64_t)strlen(text_arg), "[text]", ok ? "" : err_buf);
        if (ok) {
            if (newly_paired && ls_add_trusted_fp(&crypto, peer.fingerprint, paired_label)) {
                peer_trusted = true;
                char *pdone = ls_ipc_query(sock_path, "PAIR_DONE");
                free(pdone);
                ls_printf(LS_TR("Привязано устройство: %s\n", "Paired device: %s\n"), paired_label);
            }
            if (peer_trusted) ls_usage_increment(&crypto, peer.fingerprint);
            ls_printf(LS_TR("Отправлено сообщение на %s (%s)\n", "Sent text message to %s (%s)\n"),
                      peer.alias, peer.ip);
            if (use_notify) {
                char msg[256];
                snprintf(msg, sizeof(msg),
                         LS_TR("Текст отправлен на %s", "Text sent to %s"), peer.alias);
                ls_notify_status(notify_id, "emblem-ok-symbolic", "LocalSend", msg, false);
            }
        }
    } else {
        ok = send_files_to_peer(&crypto, &peer, require_trusted, &list, use_notify, &notify_id, err_buf, sizeof(err_buf));
        char hist_item[256];
        if (list.count == 1) {
            snprintf(hist_item, sizeof(hist_item), "%.255s", list.items[0].rel_name);
        } else {
            snprintf(hist_item, sizeof(hist_item), "%.220s (+%d)", list.items[0].rel_name, list.count - 1);
        }
        record_client_history(&crypto,
                              from_clip ? "clip" : (list.count > 1 ? "files" : "file"),
                              ok, &peer, list.count, list.total_bytes, hist_item, ok ? "" : err_buf);
        if (ok) {
            if (newly_paired && ls_add_trusted_fp(&crypto, peer.fingerprint, paired_label)) {
                peer_trusted = true;
                char *pdone = ls_ipc_query(sock_path, "PAIR_DONE");
                free(pdone);
                ls_printf(LS_TR("Привязано устройство: %s\n", "Paired device: %s\n"), paired_label);
            }
            if (peer_trusted) ls_usage_increment(&crypto, peer.fingerprint);
            char sz_str[32];
            ls_format_bytes(list.total_bytes, sz_str, sizeof(sz_str));
            ls_printf(LS_TR("Отправлено на %s (%s): %d шт., %s\n",
                            "Sent to %s (%s): %d file(s), %s\n"),
                      peer.alias, peer.ip, list.count, sz_str);
            if (use_notify) {
                char msg[256];
                if (list.count == 1) {
                    snprintf(msg, sizeof(msg), "%.160s (%s) -> %.48s", list.items[0].rel_name, sz_str, peer.alias);
                } else {
                    snprintf(msg, sizeof(msg),
                             LS_TR("Файлов: %d (%s) -> %s", "%d files (%s) -> %s"),
                             list.count, sz_str, peer.alias);
                }
                ls_notify_status(notify_id, "emblem-ok-symbolic",
                                 LS_TR("Отправлено", "Sent"), msg, false);
            }
        }
    }

    if (!ok) {
        const char *fallback_err = LS_TR("передача не удалась", "transfer failed");
        ls_eprintf(LS_TR("send: ошибка: %s\n", "send: error: %s\n"),
                   err_buf[0] ? err_buf : fallback_err);
        if (use_notify) {
            ls_notify_status(notify_id, "dialog-error-symbolic", "LocalSend",
                             err_buf[0] ? err_buf : fallback_err, false);
        }
    }

    if (temp_clip_file[0]) ls_unlink_file(temp_clip_file);
    ls_clip_data_free(&clip_data);
    free(list.items);
    ls_crypto_free(&crypto);
    return ok ? 0 : 1;
}
