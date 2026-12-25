#pragma once

#include "platform.h"

#include <openssl/ssl.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

#define LS_DEFAULT_PORT 53317
#define LS_MCAST_ADDR "224.0.0.167"
#define LS_PROTO_VERSION "2.1"
#define LS_IO_BUF_SIZE (128 * 1024)
#define LS_MAX_PEERS 32
#define LS_MAX_SESSIONS 4
#define LS_MAX_FILES 16384
#define LS_MAX_TRUSTED 64
#define LS_HISTORY_MAX_ENTRIES 500
#define LS_CLIP_MAX_BYTES (64 * 1024)
#define LS_DEFAULT_MAX_UPLOAD_BYTES ((int64_t)16 * 1024 * 1024 * 1024)

/* ---- String buffer (sbuf) ---- */
typedef struct {
    char *data;
    size_t len;
    size_t cap;
    bool oom;
} SBuf;

void sbuf_init(SBuf *sb, size_t initial_cap);
void sbuf_free(SBuf *sb);
void sbuf_append(SBuf *sb, const char *s, size_t n);
void sbuf_append_cstr(SBuf *sb, const char *s);
void sbuf_append_ch(SBuf *sb, char c);
void sbuf_appendf(SBuf *sb, const char *fmt, ...) LS_PRINTF_FMT(2, 3);
void json_append_escaped(SBuf *sb, const char *s);

/* ---- Minimal arena JSON parser (RFC 8259) ---- */
typedef enum {
    J_NULL = 0,
    J_BOOL,
    J_INT,
    J_DOUBLE,
    J_STR,
    J_ARRAY,
    J_OBJECT
} JType;

typedef struct JVal JVal;

typedef struct {
    char *key;
    JVal *val;
} JKV;

struct JVal {
    JType type;
    union {
        bool b;
        int64_t i;
        double d;
        char *s;
        struct {
            JVal **items;
            size_t count;
        } arr;
        struct {
            JKV *items;
            size_t count;
        } obj;
    } u;
};

typedef struct JArenaBlock JArenaBlock;
typedef struct {
    JArenaBlock *head;
    JVal *root;
} JDoc;

JDoc *json_parse(const char *src, size_t len);
void json_free(JDoc *doc);
const JVal *jobj_get(const JVal *obj, const char *key);
const char *jstr(const JVal *v);
int64_t jint(const JVal *v, int64_t fallback);
bool jbool(const JVal *v, bool fallback);

/* ---- Crypto, identity, Zero-Trust whitelist & Transfer History ---- */
typedef struct {
    char fp[65];
    char label[128];
} TrustedEntry;

typedef struct {
    int64_t ts;
    char dir[8];      /* "out" or "in" */
    char kind[16];    /* "file", "files", "text", "clip" */
    bool ok;
    char peer[128];
    char ip[64];
    char fp[65];
    int count;
    int64_t bytes;
    char item[256];   /* filename, "first (+N)", or "[text]" */
    char err[128];
} LsHistoryEntry;

typedef struct {
    char config_dir[512];
    char cert_path[560];
    char key_path[560];
    char last_peer_path[560];
    char trusted_path[560];
    char usage_path[560];
    char history_path[560];
    char alias_path[560];
    char fingerprint[65]; /* 64 uppercase hex + NUL */
    SSL_CTX *server_ctx;
    SSL_CTX *client_ctx;
    TrustedEntry trusted[LS_MAX_TRUSTED];
    int trusted_count;
    int64_t trusted_mtime_sec;
    int64_t trusted_mtime_nsec;
    uint64_t trusted_file_id;
} LsCrypto;

bool ls_crypto_init(LsCrypto *c, bool need_server_ctx, bool need_client_ctx);
void ls_crypto_free(LsCrypto *c);
SSL_CTX *ls_make_client_ctx(const LsCrypto *c);
void ls_random_hex(char *out, size_t nbytes);
void ls_sha256_hex_lower(const uint8_t hash[32], char out[65]);
bool ls_is_valid_hex64(const char *s);
void ls_trust_reload(LsCrypto *c);
void ls_trust_bootstrap(LsCrypto *c);
bool ls_is_trusted_fp(LsCrypto *c, const char *fp);
bool ls_add_trusted_fp(LsCrypto *c, const char *fp, const char *label);
int ls_remove_trusted(LsCrypto *c, const char *query);
bool ls_peer_cert_fingerprint(SSL *ssl, char out_hex[65]);
int64_t ls_usage_get(const LsCrypto *c, const char *fp);
bool ls_usage_increment(const LsCrypto *c, const char *fp);

bool ls_history_append(const LsCrypto *c, const LsHistoryEntry *e);
int ls_history_load(const LsCrypto *c, LsHistoryEntry **out_items);
bool ls_history_clear(const LsCrypto *c);
void ls_history_stats(const LsCrypto *c, int *out_sent, int *out_recv, int *out_failed);
void ls_history_entry_to_json(const LsHistoryEntry *e, SBuf *sb);

/* ---- Networking & HTTP/1.1 ---- */
int ls_list_lan_ifaces(LanIface *out, int max_ifaces);
ls_sock_t ls_tcp_listen(uint16_t port, bool loopback_only);
ls_sock_t ls_udp_open(uint16_t port, bool loopback_only);
int ls_udp_sync_mcast(ls_sock_t udp_sock, bool loopback_only, LanIface *joined,
                      int *joined_count, int max_joined, bool force_rejoin);
void ls_udp_send_mcast(ls_sock_t udp_sock, uint16_t port, const char *data, size_t len, bool loopback_only);
void ls_normalize_ip(const struct sockaddr_storage *ss, char *out, size_t out_sz);
ls_sock_t ls_tcp_connect_timeout(const char *ip, uint16_t port, int timeout_ms);

typedef struct {
    ls_sock_t sock;
    SSL *ssl;
} Conn;

typedef struct {
    char method[16];
    char path[256];
    char query[1024];
    int64_t content_length;
    bool chunked;
    bool expect_100;
    bool keep_alive;
    char initial_body[16384];
    size_t initial_len;
} HttpReq;

bool conn_write_all(Conn *c, const void *buf, size_t len);
bool http_read_request(Conn *c, HttpReq *req);
bool http_query_param(const char *query, const char *name, char *out, size_t out_sz);
bool http_read_body_mem(Conn *c, HttpReq *req, char **out_buf, size_t *out_len, size_t max_bytes);
int http_stream_body_to_file(Conn *c, HttpReq *req, ls_file_t out_file, uint8_t sha256_out[32], int64_t *bytes_written);
int http_stream_body_to_file_limit(Conn *c, HttpReq *req, ls_file_t out_file, int64_t max_bytes,
                                   uint8_t sha256_out[32], int64_t *bytes_written);
bool http_send_response_ex(Conn *c, int code, const char *status, const char *ctype,
                           const char *body, size_t body_len, bool keep_alive);
bool http_send_response(Conn *c, int code, const char *status, const char *ctype, const char *body, size_t body_len);

typedef struct {
    int status_code;
    char *body;
    size_t body_len;
    char peer_fp[65];
} HttpClientResp;

void http_client_resp_free(HttpClientResp *r);
bool http_client_json(LsCrypto *crypto, SSL_CTX *cctx_override, bool require_trusted,
                      const char *ip, uint16_t port,
                      const char *method, const char *path_and_query,
                      const char *json_body, int timeout_ms, HttpClientResp *resp);
bool http_client_upload_file(LsCrypto *crypto, bool require_trusted,
                             const char *ip, uint16_t port,
                             const char *path_and_query, ls_file_t file, int64_t file_size,
                             int timeout_ms, int *out_status, char *err_buf, size_t err_sz);

/* ---- Peers & Daemon ---- */
typedef struct {
    char alias[128];
    char ip[64];
    uint16_t port;
    bool https;
    char device_model[128];
    char device_type[32];
    char fingerprint[128];
    int64_t last_seen;
} PeerInfo;

void ls_sort_peers_by_usage(const LsCrypto *c, PeerInfo *peers, int count);

typedef struct {
    uint16_t port;
    bool loopback_only;
    bool no_desktop;
    bool no_console;
    char dest_dir[512];
    char sock_path[512];
    char alias[128];
} DaemonOpts;

int ls_daemon_run(const DaemonOpts *opts);
bool ls_stop_daemon_sync(const char *sock_path, int timeout_ms);

/* ---- Client / CLI ---- */
int ls_client_main(int argc, char **argv);

/* ---- Shared helpers ---- */
const char *ls_default_alias(char *buf, size_t sz);
const char *ls_default_sock_path(char *buf, size_t sz);
const char *ls_default_downloads_dir(char *buf, size_t sz);
void ls_format_bytes(int64_t bytes, char *out, size_t sz);
void ls_escape_markup(const char *src, char *dst, size_t dst_sz);
bool ls_sanitize_relpath(const char *raw, char *out, size_t out_sz);
size_t ls_sanitize_clipboard_text(const char *src, size_t src_len, char *dst);
