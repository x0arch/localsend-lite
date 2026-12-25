#include "localsend.h"

#include <ctype.h>
#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/x509.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#define LS_PATH_SEP "\\"
#else
#define LS_PATH_SEP "/"
#endif

static bool pem_valid_pair(const char *cert_pem, const char *key_pem) {
    if (!cert_pem || !key_pem) return false;
    BIO *cbio = BIO_new_mem_buf(cert_pem, -1);
    BIO *kbio = BIO_new_mem_buf(key_pem, -1);
    if (!cbio || !kbio) {
        BIO_free(cbio);
        BIO_free(kbio);
        return false;
    }
    X509 *x = PEM_read_bio_X509(cbio, NULL, NULL, NULL);
    EVP_PKEY *k = PEM_read_bio_PrivateKey(kbio, NULL, NULL, NULL);
    bool ok = (x != NULL && k != NULL && X509_check_private_key(x, k) == 1);
    X509_free(x);
    EVP_PKEY_free(k);
    BIO_free(cbio);
    BIO_free(kbio);
    return ok;
}

static bool try_import_flutter_identity(const char *cert_path, const char *key_path) {
    char prefs_path[600];
    if (!ls_get_flutter_prefs_path(prefs_path, sizeof(prefs_path))) return false;

    char *raw = NULL;
    size_t raw_len = 0;
    if (!ls_read_file_small(prefs_path, &raw, &raw_len, 2 * 1024 * 1024)) return false;

    JDoc *doc = json_parse(raw, raw_len);
    free(raw);
    if (!doc) return false;

    const char *sec_str = jstr(jobj_get(doc->root, "flutter.ls_security_context"));
    if (!sec_str) {
        json_free(doc);
        return false;
    }
    JDoc *sec_doc = json_parse(sec_str, strlen(sec_str));
    json_free(doc);
    if (!sec_doc) return false;

    const char *priv_pem = jstr(jobj_get(sec_doc->root, "privateKey"));
    const char *cert_pem = jstr(jobj_get(sec_doc->root, "certificate"));
    bool ok = pem_valid_pair(cert_pem, priv_pem);
    if (ok) {
        ok = ls_write_atomic_file(key_path, priv_pem, strlen(priv_pem), true) &&
             ls_write_atomic_file(cert_path, cert_pem, strlen(cert_pem), false);
    }
    json_free(sec_doc);
    return ok;
}

static bool generate_self_signed(const char *cert_path, const char *key_path) {
    EVP_PKEY *pkey = EVP_RSA_gen(2048);
    if (!pkey) return false;

    X509 *x = X509_new();
    if (!x) {
        EVP_PKEY_free(pkey);
        return false;
    }
    bool ok = false;
    uint64_t serial_num = 1;
    RAND_bytes((unsigned char *)&serial_num, sizeof(serial_num));
    serial_num &= 0x7FFFFFFFFFFFFFFFULL;
    if (serial_num == 0) serial_num = 1;

    X509_set_version(x, 2);
    ASN1_INTEGER_set_uint64(X509_get_serialNumber(x), serial_num);
    X509_gmtime_adj(X509_getm_notBefore(x), -86400L);
    X509_time_adj_ex(X509_getm_notAfter(x), 36500, 0, NULL);
    X509_set_pubkey(x, pkey);

    X509_NAME *name = X509_NAME_new();
    if (name) {
        X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                                   (const unsigned char *)"LocalSend User", -1, -1, 0);
        X509_set_subject_name(x, name);
        X509_set_issuer_name(x, name);
        X509_NAME_free(name);
    }

    if (X509_sign(x, pkey, EVP_sha256()) > 0) {
        BIO *kbio = BIO_new(BIO_s_mem());
        BIO *cbio = BIO_new(BIO_s_mem());
        if (kbio && cbio &&
            PEM_write_bio_PrivateKey(kbio, pkey, NULL, NULL, 0, NULL, NULL) == 1 &&
            PEM_write_bio_X509(cbio, x) == 1) {
            BUF_MEM *kmem = NULL, *cmem = NULL;
            BIO_get_mem_ptr(kbio, &kmem);
            BIO_get_mem_ptr(cbio, &cmem);
            ok = ls_write_atomic_file(key_path, kmem->data, kmem->length, true) &&
                 ls_write_atomic_file(cert_path, cmem->data, cmem->length, false);
        }
        BIO_free(kbio);
        BIO_free(cbio);
    }

    X509_free(x);
    EVP_PKEY_free(pkey);
    return ok;
}

static bool x509_sha256_upper(const X509 *x, char out_hex[65]) {
    if (!x) return false;
    int der_len = i2d_X509(x, NULL);
    if (der_len <= 0) return false;
    unsigned char *der = malloc((size_t)der_len);
    if (!der) return false;
    unsigned char *p = der;
    i2d_X509(x, &p);

    unsigned char digest[32];
    unsigned int dlen = 0;
    bool ok = (EVP_Digest(der, (size_t)der_len, digest, &dlen, EVP_sha256(), NULL) == 1 && dlen == 32);
    free(der);
    if (!ok) return false;

    static const char hex[] = "0123456789ABCDEF";
    for (int i = 0; i < 32; i++) {
        out_hex[i * 2] = hex[(digest[i] >> 4) & 0xF];
        out_hex[i * 2 + 1] = hex[digest[i] & 0xF];
    }
    out_hex[64] = '\0';
    return true;
}

static bool compute_cert_fingerprint(const char *cert_path, char out_hex[65]) {
    char *pem = NULL;
    size_t pem_len = 0;
    if (!ls_read_file_small(cert_path, &pem, &pem_len, 256 * 1024)) return false;
    BIO *bio = BIO_new_mem_buf(pem, (int)pem_len);
    X509 *x = bio ? PEM_read_bio_X509(bio, NULL, NULL, NULL) : NULL;
    BIO_free(bio);
    free(pem);
    if (!x) return false;
    bool ok = x509_sha256_upper(x, out_hex);
    X509_free(x);
    return ok;
}

bool ls_peer_cert_fingerprint(SSL *ssl, char out_hex[65]) {
    if (!ssl || !out_hex) return false;
    out_hex[0] = '\0';
    X509 *cert = SSL_get0_peer_certificate(ssl);
    if (!cert) return false;
    EVP_PKEY *pk = X509_get0_pubkey(cert);
    if (!pk || X509_verify(cert, pk) != 1) return false;
    return x509_sha256_upper(cert, out_hex);
}

static int accept_any_cert_cb(int preverify_ok, X509_STORE_CTX *ctx) {
    (void)preverify_ok;
    (void)ctx;
    return 1;
}

static int alpn_select_http11(SSL *ssl, const unsigned char **out, unsigned char *outlen,
                              const unsigned char *in, unsigned int inlen, void *arg) {
    (void)ssl;
    (void)arg;
    static const unsigned char http11[] = { 8, 'h', 't', 't', 'p', '/', '1', '.', '1' };
    unsigned char *selected = NULL;
    if (SSL_select_next_proto(&selected, outlen, http11, sizeof(http11), in, inlen) == OPENSSL_NPN_NEGOTIATED) {
        *out = selected;
        return SSL_TLSEXT_ERR_OK;
    }
    return SSL_TLSEXT_ERR_NOACK;
}

static bool load_ctx_cert_and_key(SSL_CTX *ctx, const char *cert_path, const char *key_path) {
    char *cert_pem = NULL, *key_pem = NULL;
    size_t cert_len = 0, key_len = 0;
    if (!ls_read_file_small(cert_path, &cert_pem, &cert_len, 256 * 1024) ||
        !ls_read_file_small(key_path, &key_pem, &key_len, 256 * 1024)) {
        free(cert_pem);
        if (key_pem) {
            OPENSSL_cleanse(key_pem, key_len);
            free(key_pem);
        }
        return false;
    }

    BIO *cbio = BIO_new_mem_buf(cert_pem, (int)cert_len);
    BIO *kbio = BIO_new_mem_buf(key_pem, (int)key_len);
    X509 *x = cbio ? PEM_read_bio_X509(cbio, NULL, NULL, NULL) : NULL;
    EVP_PKEY *k = kbio ? PEM_read_bio_PrivateKey(kbio, NULL, NULL, NULL) : NULL;

    bool ok = (x != NULL && k != NULL &&
               SSL_CTX_use_certificate(ctx, x) == 1 &&
               SSL_CTX_use_PrivateKey(ctx, k) == 1 &&
               SSL_CTX_check_private_key(ctx) == 1);

    X509_free(x);
    EVP_PKEY_free(k);
    BIO_free(cbio);
    BIO_free(kbio);
    free(cert_pem);
    OPENSSL_cleanse(key_pem, key_len);
    free(key_pem);
    return ok;
}

static SSL_CTX *make_ssl_ctx(bool is_server, const char *cert_path, const char *key_path) {
    SSL_CTX *ctx = SSL_CTX_new(is_server ? TLS_server_method() : TLS_client_method());
    if (!ctx) return NULL;

    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET);
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_mode(ctx, SSL_MODE_RELEASE_BUFFERS | SSL_MODE_ENABLE_PARTIAL_WRITE |
                              SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);

    if (!load_ctx_cert_and_key(ctx, cert_path, key_path)) {
        SSL_CTX_free(ctx);
        return NULL;
    }

    if (is_server) {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, accept_any_cert_cb);
        SSL_CTX_set_alpn_select_cb(ctx, alpn_select_http11, NULL);
    } else {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
        static const unsigned char protos[] = { 8, 'h', 't', 't', 'p', '/', '1', '.', '1' };
        SSL_CTX_set_alpn_protos(ctx, protos, sizeof(protos));
    }
    return ctx;
}

SSL_CTX *ls_make_client_ctx(const LsCrypto *c) {
    if (!c || !c->cert_path[0] || !c->key_path[0]) return NULL;
    return make_ssl_ctx(false, c->cert_path, c->key_path);
}

/* ---- Trusted whitelist management ---- */

bool ls_is_valid_hex64(const char *s) {
    if (!s || strlen(s) != 64) return false;
    for (int i = 0; i < 64; i++) {
        if (!isxdigit((unsigned char)s[i])) return false;
    }
    return true;
}

static void upper_hex64(const char *in, char out[65]) {
    for (int i = 0; i < 64; i++) out[i] = (char)toupper((unsigned char)in[i]);
    out[64] = '\0';
}

void ls_trust_reload(LsCrypto *c) {
    LsFileStat st;
    if (!ls_stat_path(c->trusted_path, true, &st)) {
        c->trusted_count = 0;
        c->trusted_mtime_sec = 0;
        c->trusted_mtime_nsec = 0;
        c->trusted_file_id = 0;
        return;
    }
    if (c->trusted_mtime_sec == st.mtime_sec &&
        c->trusted_mtime_nsec == st.mtime_nsec &&
        c->trusted_file_id == st.file_id &&
        c->trusted_mtime_sec != 0) {
        return;
    }

    c->trusted_count = 0;
    c->trusted_mtime_sec = st.mtime_sec;
    c->trusted_mtime_nsec = st.mtime_nsec;
    c->trusted_file_id = st.file_id;
    if (st.size <= 0) return;

    char *raw = NULL;
    size_t raw_len = 0;
    if (!ls_read_file_small(c->trusted_path, &raw, &raw_len, 256 * 1024)) return;

    char *save = NULL;
    for (char *line = ls_strtok_r(raw, "\r\n", &save);
         line && c->trusted_count < LS_MAX_TRUSTED;
         line = ls_strtok_r(NULL, "\r\n", &save)) {
        char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '\0' || *p == '#') continue;

        char *sep = p;
        while (*sep && *sep != ' ' && *sep != '\t') sep++;
        size_t fplen = (size_t)(sep - p);
        if (fplen != 64) continue;
        char cand[65];
        memcpy(cand, p, 64);
        cand[64] = '\0';
        if (!ls_is_valid_hex64(cand)) continue;

        TrustedEntry *te = &c->trusted[c->trusted_count++];
        upper_hex64(cand, te->fp);

        while (*sep == ' ' || *sep == '\t') sep++;
        size_t l = strlen(sep);
        while (l > 0 && (sep[l - 1] == ' ' || sep[l - 1] == '\t')) l--;
        if (l >= sizeof(te->label)) l = sizeof(te->label) - 1;
        memcpy(te->label, sep, l);
        te->label[l] = '\0';
    }
    free(raw);
}

static bool write_trusted_file(LsCrypto *c) {
    SBuf sb;
    sbuf_init(&sb, 512);
    sbuf_append_cstr(&sb, "# Trusted LocalSend device certificates (SHA-256 uppercase hex + alias)\n");
    for (int i = 0; i < c->trusted_count; i++) {
        sbuf_append_cstr(&sb, c->trusted[i].fp);
        if (c->trusted[i].label[0]) {
            sbuf_append_cstr(&sb, "  ");
            sbuf_append_cstr(&sb, c->trusted[i].label);
        }
        sbuf_append_ch(&sb, '\n');
    }
    bool ok = !sb.oom && ls_write_atomic_file(c->trusted_path, sb.data, sb.len, true);
    sbuf_free(&sb);
    if (ok) {
        LsFileStat st;
        if (ls_stat_path(c->trusted_path, true, &st)) {
            c->trusted_mtime_sec = st.mtime_sec;
            c->trusted_mtime_nsec = st.mtime_nsec;
            c->trusted_file_id = st.file_id;
        }
    }
    return ok;
}

void ls_trust_bootstrap(LsCrypto *c) {
    if (ls_file_readable(c->trusted_path)) {
        ls_trust_reload(c);
        return;
    }
    char *raw = NULL;
    size_t raw_len = 0;
    if (ls_read_file_small(c->last_peer_path, &raw, &raw_len, 65536)) {
        JDoc *doc = json_parse(raw, raw_len);
        free(raw);
        if (doc && doc->root && doc->root->type == J_OBJECT) {
            const char *fp = jstr(jobj_get(doc->root, "fingerprint"));
            const char *alias = jstr(jobj_get(doc->root, "alias"));
            const char *model = jstr(jobj_get(doc->root, "deviceModel"));
            if (ls_is_valid_hex64(fp)) {
                char label[128];
                if (alias && *alias && model && *model) {
                    snprintf(label, sizeof(label), "%s (%s)", alias, model);
                } else {
                    snprintf(label, sizeof(label), "%s", (alias && *alias) ? alias : "Trusted Device");
                }
                ls_add_trusted_fp(c, fp, label);
            }
        }
        json_free(doc);
    }
    if (!ls_file_readable(c->trusted_path)) {
        c->trusted_count = 0;
        write_trusted_file(c);
    }
}

bool ls_is_trusted_fp(LsCrypto *c, const char *fp) {
    if (!c || !ls_is_valid_hex64(fp)) return false;
    ls_trust_reload(c);
    char up[65];
    upper_hex64(fp, up);
    for (int i = 0; i < c->trusted_count; i++) {
        if (strcmp(c->trusted[i].fp, up) == 0) return true;
    }
    return false;
}

bool ls_add_trusted_fp(LsCrypto *c, const char *fp, const char *label) {
    if (!c || !ls_is_valid_hex64(fp)) return false;
    ls_trust_reload(c);
    char up[65];
    upper_hex64(fp, up);
    for (int i = 0; i < c->trusted_count; i++) {
        if (strcmp(c->trusted[i].fp, up) == 0) {
            if (label && *label) {
                snprintf(c->trusted[i].label, sizeof(c->trusted[i].label), "%.127s", label);
                return write_trusted_file(c);
            }
            return true;
        }
    }
    if (c->trusted_count >= LS_MAX_TRUSTED) return false;
    TrustedEntry *te = &c->trusted[c->trusted_count++];
    snprintf(te->fp, sizeof(te->fp), "%s", up);
    snprintf(te->label, sizeof(te->label), "%.127s", (label && *label) ? label : "Trusted Device");
    return write_trusted_file(c);
}

int ls_remove_trusted(LsCrypto *c, const char *query) {
    if (!c || !query || !*query) return 0;
    ls_trust_reload(c);
    int removed = 0;
    int kept = 0;
    for (int i = 0; i < c->trusted_count; i++) {
        bool match = (ls_strcasestr(c->trusted[i].fp, query) != NULL) ||
                     (c->trusted[i].label[0] && ls_strcasestr(c->trusted[i].label, query) != NULL);
        if (match) {
            removed++;
        } else {
            if (kept != i) c->trusted[kept] = c->trusted[i];
            kept++;
        }
    }
    c->trusted_count = kept;
    if (removed > 0) write_trusted_file(c);
    return removed;
}

bool ls_crypto_init(LsCrypto *c, bool need_server_ctx, bool need_client_ctx) {
    memset(c, 0, sizeof(*c));
    if (!ls_get_config_dir(c->config_dir, sizeof(c->config_dir))) return false;

    snprintf(c->cert_path, sizeof(c->cert_path), "%s" LS_PATH_SEP "cert.pem", c->config_dir);
    snprintf(c->key_path, sizeof(c->key_path), "%s" LS_PATH_SEP "key.pem", c->config_dir);
    snprintf(c->last_peer_path, sizeof(c->last_peer_path), "%s" LS_PATH_SEP "last_peer.json", c->config_dir);
    snprintf(c->trusted_path, sizeof(c->trusted_path), "%s" LS_PATH_SEP "trusted.conf", c->config_dir);
    snprintf(c->usage_path, sizeof(c->usage_path), "%s" LS_PATH_SEP "usage.json", c->config_dir);
    snprintf(c->history_path, sizeof(c->history_path), "%s" LS_PATH_SEP "history.jsonl", c->config_dir);
    snprintf(c->alias_path, sizeof(c->alias_path), "%s" LS_PATH_SEP "alias", c->config_dir);

    if (!ls_file_readable(c->cert_path) || !ls_file_readable(c->key_path)) {
        if (!try_import_flutter_identity(c->cert_path, c->key_path)) {
            if (!generate_self_signed(c->cert_path, c->key_path)) return false;
        }
    }

    if (!compute_cert_fingerprint(c->cert_path, c->fingerprint)) return false;
    ls_trust_bootstrap(c);

    if (need_server_ctx) {
        c->server_ctx = make_ssl_ctx(true, c->cert_path, c->key_path);
        if (!c->server_ctx) return false;
    }
    if (need_client_ctx) {
        c->client_ctx = make_ssl_ctx(false, c->cert_path, c->key_path);
        if (!c->client_ctx) {
            ls_crypto_free(c);
            return false;
        }
    }
    return true;
}

void ls_crypto_free(LsCrypto *c) {
    if (!c) return;
    SSL_CTX_free(c->server_ctx);
    SSL_CTX_free(c->client_ctx);
    c->server_ctx = NULL;
    c->client_ctx = NULL;
}

void ls_random_hex(char *out, size_t nbytes) {
    unsigned char buf[64];
    if (nbytes > sizeof(buf)) nbytes = sizeof(buf);
    if (RAND_bytes(buf, (int)nbytes) != 1) {
        for (size_t i = 0; i < nbytes; i++) buf[i] = (unsigned char)rand();
    }
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < nbytes; i++) {
        out[i * 2] = hex[(buf[i] >> 4) & 0xF];
        out[i * 2 + 1] = hex[buf[i] & 0xF];
    }
    out[nbytes * 2] = '\0';
}

void ls_sha256_hex_lower(const uint8_t hash[32], char out[65]) {
    static const char hex[] = "0123456789abcdef";
    for (int i = 0; i < 32; i++) {
        out[i * 2] = hex[(hash[i] >> 4) & 0xF];
        out[i * 2 + 1] = hex[hash[i] & 0xF];
    }
    out[64] = '\0';
}

int64_t ls_usage_get(const LsCrypto *c, const char *fp) {
    if (!c || !c->usage_path[0] || !ls_is_valid_hex64(fp)) return 0;
    char *raw = NULL;
    size_t raw_len = 0;
    if (!ls_read_file_small(c->usage_path, &raw, &raw_len, 256 * 1024)) return 0;
    JDoc *doc = json_parse(raw, raw_len);
    free(raw);
    if (!doc || !doc->root || doc->root->type != J_OBJECT) {
        json_free(doc);
        return 0;
    }
    char up[65];
    upper_hex64(fp, up);
    int64_t val = jint(jobj_get(doc->root, up), 0);
    json_free(doc);
    return val > 0 ? val : 0;
}

bool ls_usage_increment(const LsCrypto *c, const char *fp) {
    if (!c || !c->usage_path[0] || !ls_is_valid_hex64(fp)) return false;
    char up[65];
    upper_hex64(fp, up);

    char *raw = NULL;
    size_t raw_len = 0;
    JDoc *doc = NULL;
    if (ls_read_file_small(c->usage_path, &raw, &raw_len, 256 * 1024)) {
        doc = json_parse(raw, raw_len);
        free(raw);
    }

    SBuf sb;
    sbuf_init(&sb, 512);
    sbuf_append_ch(&sb, '{');
    bool updated = false;
    int written = 0;

    if (doc && doc->root && doc->root->type == J_OBJECT) {
        for (size_t i = 0; i < doc->root->u.obj.count; i++) {
            const char *k = doc->root->u.obj.items[i].key;
            int64_t v = jint(doc->root->u.obj.items[i].val, 0);
            if (!ls_is_valid_hex64(k) || v < 0) continue;
            char ku[65];
            upper_hex64(k, ku);
            if (strcmp(ku, up) == 0) {
                v++;
                updated = true;
            }
            if (written++ > 0) sbuf_append_ch(&sb, ',');
            json_append_escaped(&sb, ku);
            sbuf_appendf(&sb, ":%lld", (long long)v);
        }
    }
    if (!updated) {
        if (written++ > 0) sbuf_append_ch(&sb, ',');
        json_append_escaped(&sb, up);
        sbuf_append_cstr(&sb, ":1");
    }
    sbuf_append_cstr(&sb, "}\n");
    json_free(doc);

    bool ok = !sb.oom && ls_write_atomic_file(c->usage_path, sb.data, sb.len, true);
    sbuf_free(&sb);
    return ok;
}

static bool peer_higher_rank(const LsCrypto *c, const PeerInfo *a, const PeerInfo *b) {
    int64_t ua = ls_usage_get(c, a->fingerprint);
    int64_t ub = ls_usage_get(c, b->fingerprint);
    if (ua != ub) return ua > ub;
    int am = (strcmp(a->device_type, "mobile") == 0) ? 1 : 0;
    int bm = (strcmp(b->device_type, "mobile") == 0) ? 1 : 0;
    if (am != bm) return am > bm;
    return ls_strcasecmp(a->alias, b->alias) < 0;
}

void ls_sort_peers_by_usage(const LsCrypto *c, PeerInfo *peers, int count) {
    if (!peers || count <= 1) return;
    for (int i = 1; i < count; i++) {
        PeerInfo key = peers[i];
        int j = i - 1;
        while (j >= 0 && peer_higher_rank(c, &key, &peers[j])) {
            peers[j + 1] = peers[j];
            j--;
        }
        peers[j + 1] = key;
    }
}

/* ---- Transfer History (history.jsonl, privacy-safe, auto-trimmed) ---- */

void ls_history_entry_to_json(const LsHistoryEntry *e, SBuf *sb) {
    sbuf_appendf(sb, "{\"ts\":%lld,\"dir\":", (long long)(e->ts > 0 ? e->ts : ls_wall_sec()));
    json_append_escaped(sb, e->dir[0] ? e->dir : "out");
    sbuf_append_cstr(sb, ",\"kind\":");
    json_append_escaped(sb, e->kind[0] ? e->kind : "file");
    sbuf_appendf(sb, ",\"ok\":%s,\"peer\":", e->ok ? "true" : "false");
    json_append_escaped(sb, e->peer);
    sbuf_append_cstr(sb, ",\"ip\":");
    json_append_escaped(sb, e->ip);
    sbuf_append_cstr(sb, ",\"fp\":");
    json_append_escaped(sb, e->fp);
    sbuf_appendf(sb, ",\"count\":%d,\"bytes\":%lld,\"item\":",
                 e->count > 0 ? e->count : 1, (long long)(e->bytes >= 0 ? e->bytes : 0));
    json_append_escaped(sb, e->item);
    sbuf_append_cstr(sb, ",\"err\":");
    json_append_escaped(sb, e->err);
    sbuf_append_ch(sb, '}');
}

int ls_history_load(const LsCrypto *c, LsHistoryEntry **out_items) {
    if (out_items) *out_items = NULL;
    if (!c || !c->history_path[0]) return 0;

    char *raw = NULL;
    size_t raw_len = 0;
    if (!ls_read_file_small(c->history_path, &raw, &raw_len, 4 * 1024 * 1024)) return 0;

    int cap = 32;
    int count = 0;
    LsHistoryEntry *arr = malloc((size_t)cap * sizeof(*arr));
    if (!arr) {
        free(raw);
        return 0;
    }

    char *save = NULL;
    for (char *line = ls_strtok_r(raw, "\r\n", &save); line; line = ls_strtok_r(NULL, "\r\n", &save)) {
        while (*line == ' ' || *line == '\t') line++;
        if (*line != '{') continue;
        JDoc *doc = json_parse(line, strlen(line));
        if (!doc || !doc->root || doc->root->type != J_OBJECT) {
            json_free(doc);
            continue;
        }
        if (count == cap) {
            int ncap = cap * 2;
            LsHistoryEntry *na = realloc(arr, (size_t)ncap * sizeof(*arr));
            if (!na) {
                json_free(doc);
                break;
            }
            arr = na;
            cap = ncap;
        }
        LsHistoryEntry *e = &arr[count++];
        memset(e, 0, sizeof(*e));
        e->ts = jint(jobj_get(doc->root, "ts"), 0);
        const char *dir = jstr(jobj_get(doc->root, "dir"));
        const char *kind = jstr(jobj_get(doc->root, "kind"));
        const char *peer = jstr(jobj_get(doc->root, "peer"));
        const char *ip = jstr(jobj_get(doc->root, "ip"));
        const char *fp = jstr(jobj_get(doc->root, "fp"));
        const char *item = jstr(jobj_get(doc->root, "item"));
        const char *err = jstr(jobj_get(doc->root, "err"));
        e->ok = jbool(jobj_get(doc->root, "ok"), true);
        e->count = (int)jint(jobj_get(doc->root, "count"), 1);
        e->bytes = jint(jobj_get(doc->root, "bytes"), 0);
        snprintf(e->dir, sizeof(e->dir), "%s", dir ? dir : "out");
        snprintf(e->kind, sizeof(e->kind), "%s", kind ? kind : "file");
        snprintf(e->peer, sizeof(e->peer), "%s", peer ? peer : "");
        snprintf(e->ip, sizeof(e->ip), "%s", ip ? ip : "");
        snprintf(e->fp, sizeof(e->fp), "%s", fp ? fp : "");
        snprintf(e->item, sizeof(e->item), "%s", item ? item : "");
        snprintf(e->err, sizeof(e->err), "%s", err ? err : "");
        json_free(doc);
    }
    free(raw);

    if (count == 0) {
        free(arr);
        return 0;
    }
    if (out_items) {
        *out_items = arr;
    } else {
        free(arr);
    }
    return count;
}

bool ls_history_append(const LsCrypto *c, const LsHistoryEntry *e) {
    if (!c || !c->history_path[0] || !e) return false;
    SBuf line;
    sbuf_init(&line, 384);
    ls_history_entry_to_json(e, &line);
    sbuf_append_ch(&line, '\n');
    if (line.oom) {
        sbuf_free(&line);
        return false;
    }
    bool ok = ls_append_private_file(c->history_path, line.data, line.len);
    sbuf_free(&line);
    if (!ok) return false;

    /* Compact file automatically when exceeding 192 KiB or max entries */
    LsFileStat st;
    if (ls_stat_path(c->history_path, true, &st) && st.size > 192 * 1024) {
        LsHistoryEntry *items = NULL;
        int n = ls_history_load(c, &items);
        if (items && n > LS_HISTORY_MAX_ENTRIES) {
            int keep = (LS_HISTORY_MAX_ENTRIES * 4) / 5;
            int start = n - keep;
            SBuf trimmed;
            sbuf_init(&trimmed, (size_t)keep * 220);
            for (int i = start; i < n; i++) {
                ls_history_entry_to_json(&items[i], &trimmed);
                sbuf_append_ch(&trimmed, '\n');
            }
            if (!trimmed.oom) {
                ls_write_atomic_file(c->history_path, trimmed.data, trimmed.len, true);
            }
            sbuf_free(&trimmed);
        }
        free(items);
    }
    return true;
}

bool ls_history_clear(const LsCrypto *c) {
    if (!c || !c->history_path[0]) return false;
    if (!ls_file_readable(c->history_path)) return true;
    return ls_unlink_file(c->history_path);
}

void ls_history_stats(const LsCrypto *c, int *out_sent, int *out_recv, int *out_failed) {
    if (out_sent) *out_sent = 0;
    if (out_recv) *out_recv = 0;
    if (out_failed) *out_failed = 0;
    LsHistoryEntry *items = NULL;
    int n = ls_history_load(c, &items);
    for (int i = 0; i < n; i++) {
        if (!items[i].ok) {
            if (out_failed) (*out_failed)++;
        } else if (strcmp(items[i].dir, "in") == 0) {
            if (out_recv) (*out_recv)++;
        } else {
            if (out_sent) (*out_sent)++;
        }
    }
    free(items);
}
