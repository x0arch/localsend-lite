#include "localsend.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/x509.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static bool write_atomic_file(const char *path, const char *data, size_t len, mode_t mode) {
    char tmp[600];
    snprintf(tmp, sizeof(tmp), "%s.tmp.%ld", path, (long)getpid());
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (fd < 0) return false;
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, data + off, len - off);
        if (w <= 0) {
            if (w < 0 && errno == EINTR) continue;
            close(fd);
            unlink(tmp);
            return false;
        }
        off += (size_t)w;
    }
    fchmod(fd, mode);
    fsync(fd);
    close(fd);
    if (rename(tmp, path) != 0) {
        unlink(tmp);
        return false;
    }
    return true;
}

static bool read_file_small(const char *path, char **out, size_t *out_len, size_t max_sz) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size <= 0 || (size_t)st.st_size > max_sz) {
        close(fd);
        return false;
    }
    char *buf = malloc((size_t)st.st_size + 1);
    if (!buf) {
        close(fd);
        return false;
    }
    size_t off = 0;
    while (off < (size_t)st.st_size) {
        ssize_t r = read(fd, buf + off, (size_t)st.st_size - off);
        if (r <= 0) {
            if (r < 0 && errno == EINTR) continue;
            free(buf);
            close(fd);
            return false;
        }
        off += (size_t)r;
    }
    close(fd);
    buf[off] = '\0';
    *out = buf;
    if (out_len) *out_len = off;
    return true;
}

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
    const char *override = getenv("LOCALSEND_LITE_FLUTTER_PREFS");
    char prefs_path[600];
    if (override && *override) {
        snprintf(prefs_path, sizeof(prefs_path), "%s", override);
    } else {
        const char *home = getenv("HOME");
        if (!home || !*home) return false;
        snprintf(prefs_path, sizeof(prefs_path),
                 "%s/.local/share/org.localsend.localsend_app/shared_preferences.json", home);
    }
    char *raw = NULL;
    size_t raw_len = 0;
    if (!read_file_small(prefs_path, &raw, &raw_len, 2 * 1024 * 1024)) return false;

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
        ok = write_atomic_file(key_path, priv_pem, strlen(priv_pem), 0600) &&
             write_atomic_file(cert_path, cert_pem, strlen(cert_pem), 0644);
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
    X509_gmtime_adj(X509_getm_notAfter(x), 36500L * 86400L);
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
            ok = write_atomic_file(key_path, kmem->data, kmem->length, 0600) &&
                 write_atomic_file(cert_path, cmem->data, cmem->length, 0644);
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
    FILE *fp = fopen(cert_path, "re");
    if (!fp) return false;
    X509 *x = PEM_read_X509(fp, NULL, NULL, NULL);
    fclose(fp);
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

static SSL_CTX *make_ssl_ctx(bool is_server, const char *cert_path, const char *key_path) {
    SSL_CTX *ctx = SSL_CTX_new(is_server ? TLS_server_method() : TLS_client_method());
    if (!ctx) return NULL;

    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET);
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_mode(ctx, SSL_MODE_RELEASE_BUFFERS | SSL_MODE_ENABLE_PARTIAL_WRITE |
                              SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);

    if (SSL_CTX_use_certificate_chain_file(ctx, cert_path) != 1 ||
        SSL_CTX_use_PrivateKey_file(ctx, key_path, SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(ctx) != 1) {
        SSL_CTX_free(ctx);
        return NULL;
    }

    if (is_server) {
        /* Mandatory client certificate for mTLS Zero-Trust verification */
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
    struct stat st;
    if (stat(c->trusted_path, &st) != 0) {
        c->trusted_count = 0;
        c->trusted_mtime = 0;
        c->trusted_mtime_nsec = 0;
        c->trusted_ino = 0;
        return;
    }
    if (c->trusted_mtime == st.st_mtime &&
        c->trusted_mtime_nsec == st.st_mtim.tv_nsec &&
        c->trusted_ino == st.st_ino &&
        c->trusted_count >= 0) {
        return;
    }

    FILE *fp = fopen(c->trusted_path, "re");
    if (!fp) return;

    c->trusted_count = 0;
    c->trusted_mtime = st.st_mtime;
    c->trusted_mtime_nsec = st.st_mtim.tv_nsec;
    c->trusted_ino = st.st_ino;
    char line[512];
    while (fgets(line, sizeof(line), fp) && c->trusted_count < LS_MAX_TRUSTED) {
        char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '\0' || *p == '\n' || *p == '\r' || *p == '#') continue;

        char *sep = p;
        while (*sep && *sep != ' ' && *sep != '\t' && *sep != '\r' && *sep != '\n') sep++;
        size_t fplen = (size_t)(sep - p);
        if (fplen != 64) continue;
        char cand[65];
        memcpy(cand, p, 64);
        cand[64] = '\0';
        if (!ls_is_valid_hex64(cand)) continue;

        TrustedEntry *te = &c->trusted[c->trusted_count++];
        upper_hex64(cand, te->fp);

        while (*sep == ' ' || *sep == '\t') sep++;
        size_t l = strcspn(sep, "\r\n");
        while (l > 0 && (sep[l - 1] == ' ' || sep[l - 1] == '\t')) l--;
        if (l >= sizeof(te->label)) l = sizeof(te->label) - 1;
        memcpy(te->label, sep, l);
        te->label[l] = '\0';
    }
    fclose(fp);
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
    bool ok = !sb.oom && write_atomic_file(c->trusted_path, sb.data, sb.len, 0600);
    sbuf_free(&sb);
    if (ok) {
        struct stat st;
        if (stat(c->trusted_path, &st) == 0) {
            c->trusted_mtime = st.st_mtime;
            c->trusted_mtime_nsec = st.st_mtim.tv_nsec;
            c->trusted_ino = st.st_ino;
        }
    }
    return ok;
}

void ls_trust_bootstrap(LsCrypto *c) {
    if (access(c->trusted_path, F_OK) == 0) {
        ls_trust_reload(c);
        return;
    }
    char *raw = NULL;
    size_t raw_len = 0;
    if (read_file_small(c->last_peer_path, &raw, &raw_len, 65536)) {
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
    if (access(c->trusted_path, F_OK) != 0) {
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
        bool match = (strcasestr(c->trusted[i].fp, query) != NULL) ||
                     (c->trusted[i].label[0] && strcasestr(c->trusted[i].label, query) != NULL);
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
    const char *cfg_override = getenv("LOCALSEND_LITE_CONFIG");
    int len;
    if (cfg_override && *cfg_override) {
        len = snprintf(c->config_dir, sizeof(c->config_dir), "%s", cfg_override);
    } else {
        const char *xdg = getenv("XDG_CONFIG_HOME");
        const char *home = getenv("HOME");
        if (xdg && *xdg) {
            len = snprintf(c->config_dir, sizeof(c->config_dir), "%s/localsend-lite", xdg);
        } else if (home && *home) {
            len = snprintf(c->config_dir, sizeof(c->config_dir), "%s/.config/localsend-lite", home);
        } else {
            return false;
        }
    }
    if (len <= 0 || (size_t)len >= sizeof(c->config_dir)) return false;
    /* A fresh home may not have a configuration directory yet. */
    if (mkdir(c->config_dir, 0700) != 0 && errno != EEXIST) {
        if (errno != ENOENT) return false;
        for (char *p = c->config_dir + 1; *p; ++p) {
            if (*p != '/') continue;
            *p = '\0';
            int rc = mkdir(c->config_dir, 0700);
            *p = '/';
            if (rc != 0 && errno != EEXIST) return false;
        }
        if (mkdir(c->config_dir, 0700) != 0 && errno != EEXIST) return false;
    }
    if (chmod(c->config_dir, 0700) != 0) return false;

    snprintf(c->cert_path, sizeof(c->cert_path), "%s/cert.pem", c->config_dir);
    snprintf(c->key_path, sizeof(c->key_path), "%s/key.pem", c->config_dir);
    snprintf(c->last_peer_path, sizeof(c->last_peer_path), "%s/last_peer.json", c->config_dir);
    snprintf(c->trusted_path, sizeof(c->trusted_path), "%s/trusted.conf", c->config_dir);
    snprintf(c->usage_path, sizeof(c->usage_path), "%s/usage.json", c->config_dir);

    if (access(c->cert_path, R_OK) != 0 || access(c->key_path, R_OK) != 0) {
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
    if (!read_file_small(c->usage_path, &raw, &raw_len, 256 * 1024)) return 0;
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
    if (read_file_small(c->usage_path, &raw, &raw_len, 256 * 1024)) {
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

    bool ok = !sb.oom && write_atomic_file(c->usage_path, sb.data, sb.len, 0600);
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
    return strcasecmp(a->alias, b->alias) < 0;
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
