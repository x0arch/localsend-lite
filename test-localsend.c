#include "localsend.h"

#include <arpa/inet.h>
#include <assert.h>
#include <fcntl.h>
#include <openssl/evp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static void test_json(void) {
    const char *src =
        "{\"alias\":\"iPhone \\uD83D\\uDE00\",\"num\":4294967297,\"ok\":true,"
        "\"nil\":null,\"arr\":[1,\"a\\/b\",false]}";
    JDoc *doc = json_parse(src, strlen(src));
    assert(doc != NULL && doc->root != NULL);
    assert(strcmp(jstr(jobj_get(doc->root, "alias")), "iPhone \xF0\x9F\x98\x80") == 0);
    assert(jint(jobj_get(doc->root, "num"), 0) == 4294967297LL);
    assert(jbool(jobj_get(doc->root, "ok"), false) == true);
    const JVal *arr = jobj_get(doc->root, "arr");
    assert(arr && arr->type == J_ARRAY && arr->u.arr.count == 3);
    assert(strcmp(jstr(arr->u.arr.items[1]), "a/b") == 0);
    assert(jbool(arr->u.arr.items[2], true) == false);
    json_free(doc);

    assert(json_parse("{bad", 4) == NULL);
    assert(json_parse("{\"a\":1} trailing", 16) == NULL);
}

static void test_sanitize_and_markup(void) {
    char out[256];
    assert(ls_sanitize_relpath("../../../etc/passwd", out, sizeof(out)));
    assert(strcmp(out, "etc/passwd") == 0);

    assert(ls_sanitize_relpath("\\folder\\sub\\..\\file.txt", out, sizeof(out)));
    assert(strcmp(out, "folder/sub/file.txt") == 0);

    assert(ls_sanitize_relpath("///..", out, sizeof(out)));
    assert(strcmp(out, "file") == 0);

    char esc[128];
    ls_escape_markup("a & b <c> d", esc, sizeof(esc));
    assert(strcmp(esc, "a &amp; b &lt;c&gt; d") == 0);

    const char *dirty = "hello\x1b[31m\x07 world\n\tcaf\xc3\xa9\x7f!";
    char clean[128];
    size_t clen = ls_sanitize_clipboard_text(dirty, strlen(dirty), clean);
    assert(strcmp(clean, "hello[31m world\n\tcaf\xc3\xa9!") == 0);
    assert(clen == strlen(clean));
}

static void test_lan_ifaces_excludes_virtual(void) {
    LanIface ifaces[16];
    int n = ls_list_lan_ifaces(ifaces, 16);
    for (int i = 0; i < n; i++) {
        assert(strcmp(ifaces[i].name, "lo") != 0);
        assert(strncmp(ifaces[i].name, "Meta", 4) != 0);
        assert(strncmp(ifaces[i].ip_str, "198.18.", 7) != 0);
    }
}

static void test_crypto_mtls_and_daemon_roundtrip(void) {
    char tmp_dir[] = "/tmp/localsend-lite-test-XXXXXX";
    assert(mkdtemp(tmp_dir) != NULL);

    char cfg_dir[512], untrusted_cfg[512], dl_dir[512], sock_path[512];
    snprintf(cfg_dir, sizeof(cfg_dir), "%s/.config/localsend-lite", tmp_dir);
    snprintf(untrusted_cfg, sizeof(untrusted_cfg), "%s/untrusted_cfg", tmp_dir);
    snprintf(dl_dir, sizeof(dl_dir), "%s/dl", tmp_dir);
    snprintf(sock_path, sizeof(sock_path), "%s/ls.sock", tmp_dir);
    mkdir(dl_dir, 0700);

    setenv("LOCALSEND_LITE_FLUTTER_PREFS", "/nonexistent/prefs.json", 1);

    /* Trusted identity (shared with daemon for self-test) */
    unsetenv("LOCALSEND_LITE_CONFIG");
    unsetenv("XDG_CONFIG_HOME");
    setenv("HOME", tmp_dir, 1);
    LsCrypto cli_crypto;
    assert(ls_crypto_init(&cli_crypto, false, true));
    assert(strcmp(cli_crypto.config_dir, cfg_dir) == 0);
    assert(strlen(cli_crypto.fingerprint) == 64);
    assert(ls_add_trusted_fp(&cli_crypto, cli_crypto.fingerprint, "Trusted Self"));

    /* Untrusted identity (distinct key/cert, NOT in trusted.conf) */
    setenv("LOCALSEND_LITE_CONFIG", untrusted_cfg, 1);
    LsCrypto untrusted_crypto;
    assert(ls_crypto_init(&untrusted_crypto, false, true));
    assert(strcmp(untrusted_crypto.fingerprint, cli_crypto.fingerprint) != 0);

    setenv("LOCALSEND_LITE_CONFIG", cfg_dir, 1);

    uint16_t port = (uint16_t)(48000 + (getpid() % 10000));
    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        DaemonOpts opts;
        memset(&opts, 0, sizeof(opts));
        opts.port = port;
        opts.loopback_only = true;
        opts.no_desktop = true;
        snprintf(opts.dest_dir, sizeof(opts.dest_dir), "%s", dl_dir);
        snprintf(opts.sock_path, sizeof(opts.sock_path), "%s", sock_path);
        snprintf(opts.alias, sizeof(opts.alias), "test-pc");
        _exit(ls_daemon_run(&opts));
    }

    /* 1. Trusted mTLS client succeeds on /info */
    HttpClientResp info_resp;
    bool ready = false;
    for (int i = 0; i < 40; i++) {
        if (http_client_json(&cli_crypto, NULL, true, "127.0.0.1", port, "GET",
                             "/api/localsend/v2/info", NULL, 500, &info_resp)) {
            if (info_resp.status_code == 200) ready = true;
            http_client_resp_free(&info_resp);
            if (ready) break;
        }
        usleep(50000);
    }
    assert(ready);

    /* 2. Untrusted mTLS client MUST be rejected before reading HTTP /info or /prepare-upload */
    HttpClientResp unauth;
    assert(!http_client_json(&untrusted_crypto, NULL, false, "127.0.0.1", port, "GET",
                             "/api/localsend/v2/info", NULL, 1000, &unauth));
    assert(!http_client_json(&untrusted_crypto, NULL, false, "127.0.0.1", port, "POST",
                             "/api/localsend/v2/prepare-upload", "{}", 1000, &unauth));

    /* 3. Plain HTTP without TLS MUST be rejected immediately */
    int raw_fd = ls_tcp_connect_timeout("127.0.0.1", port, 1000);
    assert(raw_fd >= 0);
    const char *plain_req = "GET /api/localsend/v2/info HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
    Conn plain_c = { .fd = raw_fd, .ssl = NULL };
    conn_write_all(&plain_c, plain_req, strlen(plain_req));
    char plain_rx[64] = "";
    ssize_t prx = read(raw_fd, plain_rx, sizeof(plain_rx));
    assert(prx <= 0);
    close(raw_fd);

    /* 4. Text message -> 204 */
    HttpClientResp r1;
    const char *txt_req =
        "{\"info\":{\"alias\":\"Phone\",\"version\":\"2.0\",\"fingerprint\":\"abc\","
        "\"port\":53317,\"protocol\":\"https\"},\"files\":{\"m1\":{\"id\":\"m1\","
        "\"fileName\":\"message.txt\",\"size\":5,\"fileType\":\"text/plain\",\"preview\":\"hello\"}}}";
    assert(http_client_json(&cli_crypto, NULL, true, "127.0.0.1", port, "POST",
                            "/api/localsend/v2/prepare-upload", txt_req, 2000, &r1));
    assert(r1.status_code == 204);
    http_client_resp_free(&r1);

    /* 5. File transfer with sha256 + duplicate name */
    const char payload[] = "LocalSend test payload 12345!\n";
    uint8_t digest[32];
    unsigned int dlen = 0;
    assert(EVP_Digest(payload, sizeof(payload) - 1, digest, &dlen, EVP_sha256(), NULL) == 1);
    char sha_hex[65];
    ls_sha256_hex_lower(digest, sha_hex);

    char src_file[512];
    snprintf(src_file, sizeof(src_file), "%s/sample.txt", tmp_dir);
    int sfd = open(src_file, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    assert(sfd >= 0);
    assert(write(sfd, payload, sizeof(payload) - 1) == (ssize_t)(sizeof(payload) - 1));
    close(sfd);

    for (int round = 0; round < 2; round++) {
        char prep_req[1024];
        snprintf(prep_req, sizeof(prep_req),
                 "{\"info\":{\"alias\":\"Phone\",\"version\":\"2.0\",\"fingerprint\":\"abc\","
                 "\"port\":53317,\"protocol\":\"https\"},\"files\":{\"f1\":{\"id\":\"f1\","
                 "\"fileName\":\"sample.txt\",\"size\":%zu,\"fileType\":\"text/plain\",\"sha256\":\"%s\"}}}",
                 sizeof(payload) - 1, sha_hex);
        HttpClientResp pr;
        assert(http_client_json(&cli_crypto, NULL, true, "127.0.0.1", port, "POST",
                                "/api/localsend/v2/prepare-upload", prep_req, 2000, &pr));
        assert(pr.status_code == 200);
        JDoc *pd = json_parse(pr.body, pr.body_len);
        http_client_resp_free(&pr);
        assert(pd != NULL);
        const char *sid = jstr(jobj_get(pd->root, "sessionId"));
        const char *tok = jstr(jobj_get(jobj_get(pd->root, "files"), "f1"));
        assert(sid && tok);

        char uq[512];
        snprintf(uq, sizeof(uq), "/api/localsend/v2/upload?sessionId=%s&fileId=f1&token=%s", sid, tok);
        int rfd = open(src_file, O_RDONLY);
        assert(rfd >= 0);
        int ustatus = 0;
        assert(http_client_upload_fd(&cli_crypto, true, "127.0.0.1", port, uq,
                                     rfd, (int64_t)(sizeof(payload) - 1), 3000, &ustatus, NULL, 0));
        assert(ustatus == 200);
        close(rfd);
        json_free(pd);
    }

    char out1[600], out2[600];
    snprintf(out1, sizeof(out1), "%s/sample.txt", dl_dir);
    snprintf(out2, sizeof(out2), "%s/sample (2).txt", dl_dir);
    struct stat st1, st2;
    assert(stat(out1, &st1) == 0 && (size_t)st1.st_size == sizeof(payload) - 1);
    assert(stat(out2, &st2) == 0 && (size_t)st2.st_size == sizeof(payload) - 1);

    /* 6. Chunked mTLS HTTPS upload + SHA-256 mismatch -> 422 */
    const char *prep_bad =
        "{\"info\":{\"alias\":\"Phone\",\"version\":\"2.0\",\"fingerprint\":\"abc\","
        "\"port\":53317,\"protocol\":\"https\"},\"files\":{\"f1\":{\"id\":\"f1\","
        "\"fileName\":\"bad.bin\",\"size\":5,\"fileType\":\"application/octet-stream\","
        "\"sha256\":\"0000000000000000000000000000000000000000000000000000000000000000\"}}}";
    HttpClientResp pbad;
    assert(http_client_json(&cli_crypto, NULL, true, "127.0.0.1", port, "POST",
                            "/api/localsend/v2/prepare-upload", prep_bad, 2000, &pbad));
    assert(pbad.status_code == 200);
    JDoc *bd = json_parse(pbad.body, pbad.body_len);
    http_client_resp_free(&pbad);
    const char *bsid = jstr(jobj_get(bd->root, "sessionId"));
    const char *btok = jstr(jobj_get(jobj_get(bd->root, "files"), "f1"));

    int cfd = ls_tcp_connect_timeout("127.0.0.1", port, 1000);
    assert(cfd >= 0);
    SSL *cssl = SSL_new(cli_crypto.client_ctx);
    assert(cssl != NULL);
    SSL_set_fd(cssl, cfd);
    assert(SSL_connect(cssl) == 1);
    char chunk_req[1024];
    int clen = snprintf(chunk_req, sizeof(chunk_req),
                        "POST /api/localsend/v2/upload?sessionId=%s&fileId=%s&token=%s HTTP/1.1\r\n"
                        "Host: 127.0.0.1\r\n"
                        "Transfer-Encoding: chunked\r\n"
                        "Connection: close\r\n\r\n"
                        "5\r\nhello\r\n0\r\n\r\n",
                        bsid, "f1", btok);
    Conn cc = { .fd = cfd, .ssl = cssl };
    assert(conn_write_all(&cc, chunk_req, (size_t)clen));
    char resp_line[256] = "";
    assert(SSL_read(cssl, resp_line, sizeof(resp_line) - 1) > 0);
    assert(strstr(resp_line, "422") != NULL);
    SSL_shutdown(cssl);
    SSL_free(cssl);
    close(cfd);
    json_free(bd);

    /* 7. Unix STATUS + GUEST window check (untrusted allowed temporarily, NOT added to trusted.conf) */
    int ufd = ls_unix_connect(sock_path);
    assert(ufd >= 0);
    assert(write(ufd, "STATUS\n", 7) == 7);
    char sbuf_rx[512] = "";
    ssize_t sn = read(ufd, sbuf_rx, sizeof(sbuf_rx) - 1);
    close(ufd);
    assert(sn > 0 && strstr(sbuf_rx, "\"test-pc\"") != NULL);

    ufd = ls_unix_connect(sock_path);
    assert(ufd >= 0);
    assert(write(ufd, "GUEST\n", 6) == 6);
    char g_ack[32] = "";
    assert(read(ufd, g_ack, sizeof(g_ack) - 1) > 0 && strncmp(g_ack, "ON", 2) == 0);
    close(ufd);

    HttpClientResp g_info;
    assert(http_client_json(&untrusted_crypto, NULL, false, "127.0.0.1", port, "GET",
                            "/api/localsend/v2/info", NULL, 1000, &g_info));
    assert(g_info.status_code == 200);
    http_client_resp_free(&g_info);
    assert(!ls_is_trusted_fp(&cli_crypto, untrusted_crypto.fingerprint));

    ufd = ls_unix_connect(sock_path);
    assert(ufd >= 0);
    assert(write(ufd, "GUEST\n", 6) == 6);
    memset(g_ack, 0, sizeof(g_ack));
    assert(read(ufd, g_ack, sizeof(g_ack) - 1) > 0 && strncmp(g_ack, "OFF", 3) == 0);
    close(ufd);

    assert(!http_client_json(&untrusted_crypto, NULL, false, "127.0.0.1", port, "GET",
                             "/api/localsend/v2/info", NULL, 1000, &unauth));

    /* 8. Concurrent 2-file upload + STATUS responsiveness while first upload is in flight */
    const char *prep_conc =
        "{\"info\":{\"alias\":\"Phone\",\"version\":\"2.0\",\"fingerprint\":\"abc\","
        "\"port\":53317,\"protocol\":\"https\"},\"files\":{"
        "\"f_slow\":{\"id\":\"f_slow\",\"fileName\":\"slow.txt\",\"size\":10,\"fileType\":\"text/plain\"},"
        "\"f_fast\":{\"id\":\"f_fast\",\"fileName\":\"fast.txt\",\"size\":4,\"fileType\":\"text/plain\"}}}";
    HttpClientResp pconc;
    assert(http_client_json(&cli_crypto, NULL, true, "127.0.0.1", port, "POST",
                            "/api/localsend/v2/prepare-upload", prep_conc, 2000, &pconc));
    assert(pconc.status_code == 200);
    JDoc *cd = json_parse(pconc.body, pconc.body_len);
    http_client_resp_free(&pconc);
    assert(cd != NULL);
    const char *csid = jstr(jobj_get(cd->root, "sessionId"));
    const JVal *cfiles = jobj_get(cd->root, "files");
    const char *tok_slow = jstr(jobj_get(cfiles, "f_slow"));
    const char *tok_fast = jstr(jobj_get(cfiles, "f_fast"));
    assert(csid && tok_slow && tok_fast);

    int sfd1 = ls_tcp_connect_timeout("127.0.0.1", port, 1000);
    assert(sfd1 >= 0);
    SSL *ssl1 = SSL_new(cli_crypto.client_ctx);
    assert(ssl1 != NULL);
    SSL_set_fd(ssl1, sfd1);
    assert(SSL_connect(ssl1) == 1);
    char slow_hdr[1024];
    int shlen = snprintf(slow_hdr, sizeof(slow_hdr),
                         "POST /api/localsend/v2/upload?sessionId=%s&fileId=f_slow&token=%s HTTP/1.1\r\n"
                         "Host: 127.0.0.1\r\n"
                         "Content-Length: 10\r\n"
                         "Connection: close\r\n\r\n"
                         "hello",
                         csid, tok_slow);
    Conn sc1 = { .fd = sfd1, .ssl = ssl1 };
    assert(conn_write_all(&sc1, slow_hdr, (size_t)shlen));

    /* STATUS must respond immediately even while slow upload is mid-stream */
    ufd = ls_unix_connect(sock_path);
    assert(ufd >= 0);
    assert(write(ufd, "STATUS\n", 7) == 7);
    memset(sbuf_rx, 0, sizeof(sbuf_rx));
    sn = read(ufd, sbuf_rx, sizeof(sbuf_rx) - 1);
    close(ufd);
    assert(sn > 0 && strstr(sbuf_rx, "\"test-pc\"") != NULL);

    /* Second file upload in parallel must succeed with 200 OK */
    char fast_src[512];
    snprintf(fast_src, sizeof(fast_src), "%s/fast_src.txt", tmp_dir);
    int fsrc_fd = open(fast_src, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    assert(fsrc_fd >= 0);
    assert(write(fsrc_fd, "fast", 4) == 4);
    close(fsrc_fd);

    char uq_fast[512];
    snprintf(uq_fast, sizeof(uq_fast), "/api/localsend/v2/upload?sessionId=%s&fileId=f_fast&token=%s",
             csid, tok_fast);
    int ffd = open(fast_src, O_RDONLY);
    assert(ffd >= 0);
    int fast_status = 0;
    assert(http_client_upload_fd(&cli_crypto, true, "127.0.0.1", port, uq_fast,
                                 ffd, 4, 3000, &fast_status, NULL, 0));
    assert(fast_status == 200);
    close(ffd);

    /* Finish slow upload */
    assert(conn_write_all(&sc1, "world", 5));
    char slow_resp[256] = "";
    assert(SSL_read(ssl1, slow_resp, sizeof(slow_resp) - 1) > 0);
    assert(strstr(slow_resp, "200") != NULL);
    SSL_shutdown(ssl1);
    SSL_free(ssl1);
    close(sfd1);
    json_free(cd);

    char out_slow[600], out_fast[600];
    snprintf(out_slow, sizeof(out_slow), "%s/slow.txt", dl_dir);
    snprintf(out_fast, sizeof(out_fast), "%s/fast.txt", dl_dir);
    struct stat st_slow, st_fast;
    assert(stat(out_slow, &st_slow) == 0 && st_slow.st_size == 10);
    assert(stat(out_fast, &st_fast) == 0 && st_fast.st_size == 4);

    /* 9. HTTP/1.1 Keep-Alive: two requests over one TLS connection */
    int ka_fd = ls_tcp_connect_timeout("127.0.0.1", port, 1000);
    assert(ka_fd >= 0);
    SSL *ka_ssl = SSL_new(cli_crypto.client_ctx);
    assert(ka_ssl != NULL);
    SSL_set_fd(ka_ssl, ka_fd);
    assert(SSL_connect(ka_ssl) == 1);
    Conn ka_c = { .fd = ka_fd, .ssl = ka_ssl };

    const char *ka_req1 = "GET /api/localsend/v2/info HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
    assert(conn_write_all(&ka_c, ka_req1, strlen(ka_req1)));
    char ka_buf[2048] = "";
    size_t ka_used = 0;
    while (ka_used < sizeof(ka_buf) - 1) {
        int r = SSL_read(ka_ssl, ka_buf + ka_used, (int)(sizeof(ka_buf) - 1 - ka_used));
        assert(r > 0);
        ka_used += (size_t)r;
        ka_buf[ka_used] = '\0';
        char *hdr_end = strstr(ka_buf, "\r\n\r\n");
        if (hdr_end && strchr(hdr_end + 4, '}')) break;
    }
    assert(strstr(ka_buf, "200 OK") != NULL);
    assert(strcasestr(ka_buf, "Connection: keep-alive") != NULL);

    const char *ka_req2 = "GET /api/localsend/v2/info HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
    assert(conn_write_all(&ka_c, ka_req2, strlen(ka_req2)));
    memset(ka_buf, 0, sizeof(ka_buf));
    ka_used = 0;
    while (ka_used < sizeof(ka_buf) - 1) {
        int r = SSL_read(ka_ssl, ka_buf + ka_used, (int)(sizeof(ka_buf) - 1 - ka_used));
        if (r <= 0) break;
        ka_used += (size_t)r;
    }
    ka_buf[ka_used] = '\0';
    assert(strstr(ka_buf, "200 OK") != NULL);
    SSL_shutdown(ka_ssl);
    SSL_free(ka_ssl);
    close(ka_fd);

    /* 10. Chunked upload with trailing BWS after chunk size */
    const char *prep_bws =
        "{\"info\":{\"alias\":\"Phone\",\"version\":\"2.0\",\"fingerprint\":\"abc\","
        "\"port\":53317,\"protocol\":\"https\"},\"files\":{\"f1\":{\"id\":\"f1\","
        "\"fileName\":\"chunk_bws.txt\",\"size\":5,\"fileType\":\"text/plain\"}}}";
    HttpClientResp pbws;
    assert(http_client_json(&cli_crypto, NULL, true, "127.0.0.1", port, "POST",
                            "/api/localsend/v2/prepare-upload", prep_bws, 2000, &pbws));
    assert(pbws.status_code == 200);
    JDoc *bwsd = json_parse(pbws.body, pbws.body_len);
    http_client_resp_free(&pbws);
    const char *bws_sid = jstr(jobj_get(bwsd->root, "sessionId"));
    const char *bws_tok = jstr(jobj_get(jobj_get(bwsd->root, "files"), "f1"));

    int bfd = ls_tcp_connect_timeout("127.0.0.1", port, 1000);
    assert(bfd >= 0);
    SSL *bssl = SSL_new(cli_crypto.client_ctx);
    assert(bssl != NULL);
    SSL_set_fd(bssl, bfd);
    assert(SSL_connect(bssl) == 1);
    char bws_req[1024];
    int blen = snprintf(bws_req, sizeof(bws_req),
                        "POST /api/localsend/v2/upload?sessionId=%s&fileId=f1&token=%s HTTP/1.1\r\n"
                        "Host: 127.0.0.1\r\n"
                        "Transfer-Encoding: chunked\r\n"
                        "Connection: close\r\n\r\n"
                        "5 \r\nhello\r\n0\r\n\r\n",
                        bws_sid, bws_tok);
    Conn bc = { .fd = bfd, .ssl = bssl };
    assert(conn_write_all(&bc, bws_req, (size_t)blen));
    char bws_resp[256] = "";
    assert(SSL_read(bssl, bws_resp, sizeof(bws_resp) - 1) > 0);
    assert(strstr(bws_resp, "200 OK") != NULL);
    SSL_shutdown(bssl);
    SSL_free(bssl);
    close(bfd);
    json_free(bwsd);

    char out_bws[600];
    snprintf(out_bws, sizeof(out_bws), "%s/chunk_bws.txt", dl_dir);
    struct stat st_bws;
    assert(stat(out_bws, &st_bws) == 0 && st_bws.st_size == 5);

    /* 10b. Oversized chunked upload rejected with 413 when exceeding declared expected_size */
    const char *prep_ovr =
        "{\"info\":{\"alias\":\"Phone\",\"version\":\"2.0\",\"fingerprint\":\"abc\","
        "\"port\":53317,\"protocol\":\"https\"},\"files\":{\"f1\":{\"id\":\"f1\","
        "\"fileName\":\"oversized.txt\",\"size\":4,\"fileType\":\"text/plain\"}}}";
    HttpClientResp povr;
    assert(http_client_json(&cli_crypto, NULL, true, "127.0.0.1", port, "POST",
                            "/api/localsend/v2/prepare-upload", prep_ovr, 2000, &povr));
    assert(povr.status_code == 200);
    JDoc *ovd = json_parse(povr.body, povr.body_len);
    http_client_resp_free(&povr);
    const char *ovr_sid = jstr(jobj_get(ovd->root, "sessionId"));
    const char *ovr_tok = jstr(jobj_get(jobj_get(ovd->root, "files"), "f1"));

    int ofd = ls_tcp_connect_timeout("127.0.0.1", port, 1000);
    assert(ofd >= 0);
    SSL *ossl = SSL_new(cli_crypto.client_ctx);
    assert(ossl != NULL);
    SSL_set_fd(ossl, ofd);
    assert(SSL_connect(ossl) == 1);
    char ovr_req[1024];
    int olen = snprintf(ovr_req, sizeof(ovr_req),
                        "POST /api/localsend/v2/upload?sessionId=%s&fileId=f1&token=%s HTTP/1.1\r\n"
                        "Host: 127.0.0.1\r\n"
                        "Transfer-Encoding: chunked\r\n"
                        "Connection: close\r\n\r\n"
                        "5\r\nhello\r\n0\r\n\r\n",
                        ovr_sid, ovr_tok);
    Conn oc = { .fd = ofd, .ssl = ossl };
    assert(conn_write_all(&oc, ovr_req, (size_t)olen));
    char ovr_resp[256] = "";
    assert(SSL_read(ossl, ovr_resp, sizeof(ovr_resp) - 1) > 0);
    assert(strstr(ovr_resp, "413") != NULL);
    SSL_shutdown(ossl);
    SSL_free(ossl);
    close(ofd);
    json_free(ovd);
    char out_ovr[600];
    snprintf(out_ovr, sizeof(out_ovr), "%s/oversized.txt", dl_dir);
    assert(stat(out_ovr, &st_bws) != 0);

    /* 10c. Symlinked destination directory must never be followed during publish */
    char outside_dir[600], link_sub[616], escaped_target[616];
    snprintf(outside_dir, sizeof(outside_dir), "%s/outside", tmp_dir);
    snprintf(link_sub, sizeof(link_sub), "%s/linksub", dl_dir);
    snprintf(escaped_target, sizeof(escaped_target), "%s/evil.txt", outside_dir);
    mkdir(outside_dir, 0700);
    assert(symlink(outside_dir, link_sub) == 0);
    const char *prep_sym =
        "{\"info\":{\"alias\":\"Phone\",\"version\":\"2.0\",\"fingerprint\":\"abc\","
        "\"port\":53317,\"protocol\":\"https\"},\"files\":{\"f1\":{\"id\":\"f1\","
        "\"fileName\":\"linksub/evil.txt\",\"size\":5,\"fileType\":\"text/plain\"}}}";
    HttpClientResp psym;
    assert(http_client_json(&cli_crypto, NULL, true, "127.0.0.1", port, "POST",
                            "/api/localsend/v2/prepare-upload", prep_sym, 2000, &psym));
    assert(psym.status_code == 200);
    JDoc *symd = json_parse(psym.body, psym.body_len);
    http_client_resp_free(&psym);
    const char *sym_sid = jstr(jobj_get(symd->root, "sessionId"));
    const char *sym_tok = jstr(jobj_get(jobj_get(symd->root, "files"), "f1"));

    int sfd2 = ls_tcp_connect_timeout("127.0.0.1", port, 1000);
    assert(sfd2 >= 0);
    SSL *sssl2 = SSL_new(cli_crypto.client_ctx);
    assert(sssl2 != NULL);
    SSL_set_fd(sssl2, sfd2);
    assert(SSL_connect(sssl2) == 1);
    char sym_req[1024];
    int slen = snprintf(sym_req, sizeof(sym_req),
                        "POST /api/localsend/v2/upload?sessionId=%s&fileId=f1&token=%s HTTP/1.1\r\n"
                        "Host: 127.0.0.1\r\n"
                        "Content-Length: 5\r\n"
                        "Connection: close\r\n\r\nhello",
                        sym_sid, sym_tok);
    Conn sc2 = { .fd = sfd2, .ssl = sssl2 };
    assert(conn_write_all(&sc2, sym_req, (size_t)slen));
    char sym_resp[256] = "";
    assert(SSL_read(sssl2, sym_resp, sizeof(sym_resp) - 1) > 0);
    assert(strstr(sym_resp, "500") != NULL);
    SSL_shutdown(sssl2);
    SSL_free(sssl2);
    close(sfd2);
    json_free(symd);
    assert(stat(escaped_target, &st_bws) != 0);

    /* 11. UDP multicast announce: untrusted ignored, trusted triggers fast mTLS /register, slow peer does not block STATUS */
    char peer_cfg[512];
    snprintf(peer_cfg, sizeof(peer_cfg), "%s/peer_cfg", tmp_dir);
    setenv("LOCALSEND_LITE_CONFIG", peer_cfg, 1);
    LsCrypto peer_crypto;
    assert(ls_crypto_init(&peer_crypto, true, false));
    setenv("LOCALSEND_LITE_CONFIG", cfg_dir, 1);
    assert(strcmp(peer_crypto.fingerprint, cli_crypto.fingerprint) != 0);
    assert(ls_add_trusted_fp(&cli_crypto, peer_crypto.fingerprint, "Trusted Mock Phone"));

    int mock_fd = ls_tcp_listen(0, true);
    assert(mock_fd >= 0);
    struct sockaddr_in maddr;
    socklen_t mlen = sizeof(maddr);
    assert(getsockname(mock_fd, (struct sockaddr *)&maddr, &mlen) == 0);
    uint16_t mock_port = ntohs(maddr.sin_port);

    int udp_tx = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    assert(udp_tx >= 0);
    struct sockaddr_in udp_dst;
    memset(&udp_dst, 0, sizeof(udp_dst));
    udp_dst.sin_family = AF_INET;
    udp_dst.sin_port = htons(port);
    inet_pton(AF_INET, "127.0.0.1", &udp_dst.sin_addr);

    /* 11a. Untrusted fingerprint must NOT trigger outbound connection */
    char mcast_untrusted[512];
    snprintf(mcast_untrusted, sizeof(mcast_untrusted),
             "{\"alias\":\"Rogue\",\"version\":\"2.1\",\"deviceModel\":\"iPhone\","
             "\"deviceType\":\"mobile\",\"fingerprint\":\"%s\",\"port\":%u,"
             "\"protocol\":\"https\",\"announce\":true}",
             untrusted_crypto.fingerprint, (unsigned)mock_port);
    assert(sendto(udp_tx, mcast_untrusted, strlen(mcast_untrusted), 0,
                  (struct sockaddr *)&udp_dst, sizeof(udp_dst)) > 0);
    struct pollfd mpfd = { .fd = mock_fd, .events = POLLIN };
    assert(poll(&mpfd, 1, 150) == 0);

    /* 11b. Trusted fingerprint must trigger mTLS POST /api/localsend/v2/register quickly (< 500 ms) */
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    char mcast_trusted[512];
    snprintf(mcast_trusted, sizeof(mcast_trusted),
             "{\"alias\":\"Mystic Orange\",\"version\":\"2.1\",\"deviceModel\":\"iPhone\","
             "\"deviceType\":\"mobile\",\"fingerprint\":\"%s\",\"port\":%u,"
             "\"protocol\":\"https\",\"announce\":true}",
             peer_crypto.fingerprint, (unsigned)mock_port);
    assert(sendto(udp_tx, mcast_trusted, strlen(mcast_trusted), 0,
                  (struct sockaddr *)&udp_dst, sizeof(udp_dst)) > 0);

    mpfd.revents = 0;
    assert(poll(&mpfd, 1, 1500) == 1);
    int accepted_fd = accept(mock_fd, NULL, NULL);
    assert(accepted_fd >= 0);
    SSL *mssl = SSL_new(peer_crypto.server_ctx);
    assert(mssl != NULL);
    SSL_set_fd(mssl, accepted_fd);
    assert(SSL_accept(mssl) == 1);
    char peer_fp_rx[65] = "";
    assert(ls_peer_cert_fingerprint(mssl, peer_fp_rx));
    assert(strcmp(peer_fp_rx, cli_crypto.fingerprint) == 0);

    Conn mc = { .fd = accepted_fd, .ssl = mssl };
    HttpReq mreq;
    assert(http_read_request(&mc, &mreq));
    assert(strcmp(mreq.method, "POST") == 0);
    assert(strcmp(mreq.path, "/api/localsend/v2/register") == 0);
    char *mbody = NULL;
    size_t mbody_len = 0;
    assert(http_read_body_mem(&mc, &mreq, &mbody, &mbody_len, 4096));
    assert(strstr(mbody, "\"alias\":\"test-pc\"") != NULL);
    assert(strstr(mbody, "\"protocol\":\"https\"") != NULL);
    free(mbody);
    assert(http_send_response_ex(&mc, 200, "OK", "application/json", "{}", 2, false));
    clock_gettime(CLOCK_MONOTONIC, &t1);
    long reg_ms = (t1.tv_sec - t0.tv_sec) * 1000L + (t1.tv_nsec - t0.tv_nsec) / 1000000L;
    assert(reg_ms < 500);
    SSL_shutdown(mssl);
    SSL_free(mssl);
    close(accepted_fd);
    close(mock_fd);

    /* 11c. Slow peer during /register must NOT block Unix STATUS */
    usleep(50000);
    int slow_fd = ls_tcp_listen(0, true);
    assert(slow_fd >= 0);
    struct sockaddr_in saddr;
    socklen_t slen_s = sizeof(saddr);
    assert(getsockname(slow_fd, (struct sockaddr *)&saddr, &slen_s) == 0);
    uint16_t slow_port = ntohs(saddr.sin_port);
    snprintf(mcast_trusted, sizeof(mcast_trusted),
             "{\"alias\":\"SlowPhone\",\"version\":\"2.1\",\"deviceModel\":\"iPhone\","
             "\"deviceType\":\"mobile\",\"fingerprint\":\"%s\",\"port\":%u,"
             "\"protocol\":\"https\",\"announce\":true}",
             peer_crypto.fingerprint, (unsigned)slow_port);
    assert(sendto(udp_tx, mcast_trusted, strlen(mcast_trusted), 0,
                  (struct sockaddr *)&udp_dst, sizeof(udp_dst)) > 0);
    struct pollfd spfd = { .fd = slow_fd, .events = POLLIN };
    assert(poll(&spfd, 1, 1000) == 1);
    int slow_conn = accept(slow_fd, NULL, NULL);
    assert(slow_conn >= 0);

    clock_gettime(CLOCK_MONOTONIC, &t0);
    ufd = ls_unix_connect(sock_path);
    assert(ufd >= 0);
    assert(write(ufd, "STATUS\n", 7) == 7);
    memset(sbuf_rx, 0, sizeof(sbuf_rx));
    sn = read(ufd, sbuf_rx, sizeof(sbuf_rx) - 1);
    close(ufd);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    long status_ms = (t1.tv_sec - t0.tv_sec) * 1000L + (t1.tv_nsec - t0.tv_nsec) / 1000000L;
    assert(sn > 0 && strstr(sbuf_rx, "\"test-pc\"") != NULL);
    assert(status_ms < 200);
    printf("UDP announce -> mTLS /register: %ld ms, STATUS while slow peer: %ld ms\n", reg_ms, status_ms);
    close(slow_conn);
    close(slow_fd);
    close(udp_tx);
    ls_crypto_free(&peer_crypto);

    kill(pid, SIGTERM);
    waitpid(pid, NULL, 0);
    ls_crypto_free(&cli_crypto);
    ls_crypto_free(&untrusted_crypto);

    char cmd[600];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", tmp_dir);
    (void)!system(cmd);
}

static void test_usage_counter_and_ranking(void) {
    char tmp_dir[] = "/tmp/localsend-usage-test-XXXXXX";
    assert(mkdtemp(tmp_dir) != NULL);

    setenv("LOCALSEND_LITE_CONFIG", tmp_dir, 1);
    setenv("LOCALSEND_LITE_FLUTTER_PREFS", "/nonexistent/prefs.json", 1);

    LsCrypto c;
    assert(ls_crypto_init(&c, false, false));

    const char *fp_a = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    const char *fp_b = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
    const char *fp_c = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC";

    assert(ls_usage_get(&c, fp_a) == 0);
    assert(ls_usage_increment(&c, fp_a));
    assert(ls_usage_increment(&c, fp_b));
    assert(ls_usage_increment(&c, fp_b));
    assert(ls_usage_increment(&c, fp_b));
    assert(ls_usage_get(&c, fp_a) == 1);
    assert(ls_usage_get(&c, fp_b) == 3);
    assert(ls_usage_get(&c, fp_c) == 0);

    PeerInfo list[3];
    memset(list, 0, sizeof(list));
    snprintf(list[0].alias, sizeof(list[0].alias), "Zero");
    snprintf(list[0].fingerprint, sizeof(list[0].fingerprint), "%s", fp_c);
    snprintf(list[0].device_type, sizeof(list[0].device_type), "mobile");

    snprintf(list[1].alias, sizeof(list[1].alias), "One");
    snprintf(list[1].fingerprint, sizeof(list[1].fingerprint), "%s", fp_a);
    snprintf(list[1].device_type, sizeof(list[1].device_type), "desktop");

    snprintf(list[2].alias, sizeof(list[2].alias), "Three");
    snprintf(list[2].fingerprint, sizeof(list[2].fingerprint), "%s", fp_b);
    snprintf(list[2].device_type, sizeof(list[2].device_type), "mobile");

    ls_sort_peers_by_usage(&c, list, 3);
    assert(strcmp(list[0].alias, "Three") == 0);
    assert(strcmp(list[1].alias, "One") == 0);
    assert(strcmp(list[2].alias, "Zero") == 0);

    ls_crypto_free(&c);
    char cmd[600];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", tmp_dir);
    (void)!system(cmd);
}

static void test_mcast_sync_real_lan(void) {
    LanIface ifaces[16];
    int lan_n = ls_list_lan_ifaces(ifaces, 16);
    int fd = ls_udp_open(0, false);
    assert(fd >= 0);

    LanIface joined[16];
    int joined_n = 0;
    int rc = ls_udp_sync_mcast(fd, false, joined, &joined_n, 16, false);
    if (lan_n > 0) {
        assert(rc >= 1 && joined_n >= 1);
        FILE *fp = fopen("/proc/net/igmp", "re");
        assert(fp != NULL);
        char line[512];
        bool found_group = false;
        while (fgets(line, sizeof(line), fp)) {
            if (strstr(line, "A70000E0") != NULL) {
                found_group = true;
                break;
            }
        }
        fclose(fp);
        assert(found_group);
        assert(ls_udp_sync_mcast(fd, false, joined, &joined_n, 16, true) == rc);
    }
    close(fd);
}

static void test_default_alias(void) {
    const char *prev = getenv("LOCALSEND_ALIAS");
    char *saved = prev ? strdup(prev) : NULL;

    char buf[64];
    setenv("LOCALSEND_ALIAS", "workstation\x1b[0m", 1);
    ls_default_alias(buf, sizeof(buf));
    assert(strcmp(buf, "workstation[0m") == 0);

    unsetenv("LOCALSEND_ALIAS");
    ls_default_alias(buf, sizeof(buf));
    assert(buf[0] != '\0');

    if (saved) {
        setenv("LOCALSEND_ALIAS", saved, 1);
        free(saved);
    } else {
        unsetenv("LOCALSEND_ALIAS");
    }
}

int main(void) {
    test_json();
    test_sanitize_and_markup();
    test_default_alias();
    test_lan_ifaces_excludes_virtual();
    test_mcast_sync_real_lan();
    test_usage_counter_and_ranking();
    test_crypto_mtls_and_daemon_roundtrip();
    printf("All localsend-lite C tests passed\n");
    return 0;
}
