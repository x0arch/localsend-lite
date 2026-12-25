#ifdef _WIN32
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#endif

#include "localsend.h"

#include <assert.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <process.h>
#define LS_SEP "\\"
#else
#include <unistd.h>
#define LS_SEP "/"
#endif

static void set_env_var(const char *name, const char *val) {
#ifdef _WIN32
    wchar_t wname[128], wval[1024];
    MultiByteToWideChar(CP_UTF8, 0, name, -1, wname, 128);
    if (val) {
        MultiByteToWideChar(CP_UTF8, 0, val, -1, wval, 1024);
        SetEnvironmentVariableW(wname, wval);
        _putenv_s(name, val);
    } else {
        SetEnvironmentVariableW(wname, NULL);
        _putenv_s(name, "");
    }
#else
    if (val) setenv(name, val, 1);
    else unsetenv(name);
#endif
}

static bool make_temp_test_dir(const char *tag, char *out, size_t out_sz) {
    char rnd[17];
    ls_random_hex(rnd, 8);
#ifdef _WIN32
    wchar_t wtmp[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, wtmp);
    assert(n > 0 && n < MAX_PATH);
    char base[512];
    WideCharToMultiByte(CP_UTF8, 0, wtmp, -1, base, sizeof(base), NULL, NULL);
    size_t blen = strlen(base);
    while (blen > 3 && (base[blen - 1] == '\\' || base[blen - 1] == '/')) base[--blen] = '\0';
    snprintf(out, out_sz, "%s\\ls-%s-%s", base, tag, rnd);
#else
    snprintf(out, out_sz, "/tmp/ls-%s-%s", tag, rnd);
#endif
    return ls_mkdir_p(out, true);
}

static void remove_tree_rec(const char *dir_path) {
#ifdef _WIN32
    char pat[1088];
    snprintf(pat, sizeof(pat), "%s\\*", dir_path);
    wchar_t wpat[1024];
    MultiByteToWideChar(CP_UTF8, 0, pat, -1, wpat, 1024);
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(wpat, &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
            char name_u8[260], child[1088];
            WideCharToMultiByte(CP_UTF8, 0, fd.cFileName, -1, name_u8, sizeof(name_u8), NULL, NULL);
            snprintf(child, sizeof(child), "%s\\%s", dir_path, name_u8);
            wchar_t wchild[1024];
            MultiByteToWideChar(CP_UTF8, 0, child, -1, wchild, 1024);
            if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) &&
                !(fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
                remove_tree_rec(child);
                RemoveDirectoryW(wchild);
            } else if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) &&
                       (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
                RemoveDirectoryW(wchild);
            } else {
                SetFileAttributesW(wchild, FILE_ATTRIBUTE_NORMAL);
                DeleteFileW(wchild);
            }
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    wchar_t wdir[1024];
    MultiByteToWideChar(CP_UTF8, 0, dir_path, -1, wdir, 1024);
    RemoveDirectoryW(wdir);
#else
    char cmd[1200];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", dir_path);
    (void)!system(cmd);
#endif
}

typedef struct {
    DaemonOpts opts;
#ifdef _WIN32
    HANDLE thread;
#else
    pthread_t thread;
#endif
} DaemonThreadCtx;

#ifdef _WIN32
static unsigned __stdcall daemon_thread_fn(void *arg) {
    DaemonThreadCtx *ctx = (DaemonThreadCtx *)arg;
    ls_daemon_run(&ctx->opts);
    return 0;
}
#else
static void *daemon_thread_fn(void *arg) {
    DaemonThreadCtx *ctx = (DaemonThreadCtx *)arg;
    ls_daemon_run(&ctx->opts);
    return NULL;
}
#endif

static void start_daemon_thread(DaemonThreadCtx *ctx) {
#ifdef _WIN32
    uintptr_t h = _beginthreadex(NULL, 512 * 1024, daemon_thread_fn, ctx, 0, NULL);
    assert(h != 0);
    ctx->thread = (HANDLE)h;
#else
    assert(pthread_create(&ctx->thread, NULL, daemon_thread_fn, ctx) == 0);
#endif
}

static void stop_daemon_thread(DaemonThreadCtx *ctx) {
    char *resp = ls_ipc_query(ctx->opts.sock_path, "STOP");
    free(resp);
#ifdef _WIN32
    assert(WaitForSingleObject(ctx->thread, 5000) == WAIT_OBJECT_0);
    CloseHandle(ctx->thread);
#else
    pthread_join(ctx->thread, NULL);
#endif
}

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

    /* Cross-platform Windows reserved device names & illegal characters */
    assert(ls_sanitize_relpath("CON.txt", out, sizeof(out)));
    assert(strcmp(out, "_CON.txt") == 0);
    assert(ls_sanitize_relpath("sub/nul/a:b*c?.txt...", out, sizeof(out)));
    assert(strcmp(out, "sub/_nul/a_b_c_.txt") == 0);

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
        assert(strncmp(ifaces[i].ip_str, "127.", 4) != 0);
    }
}

static void test_usage_and_history(void) {
    char tmp_dir[512];
    assert(make_temp_test_dir("hist", tmp_dir, sizeof(tmp_dir)));

    set_env_var("LOCALSEND_LITE_CONFIG", tmp_dir);
    set_env_var("LOCALSEND_LITE_FLUTTER_PREFS", "/nonexistent/prefs.json");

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

    /* History append / load / stats / clear */
    LsHistoryEntry e1 = { 0 };
    e1.ts = 1700000001;
    snprintf(e1.dir, sizeof(e1.dir), "out");
    snprintf(e1.kind, sizeof(e1.kind), "file");
    e1.ok = true;
    snprintf(e1.peer, sizeof(e1.peer), "iPhone");
    snprintf(e1.ip, sizeof(e1.ip), "192.168.1.15");
    snprintf(e1.fp, sizeof(e1.fp), "%s", fp_b);
    e1.count = 2;
    e1.bytes = 1048576;
    snprintf(e1.item, sizeof(e1.item), "photo_1.jpg (+1)");
    assert(ls_history_append(&c, &e1));

    LsHistoryEntry e2 = { 0 };
    e2.ts = 1700000005;
    snprintf(e2.dir, sizeof(e2.dir), "in");
    snprintf(e2.kind, sizeof(e2.kind), "text");
    e2.ok = true;
    snprintf(e2.peer, sizeof(e2.peer), "MacBook");
    snprintf(e2.ip, sizeof(e2.ip), "192.168.1.20");
    e2.count = 1;
    e2.bytes = 42;
    snprintf(e2.item, sizeof(e2.item), "[text]");
    assert(ls_history_append(&c, &e2));

    LsHistoryEntry e3 = { 0 };
    e3.ts = 1700000009;
    snprintf(e3.dir, sizeof(e3.dir), "out");
    snprintf(e3.kind, sizeof(e3.kind), "file");
    e3.ok = false;
    snprintf(e3.peer, sizeof(e3.peer), "WinPC");
    e3.count = 1;
    e3.bytes = 512;
    snprintf(e3.item, sizeof(e3.item), "archive.zip");
    snprintf(e3.err, sizeof(e3.err), "HTTP 403");
    assert(ls_history_append(&c, &e3));

    int h_sent = 0, h_recv = 0, h_fail = 0;
    ls_history_stats(&c, &h_sent, &h_recv, &h_fail);
    assert(h_sent == 1 && h_recv == 1 && h_fail == 1);

    LsHistoryEntry *loaded = NULL;
    int h_cnt = ls_history_load(&c, &loaded);
    assert(h_cnt == 3 && loaded != NULL);
    assert(strcmp(loaded[0].peer, "iPhone") == 0 && loaded[0].count == 2);
    assert(strcmp(loaded[1].dir, "in") == 0 && strcmp(loaded[1].item, "[text]") == 0);
    assert(!loaded[2].ok && strcmp(loaded[2].err, "HTTP 403") == 0);
    free(loaded);

    assert(ls_history_clear(&c));
    assert(ls_history_load(&c, &loaded) == 0);

    ls_crypto_free(&c);
    remove_tree_rec(tmp_dir);
}

static void test_crypto_mtls_and_daemon_roundtrip(void) {
    char tmp_dir[256];
    assert(make_temp_test_dir("roundtrip", tmp_dir, sizeof(tmp_dir)));

    char cfg_dir[560], untrusted_cfg[560], dl_dir[512], sock_path[512];
    snprintf(cfg_dir, sizeof(cfg_dir), "%s" LS_SEP "cfg" LS_SEP "localsend-lite", tmp_dir);
    snprintf(untrusted_cfg, sizeof(untrusted_cfg), "%s" LS_SEP "untrusted_cfg", tmp_dir);
    snprintf(dl_dir, sizeof(dl_dir), "%s" LS_SEP "dl", tmp_dir);
#ifdef _WIN32
    char pipe_rnd[17];
    ls_random_hex(pipe_rnd, 6);
    snprintf(sock_path, sizeof(sock_path), "\\\\.\\pipe\\localsend-test-%s", pipe_rnd);
#else
    snprintf(sock_path, sizeof(sock_path), "%s/ls.sock", tmp_dir);
#endif
    assert(ls_mkdir_p(dl_dir, true));

    set_env_var("LOCALSEND_LITE_FLUTTER_PREFS", "/nonexistent/prefs.json");
    set_env_var("LS_NO_GUI", "1");

    /* Trusted identity */
    set_env_var("LOCALSEND_LITE_CONFIG", cfg_dir);
    LsCrypto cli_crypto;
    assert(ls_crypto_init(&cli_crypto, false, true));
    assert(strlen(cli_crypto.fingerprint) == 64);
    assert(ls_add_trusted_fp(&cli_crypto, cli_crypto.fingerprint, "Trusted Self"));

    /* Untrusted identity */
    set_env_var("LOCALSEND_LITE_CONFIG", untrusted_cfg);
    LsCrypto untrusted_crypto;
    assert(ls_crypto_init(&untrusted_crypto, false, true));
    assert(strcmp(untrusted_crypto.fingerprint, cli_crypto.fingerprint) != 0);

    set_env_var("LOCALSEND_LITE_CONFIG", cfg_dir);

    uint16_t port = (uint16_t)(48000 + (ls_getpid() % 10000));
    DaemonThreadCtx dctx;
    memset(&dctx, 0, sizeof(dctx));
    dctx.opts.port = port;
    dctx.opts.loopback_only = true;
    dctx.opts.no_desktop = true;
    snprintf(dctx.opts.dest_dir, sizeof(dctx.opts.dest_dir), "%s", dl_dir);
    snprintf(dctx.opts.sock_path, sizeof(dctx.opts.sock_path), "%s", sock_path);
    snprintf(dctx.opts.alias, sizeof(dctx.opts.alias), "test-pc");
    start_daemon_thread(&dctx);

    /* 1. Trusted mTLS client succeeds on /info */
    HttpClientResp info_resp;
    bool ready = false;
    for (int i = 0; i < 60; i++) {
        if (http_client_json(&cli_crypto, NULL, true, "127.0.0.1", port, "GET",
                             "/api/localsend/v2/info", NULL, 500, &info_resp)) {
            if (info_resp.status_code == 200) ready = true;
            http_client_resp_free(&info_resp);
            if (ready) break;
        }
        ls_sleep_ms(50);
    }
    assert(ready);

    /* 2. Untrusted mTLS client MUST be rejected before reading HTTP /info or /prepare-upload */
    HttpClientResp unauth;
    assert(!http_client_json(&untrusted_crypto, NULL, false, "127.0.0.1", port, "GET",
                             "/api/localsend/v2/info", NULL, 1000, &unauth));
    assert(!http_client_json(&untrusted_crypto, NULL, false, "127.0.0.1", port, "POST",
                             "/api/localsend/v2/prepare-upload", "{}", 1000, &unauth));

    /* 3. Plain HTTP without TLS MUST be rejected immediately */
    ls_sock_t raw_sock = ls_tcp_connect_timeout("127.0.0.1", port, 1000);
    assert(ls_sock_valid(raw_sock));
    const char *plain_req = "GET /api/localsend/v2/info HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
    Conn plain_c = { .sock = raw_sock, .ssl = NULL };
    conn_write_all(&plain_c, plain_req, strlen(plain_req));
    char plain_rx[64] = "";
    ssize_t prx = ls_sock_recv(raw_sock, plain_rx, sizeof(plain_rx), false);
    assert(prx <= 0);
    ls_sock_close(raw_sock);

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

    char src_file[600];
    snprintf(src_file, sizeof(src_file), "%s" LS_SEP "sample.txt", tmp_dir);
    assert(ls_write_atomic_file(src_file, payload, sizeof(payload) - 1, false));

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
        ls_file_t rf = ls_open_read_seq(src_file);
        assert(ls_file_valid(rf));
        int ustatus = 0;
        assert(http_client_upload_file(&cli_crypto, true, "127.0.0.1", port, uq,
                                       rf, (int64_t)(sizeof(payload) - 1), 3000, &ustatus, NULL, 0));
        assert(ustatus == 200);
        ls_file_close(rf);
        json_free(pd);
    }

    char out1[640], out2[640];
    snprintf(out1, sizeof(out1), "%s" LS_SEP "sample.txt", dl_dir);
    snprintf(out2, sizeof(out2), "%s" LS_SEP "sample (2).txt", dl_dir);
    LsFileStat st1, st2;
    assert(ls_stat_path(out1, true, &st1) && (size_t)st1.size == sizeof(payload) - 1);
    assert(ls_stat_path(out2, true, &st2) && (size_t)st2.size == sizeof(payload) - 1);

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

    ls_sock_t csock = ls_tcp_connect_timeout("127.0.0.1", port, 1000);
    assert(ls_sock_valid(csock));
    SSL *cssl = SSL_new(cli_crypto.client_ctx);
    assert(cssl != NULL);
    SSL_set_fd(cssl, (int)csock);
    assert(SSL_connect(cssl) == 1);
    char chunk_req[1024];
    int clen = snprintf(chunk_req, sizeof(chunk_req),
                        "POST /api/localsend/v2/upload?sessionId=%s&fileId=%s&token=%s HTTP/1.1\r\n"
                        "Host: 127.0.0.1\r\n"
                        "Transfer-Encoding: chunked\r\n"
                        "Connection: close\r\n\r\n"
                        "5\r\nhello\r\n0\r\n\r\n",
                        bsid, "f1", btok);
    Conn cc = { .sock = csock, .ssl = cssl };
    assert(conn_write_all(&cc, chunk_req, (size_t)clen));
    char resp_line[256] = "";
    assert(SSL_read(cssl, resp_line, sizeof(resp_line) - 1) > 0);
    assert(strstr(resp_line, "422") != NULL);
    SSL_shutdown(cssl);
    SSL_free(cssl);
    ls_sock_close(csock);
    json_free(bd);

    /* 7. Authenticated IPC STATUS + HISTORY + GUEST window check */
    char *s_raw = ls_ipc_query(sock_path, "STATUS");
    assert(s_raw != NULL && strstr(s_raw, "\"test-pc\"") != NULL);
    free(s_raw);

    char *h_raw = ls_ipc_query(sock_path, "HISTORY 10");
    assert(h_raw != NULL && strstr(h_raw, "sample.txt") != NULL && strstr(h_raw, "SHA-256 mismatch") != NULL);
    free(h_raw);

    char *g_ack = ls_ipc_query(sock_path, "GUEST");
    assert(g_ack != NULL && strncmp(g_ack, "ON", 2) == 0);
    free(g_ack);

    HttpClientResp g_info;
    assert(http_client_json(&untrusted_crypto, NULL, false, "127.0.0.1", port, "GET",
                            "/api/localsend/v2/info", NULL, 1000, &g_info));
    assert(g_info.status_code == 200);
    http_client_resp_free(&g_info);
    assert(!ls_is_trusted_fp(&cli_crypto, untrusted_crypto.fingerprint));

    g_ack = ls_ipc_query(sock_path, "GUEST");
    assert(g_ack != NULL && strncmp(g_ack, "OFF", 3) == 0);
    free(g_ack);

    assert(!http_client_json(&untrusted_crypto, NULL, false, "127.0.0.1", port, "GET",
                             "/api/localsend/v2/info", NULL, 1000, &unauth));

    /* 8. Concurrent 2-file upload + IPC STATUS responsiveness mid-stream */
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

    ls_sock_t sfd1 = ls_tcp_connect_timeout("127.0.0.1", port, 1000);
    assert(ls_sock_valid(sfd1));
    SSL *ssl1 = SSL_new(cli_crypto.client_ctx);
    assert(ssl1 != NULL);
    SSL_set_fd(ssl1, (int)sfd1);
    assert(SSL_connect(ssl1) == 1);
    char slow_hdr[1024];
    int shlen = snprintf(slow_hdr, sizeof(slow_hdr),
                         "POST /api/localsend/v2/upload?sessionId=%s&fileId=f_slow&token=%s HTTP/1.1\r\n"
                         "Host: 127.0.0.1\r\n"
                         "Content-Length: 10\r\n"
                         "Connection: close\r\n\r\n"
                         "hello",
                         csid, tok_slow);
    Conn sc1 = { .sock = sfd1, .ssl = ssl1 };
    assert(conn_write_all(&sc1, slow_hdr, (size_t)shlen));

    s_raw = ls_ipc_query(sock_path, "STATUS");
    assert(s_raw != NULL && strstr(s_raw, "\"test-pc\"") != NULL);
    free(s_raw);

    char fast_src[600];
    snprintf(fast_src, sizeof(fast_src), "%s" LS_SEP "fast_src.txt", tmp_dir);
    assert(ls_write_atomic_file(fast_src, "fast", 4, false));

    char uq_fast[512];
    snprintf(uq_fast, sizeof(uq_fast), "/api/localsend/v2/upload?sessionId=%s&fileId=f_fast&token=%s",
             csid, tok_fast);
    ls_file_t ffd = ls_open_read_seq(fast_src);
    assert(ls_file_valid(ffd));
    int fast_status = 0;
    assert(http_client_upload_file(&cli_crypto, true, "127.0.0.1", port, uq_fast,
                                   ffd, 4, 3000, &fast_status, NULL, 0));
    assert(fast_status == 200);
    ls_file_close(ffd);

    assert(conn_write_all(&sc1, "world", 5));
    char slow_resp[256] = "";
    assert(SSL_read(ssl1, slow_resp, sizeof(slow_resp) - 1) > 0);
    assert(strstr(slow_resp, "200") != NULL);
    SSL_shutdown(ssl1);
    SSL_free(ssl1);
    ls_sock_close(sfd1);
    json_free(cd);

    char out_slow[640], out_fast[640];
    snprintf(out_slow, sizeof(out_slow), "%s" LS_SEP "slow.txt", dl_dir);
    snprintf(out_fast, sizeof(out_fast), "%s" LS_SEP "fast.txt", dl_dir);
    LsFileStat st_slow, st_fast;
    assert(ls_stat_path(out_slow, true, &st_slow) && st_slow.size == 10);
    assert(ls_stat_path(out_fast, true, &st_fast) && st_fast.size == 4);

    /* 9. HTTP/1.1 Keep-Alive over single TLS session */
    ls_sock_t ka_fd = ls_tcp_connect_timeout("127.0.0.1", port, 1000);
    assert(ls_sock_valid(ka_fd));
    SSL *ka_ssl = SSL_new(cli_crypto.client_ctx);
    assert(ka_ssl != NULL);
    SSL_set_fd(ka_ssl, (int)ka_fd);
    assert(SSL_connect(ka_ssl) == 1);
    Conn ka_c = { .sock = ka_fd, .ssl = ka_ssl };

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
    assert(ls_strcasestr(ka_buf, "Connection: keep-alive") != NULL);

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
    ls_sock_close(ka_fd);

    /* 10. Oversized chunked upload rejected with 413 */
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

    ls_sock_t ofd = ls_tcp_connect_timeout("127.0.0.1", port, 1000);
    assert(ls_sock_valid(ofd));
    SSL *ossl = SSL_new(cli_crypto.client_ctx);
    assert(ossl != NULL);
    SSL_set_fd(ossl, (int)ofd);
    assert(SSL_connect(ossl) == 1);
    char ovr_req[1024];
    int olen = snprintf(ovr_req, sizeof(ovr_req),
                        "POST /api/localsend/v2/upload?sessionId=%s&fileId=f1&token=%s HTTP/1.1\r\n"
                        "Host: 127.0.0.1\r\n"
                        "Transfer-Encoding: chunked\r\n"
                        "Connection: close\r\n\r\n"
                        "5\r\nhello\r\n0\r\n\r\n",
                        ovr_sid, ovr_tok);
    Conn oc = { .sock = ofd, .ssl = ossl };
    assert(conn_write_all(&oc, ovr_req, (size_t)olen));
    char ovr_resp[256] = "";
    assert(SSL_read(ossl, ovr_resp, sizeof(ovr_resp) - 1) > 0);
    assert(strstr(ovr_resp, "413") != NULL);
    SSL_shutdown(ossl);
    SSL_free(ossl);
    ls_sock_close(ofd);
    json_free(ovd);

    char out_ovr[640];
    snprintf(out_ovr, sizeof(out_ovr), "%s" LS_SEP "oversized.txt", dl_dir);
    assert(!ls_stat_path(out_ovr, true, NULL));

    /* 11. Symlink / Reparse-point destination directory escape MUST be blocked */
    char outside_dir[640], link_sub[640], escaped_target[660];
    snprintf(outside_dir, sizeof(outside_dir), "%s" LS_SEP "outside", tmp_dir);
    snprintf(link_sub, sizeof(link_sub), "%s" LS_SEP "linksub", dl_dir);
    snprintf(escaped_target, sizeof(escaped_target), "%s" LS_SEP "evil.txt", outside_dir);
    assert(ls_mkdir_p(outside_dir, true));

    bool made_link = false;
#ifdef _WIN32
    wchar_t wlink[1024], wout[1024];
    MultiByteToWideChar(CP_UTF8, 0, link_sub, -1, wlink, 1024);
    MultiByteToWideChar(CP_UTF8, 0, outside_dir, -1, wout, 1024);
    typedef BOOLEAN(WINAPI * CreateSymLinkWFn)(LPCWSTR, LPCWSTR, DWORD);
    HMODULE hK32 = GetModuleHandleW(L"kernel32.dll");
    CreateSymLinkWFn fnSym = hK32 ? (CreateSymLinkWFn)(void *)GetProcAddress(hK32, "CreateSymbolicLinkW") : NULL;
    if (fnSym && fnSym(wlink, wout, SYMBOLIC_LINK_FLAG_DIRECTORY | 0x2 /* ALLOW_UNPRIVILEGED_CREATE */)) {
        made_link = true;
    } else if (fnSym && fnSym(wlink, wout, SYMBOLIC_LINK_FLAG_DIRECTORY)) {
        made_link = true;
    }
#else
    made_link = (symlink(outside_dir, link_sub) == 0);
#endif

    if (made_link) {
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

        ls_sock_t sfd2 = ls_tcp_connect_timeout("127.0.0.1", port, 1000);
        assert(ls_sock_valid(sfd2));
        SSL *sssl2 = SSL_new(cli_crypto.client_ctx);
        assert(sssl2 != NULL);
        SSL_set_fd(sssl2, (int)sfd2);
        assert(SSL_connect(sssl2) == 1);
        char sym_req[1024];
        int slen = snprintf(sym_req, sizeof(sym_req),
                            "POST /api/localsend/v2/upload?sessionId=%s&fileId=f1&token=%s HTTP/1.1\r\n"
                            "Host: 127.0.0.1\r\n"
                            "Content-Length: 5\r\n"
                            "Connection: close\r\n\r\nhello",
                            sym_sid, sym_tok);
        Conn sc2 = { .sock = sfd2, .ssl = sssl2 };
        assert(conn_write_all(&sc2, sym_req, (size_t)slen));
        char sym_resp[256] = "";
        assert(SSL_read(sssl2, sym_resp, sizeof(sym_resp) - 1) > 0);
        assert(strstr(sym_resp, "500") != NULL);
        SSL_shutdown(sssl2);
        SSL_free(sssl2);
        ls_sock_close(sfd2);
        json_free(symd);
        assert(!ls_stat_path(escaped_target, true, NULL));
    }

    /* 12. UDP multicast announce -> fast unicast mTLS /register + non-blocking STATUS */
    char peer_cfg[560];
    snprintf(peer_cfg, sizeof(peer_cfg), "%s" LS_SEP "peer_cfg", tmp_dir);
    set_env_var("LOCALSEND_LITE_CONFIG", peer_cfg);
    LsCrypto peer_crypto;
    assert(ls_crypto_init(&peer_crypto, true, false));
    set_env_var("LOCALSEND_LITE_CONFIG", cfg_dir);
    assert(ls_add_trusted_fp(&cli_crypto, peer_crypto.fingerprint, "Trusted Mock Phone"));

    ls_sock_t mock_sock = ls_tcp_listen(0, true);
    assert(ls_sock_valid(mock_sock));
    struct sockaddr_in maddr;
    socklen_t mlen = sizeof(maddr);
    assert(getsockname(mock_sock, (struct sockaddr *)&maddr, &mlen) == 0);
    uint16_t mock_port = ntohs(maddr.sin_port);

    ls_sock_t udp_tx = ls_udp_open(0, true);
    assert(ls_sock_valid(udp_tx));
    struct sockaddr_in udp_dst;
    memset(&udp_dst, 0, sizeof(udp_dst));
    udp_dst.sin_family = AF_INET;
    udp_dst.sin_port = htons(port);
    inet_pton(AF_INET, "127.0.0.1", &udp_dst.sin_addr);

    /* 12a. Untrusted fingerprint ignored */
    char mcast_untrusted[512];
    snprintf(mcast_untrusted, sizeof(mcast_untrusted),
             "{\"alias\":\"Rogue\",\"version\":\"2.1\",\"deviceModel\":\"iPhone\","
             "\"deviceType\":\"mobile\",\"fingerprint\":\"%s\",\"port\":%u,"
             "\"protocol\":\"https\",\"announce\":true}",
             untrusted_crypto.fingerprint, (unsigned)mock_port);
    assert(sendto(udp_tx, mcast_untrusted, (int)strlen(mcast_untrusted), 0,
                  (struct sockaddr *)&udp_dst, sizeof(udp_dst)) > 0);
    assert(!ls_sock_wait_readable(mock_sock, 150));

    /* 12b. Trusted fingerprint triggers mTLS POST /api/localsend/v2/register */
    int64_t t0 = ls_mono_ms();
    char mcast_trusted[512];
    snprintf(mcast_trusted, sizeof(mcast_trusted),
             "{\"alias\":\"Mystic Orange\",\"version\":\"2.1\",\"deviceModel\":\"iPhone\","
             "\"deviceType\":\"mobile\",\"fingerprint\":\"%s\",\"port\":%u,"
             "\"protocol\":\"https\",\"announce\":true}",
             peer_crypto.fingerprint, (unsigned)mock_port);
    assert(sendto(udp_tx, mcast_trusted, (int)strlen(mcast_trusted), 0,
                  (struct sockaddr *)&udp_dst, sizeof(udp_dst)) > 0);

    assert(ls_sock_wait_readable(mock_sock, 2000));
    ls_sock_t accepted_sock = ls_platform_tcp_accept(mock_sock, NULL);
    assert(ls_sock_valid(accepted_sock));
    SSL *mssl = SSL_new(peer_crypto.server_ctx);
    assert(mssl != NULL);
    SSL_set_fd(mssl, (int)accepted_sock);
    assert(SSL_accept(mssl) == 1);
    char peer_fp_rx[65] = "";
    assert(ls_peer_cert_fingerprint(mssl, peer_fp_rx));
    assert(strcmp(peer_fp_rx, cli_crypto.fingerprint) == 0);

    Conn mc = { .sock = accepted_sock, .ssl = mssl };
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
    int64_t reg_ms = ls_mono_ms() - t0;
    SSL_shutdown(mssl);
    SSL_free(mssl);
    ls_sock_close(accepted_sock);
    ls_sock_close(mock_sock);

    /* 12c. Slow peer during /register must NOT block IPC STATUS */
    ls_sleep_ms(50);
    ls_sock_t slow_sock = ls_tcp_listen(0, true);
    assert(ls_sock_valid(slow_sock));
    struct sockaddr_in saddr;
    socklen_t slen_s = sizeof(saddr);
    assert(getsockname(slow_sock, (struct sockaddr *)&saddr, &slen_s) == 0);
    uint16_t slow_port = ntohs(saddr.sin_port);
    snprintf(mcast_trusted, sizeof(mcast_trusted),
             "{\"alias\":\"SlowPhone\",\"version\":\"2.1\",\"deviceModel\":\"iPhone\","
             "\"deviceType\":\"mobile\",\"fingerprint\":\"%s\",\"port\":%u,"
             "\"protocol\":\"https\",\"announce\":true}",
             peer_crypto.fingerprint, (unsigned)slow_port);
    assert(sendto(udp_tx, mcast_trusted, (int)strlen(mcast_trusted), 0,
                  (struct sockaddr *)&udp_dst, sizeof(udp_dst)) > 0);
    assert(ls_sock_wait_readable(slow_sock, 1500));
    ls_sock_t slow_conn = ls_platform_tcp_accept(slow_sock, NULL);
    assert(ls_sock_valid(slow_conn));

    t0 = ls_mono_ms();
    s_raw = ls_ipc_query(sock_path, "STATUS");
    int64_t status_ms = ls_mono_ms() - t0;
    assert(s_raw != NULL && strstr(s_raw, "\"test-pc\"") != NULL);
    free(s_raw);
    assert(status_ms < 500);
    ls_printf("UDP announce -> mTLS /register: %lld ms, STATUS while slow peer: %lld ms\n",
              (long long)reg_ms, (long long)status_ms);

    ls_sock_close(slow_conn);
    ls_sock_close(slow_sock);

    /* 12d. PAIR mode resilience:
     *   - already-trusted peer calling /info or /register must NOT close PAIR window
     *   - untrusted peer sending UDP multicast with announce:false triggers outbound /register,
     *     gets paired into trusted.conf, preserves custom port in PEERS, and closes PAIR window
     */
    char pair_ack_buf[64] = "";
    char *p_ack = ls_ipc_query(sock_path, "PAIR");
    assert(p_ack != NULL && strncmp(p_ack, "OK", 2) == 0);
    free(p_ack);

    HttpClientResp t_info;
    assert(http_client_json(&cli_crypto, NULL, true, "127.0.0.1", port, "GET",
                            "/api/localsend/v2/info", NULL, 1000, &t_info));
    assert(t_info.status_code == 200);
    http_client_resp_free(&t_info);

    HttpClientResp t_reg;
    assert(http_client_json(&cli_crypto, NULL, true, "127.0.0.1", port, "POST",
                            "/api/localsend/v2/register",
                            "{\"alias\":\"AlreadyTrusted\",\"version\":\"2.1\",\"deviceModel\":\"Phone\"}",
                            1000, &t_reg));
    assert(t_reg.status_code == 200);
    http_client_resp_free(&t_reg);

    s_raw = ls_ipc_query(sock_path, "STATUS");
    assert(s_raw != NULL && strstr(s_raw, "\"pairing\":true") != NULL);
    free(s_raw);

    char new_cfg[560];
    snprintf(new_cfg, sizeof(new_cfg), "%s" LS_SEP "new_pair_cfg", tmp_dir);
    set_env_var("LOCALSEND_LITE_CONFIG", new_cfg);
    LsCrypto new_crypto;
    assert(ls_crypto_init(&new_crypto, true, true));
    set_env_var("LOCALSEND_LITE_CONFIG", cfg_dir);
    assert(!ls_is_trusted_fp(&cli_crypto, new_crypto.fingerprint));

    ls_sock_t new_sock = ls_tcp_listen(0, true);
    assert(ls_sock_valid(new_sock));
    struct sockaddr_in naddr;
    socklen_t nlen = sizeof(naddr);
    assert(getsockname(new_sock, (struct sockaddr *)&naddr, &nlen) == 0);
    uint16_t new_port = ntohs(naddr.sin_port);

    char mcast_new[512];
    snprintf(mcast_new, sizeof(mcast_new),
             "{\"alias\":\"NewWinPhone\",\"version\":\"2.1\",\"deviceModel\":\"Android\","
             "\"deviceType\":\"mobile\",\"fingerprint\":\"%s\",\"port\":%u,"
             "\"protocol\":\"https\",\"announce\":false}",
             new_crypto.fingerprint, (unsigned)new_port);
    assert(sendto(udp_tx, mcast_new, (int)strlen(mcast_new), 0,
                  (struct sockaddr *)&udp_dst, sizeof(udp_dst)) > 0);

    assert(ls_sock_wait_readable(new_sock, 2000));
    ls_sock_t n_acc = ls_platform_tcp_accept(new_sock, NULL);
    assert(ls_sock_valid(n_acc));
    SSL *nssl = SSL_new(new_crypto.server_ctx);
    assert(nssl != NULL);
    SSL_set_fd(nssl, (int)n_acc);
    assert(SSL_accept(nssl) == 1);
    Conn nc = { .sock = n_acc, .ssl = nssl };
    HttpReq nreq;
    assert(http_read_request(&nc, &nreq));
    char *nbody = NULL;
    size_t nbody_len = 0;
    assert(http_read_body_mem(&nc, &nreq, &nbody, &nbody_len, 4096));
    free(nbody);
    char nresp[512];
    snprintf(nresp, sizeof(nresp),
             "{\"alias\":\"NewWinPhone\",\"version\":\"2.1\",\"deviceModel\":\"Android\","
             "\"deviceType\":\"mobile\",\"fingerprint\":\"%s\",\"download\":false}",
             new_crypto.fingerprint);
    assert(http_send_response_ex(&nc, 200, "OK", "application/json", nresp, strlen(nresp), false));
    SSL_shutdown(nssl);
    SSL_free(nssl);
    ls_sock_close(n_acc);
    ls_sock_close(new_sock);

    bool paired_ok = false;
    for (int w = 0; w < 40; w++) {
        if (ls_is_trusted_fp(&cli_crypto, new_crypto.fingerprint)) {
            paired_ok = true;
            break;
        }
        ls_sleep_ms(50);
    }
    assert(paired_ok);

    s_raw = ls_ipc_query(sock_path, "STATUS");
    assert(s_raw != NULL && strstr(s_raw, "\"pairing\":false") != NULL);
    free(s_raw);

    char *peers_raw = ls_ipc_query(sock_path, "PEERS");
    snprintf(pair_ack_buf, sizeof(pair_ack_buf), "\"port\":%u", (unsigned)new_port);
    assert(peers_raw != NULL && strstr(peers_raw, "NewWinPhone") != NULL &&
           strstr(peers_raw, pair_ack_buf) != NULL);
    free(peers_raw);

    /* 12e. Outgoing CLI send while daemon is in PAIR mode pairs receiver and sends file */
    p_ack = ls_ipc_query(sock_path, "PAIR");
    assert(p_ack != NULL && strncmp(p_ack, "OK", 2) == 0);
    free(p_ack);

    char out_pair_cfg[560];
    snprintf(out_pair_cfg, sizeof(out_pair_cfg), "%s" LS_SEP "out_pair_cfg", tmp_dir);
    set_env_var("LOCALSEND_LITE_CONFIG", out_pair_cfg);
    LsCrypto out_cli_crypto;
    assert(ls_crypto_init(&out_cli_crypto, false, true));
    char target_pair[64];
    snprintf(target_pair, sizeof(target_pair), "127.0.0.1:%u", (unsigned)port);
    char pair_file[600];
    snprintf(pair_file, sizeof(pair_file), "%s" LS_SEP "pair_out.txt", tmp_dir);
    assert(ls_write_atomic_file(pair_file, "pair-send", 9, false));
    char *send_pair_argv[] = { "send", pair_file, "--to", target_pair, "--wait", "2", "--sock", sock_path, NULL };
    assert(ls_client_main(8, send_pair_argv) == 0);
    assert(ls_is_trusted_fp(&out_cli_crypto, cli_crypto.fingerprint));
    s_raw = ls_ipc_query(sock_path, "STATUS");
    assert(s_raw != NULL && strstr(s_raw, "\"pairing\":false") != NULL);
    free(s_raw);
    ls_crypto_free(&out_cli_crypto);
    ls_crypto_free(&new_crypto);
    set_env_var("LOCALSEND_LITE_CONFIG", cfg_dir);

    ls_sock_close(udp_tx);

    /* 13. Full CLI end-to-end send (file + text) from distinct trusted identity into running daemon + verify history */
    assert(ls_add_trusted_fp(&peer_crypto, cli_crypto.fingerprint, "Trusted Daemon"));
    set_env_var("LOCALSEND_LITE_CONFIG", peer_cfg);
    char cli_src[600];
    snprintf(cli_src, sizeof(cli_src), "%s" LS_SEP "cli_e2e.txt", tmp_dir);
    assert(ls_write_atomic_file(cli_src, "CLI E2E cross-platform payload\n", 31, false));
    char target_arg[64];
    snprintf(target_arg, sizeof(target_arg), "127.0.0.1:%u", (unsigned)port);
    char *send_f_argv[] = { "send", cli_src, "--to", target_arg, "--wait", "2", "--sock", sock_path, NULL };
    assert(ls_client_main(8, send_f_argv) == 0);

    char *send_t_argv[] = { "send", "-t", "cross-platform hello", "--to", target_arg, "--wait", "2", "--sock", sock_path, NULL };
    assert(ls_client_main(9, send_t_argv) == 0);

    /* Check sender history (peer_cfg) and receiver history (cfg_dir) */
    char *hist_argv[] = { "send", "history", "5", NULL };
    assert(ls_client_main(3, hist_argv) == 0);
    set_env_var("LOCALSEND_LITE_CONFIG", cfg_dir);
    assert(ls_client_main(3, hist_argv) == 0);

    ls_crypto_free(&peer_crypto);

    char cli_out[640];
    snprintf(cli_out, sizeof(cli_out), "%s" LS_SEP "cli_e2e.txt", dl_dir);
    LsFileStat st_cli;
    assert(ls_stat_path(cli_out, true, &st_cli) && st_cli.size == 31);

    stop_daemon_thread(&dctx);
    ls_crypto_free(&cli_crypto);
    ls_crypto_free(&untrusted_crypto);
    remove_tree_rec(tmp_dir);
}

static void test_mcast_sync_real_lan(void) {
#ifdef __linux__
    LanIface ifaces[16];
    int lan_n = ls_list_lan_ifaces(ifaces, 16);
    ls_sock_t fd = ls_udp_open(0, false);
    assert(ls_sock_valid(fd));

    LanIface joined[16];
    int joined_n = 0;
    int rc = ls_udp_sync_mcast(fd, false, joined, &joined_n, 16, false);
    if (lan_n > 0) {
        assert(rc >= 1 && joined_n >= 1);
        FILE *fp = fopen("/proc/net/igmp", "r");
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
    ls_sock_close(fd);
#endif
}

static void test_default_alias_and_autostart(void) {
    char buf[64];
    set_env_var("LOCALSEND_ALIAS", "workstation\x1b[0m");
    ls_default_alias(buf, sizeof(buf));
    assert(strcmp(buf, "workstation[0m") == 0);

    set_env_var("LOCALSEND_ALIAS", NULL);
    ls_default_alias(buf, sizeof(buf));
    assert(buf[0] != '\0');

#ifdef _WIN32
    /* On Windows/Wine, verify real HKCU\Software\Microsoft\Windows\CurrentVersion\Run lifecycle */
    bool was_en = false;
    char detail[512] = "";
    assert(ls_autostart_status(&was_en, detail, sizeof(detail)));
    if (!was_en) {
        const char *extra[] = { "--dir", "C:\\My Downloads", "--alias", "Win Test" };
        assert(ls_autostart_enable(4, extra, detail, sizeof(detail)));
        bool now_en = false;
        assert(ls_autostart_status(&now_en, detail, sizeof(detail)) && now_en);
        assert(strstr(detail, "--no-console") != NULL);
        assert(strstr(detail, "\"C:\\My Downloads\"") != NULL);
        assert(strstr(detail, "\"Win Test\"") != NULL);
        assert(ls_autostart_disable(detail, sizeof(detail)));
        assert(ls_autostart_status(&now_en, detail, sizeof(detail)) && !now_en);
    }
#endif
}

static void test_launch_dir_unlock(void) {
    char tmp_dir[512];
    assert(make_temp_test_dir("cwdlock", tmp_dir, sizeof(tmp_dir)));
    char saved_cwd[512] = "";
#ifdef _WIN32
    wchar_t wsave[512], wtmp[512];
    assert(GetCurrentDirectoryW(512, wsave) > 0);
    WideCharToMultiByte(CP_UTF8, 0, wsave, -1, saved_cwd, sizeof(saved_cwd), NULL, NULL);
    MultiByteToWideChar(CP_UTF8, 0, tmp_dir, -1, wtmp, 512);
    assert(SetCurrentDirectoryW(wtmp));
    ls_chdir_safe_dir();
    assert(RemoveDirectoryW(wtmp));
    SetCurrentDirectoryW(wsave);
#else
    assert(getcwd(saved_cwd, sizeof(saved_cwd)) != NULL);
    assert(chdir(tmp_dir) == 0);
    ls_chdir_safe_dir();
    assert(rmdir(tmp_dir) == 0);
    assert(chdir(saved_cwd) == 0);
#endif
}

int main(int argc, char **argv) {
    ls_platform_init(&argc, &argv);
    test_json();
    test_sanitize_and_markup();
    test_default_alias_and_autostart();
    test_launch_dir_unlock();
    test_lan_ifaces_excludes_virtual();
    test_mcast_sync_real_lan();
    test_usage_and_history();
    test_crypto_mtls_and_daemon_roundtrip();
    ls_printf("All localsend-lite C tests passed\n");
    ls_platform_cleanup();
    return 0;
}
