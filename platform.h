#pragma once

#ifdef _WIN32
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#if defined(_MSC_VER) && !defined(_SSIZE_T_DEFINED)
#define _SSIZE_T_DEFINED
typedef intptr_t ssize_t;
#endif
typedef SOCKET ls_sock_t;
#define LS_INVALID_SOCK INVALID_SOCKET
typedef HANDLE ls_file_t;
#define LS_INVALID_FILE INVALID_HANDLE_VALUE
typedef HANDLE ls_ipc_conn_t;
#define LS_INVALID_IPC INVALID_HANDLE_VALUE
typedef SRWLOCK ls_mutex_t;
typedef CONDITION_VARIABLE ls_cond_t;
#define LS_PATH_SEP "\\"
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/types.h>
typedef int ls_sock_t;
#define LS_INVALID_SOCK (-1)
typedef int ls_file_t;
#define LS_INVALID_FILE (-1)
typedef int ls_ipc_conn_t;
#define LS_INVALID_IPC (-1)
typedef pthread_mutex_t ls_mutex_t;
typedef pthread_cond_t ls_cond_t;
#define LS_PATH_SEP "/"
#endif

#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

#if defined(__GNUC__) || defined(__clang__)
#define LS_PRINTF_FMT(a, b) __attribute__((format(printf, a, b)))
#else
#define LS_PRINTF_FMT(a, b)
#endif

/* ---- Process init, console UTF-8 & locale ---- */
void ls_platform_init(int *argc, char ***argv);
void ls_platform_cleanup(void);
bool ls_getenv_utf8(const char *name, char *out, size_t out_sz);
bool ls_is_ru(void);
#define LS_TR(ru, en) (ls_is_ru() ? (ru) : (en))

void ls_printf(const char *fmt, ...) LS_PRINTF_FMT(1, 2);
void ls_eprintf(const char *fmt, ...) LS_PRINTF_FMT(1, 2);
bool ls_readline(char *buf, size_t sz);
bool ls_stdin_is_tty(void);
bool ls_stdout_is_tty(void);
bool ls_launched_standalone_console(void);

/* ---- Portable string & time helpers ---- */
int ls_strcasecmp(const char *a, const char *b);
int ls_strncasecmp(const char *a, const char *b, size_t n);
const char *ls_strcasestr(const char *haystack, const char *needle);
const void *ls_memmem(const void *haystack, size_t hlen, const void *needle, size_t nlen);
char *ls_strtok_r(char *str, const char *delim, char **saveptr);
bool ls_localtime(time_t t, struct tm *out_tm);

int64_t ls_mono_ms(void);
int64_t ls_mono_sec(void);
int64_t ls_wall_sec(void);
void ls_sleep_ms(int ms);
int64_t ls_getpid(void);

/* ---- Signals, memory & daemon lifecycle ---- */
void ls_install_daemon_signals(volatile int *stop_flag);
void ls_signal_daemon_stop(void);
void ls_trim_heap(void);
bool ls_get_memory_summary(int64_t pid, bool is_self, char *out, size_t out_sz);
bool ls_detach_console_if_needed(void);
bool ls_spawn_background_daemon(int argc, char **argv, int skip_flag_idx, int64_t *out_pid);
bool ls_wait_pid_exit(int64_t pid, int timeout_ms);
bool ls_handoff_to_installed_launcher(const char *installed_exe);

/* ---- Autostart & self-install management (systemd / launchd / Win32 HKCU Run + PATH) ---- */
bool ls_autostart_enable(int extra_argc, const char *const *extra_argv,
                         char *detail_out, size_t detail_sz);
bool ls_autostart_disable(char *detail_out, size_t detail_sz);
bool ls_autostart_status(bool *out_enabled, char *detail_out, size_t detail_sz);

bool ls_install_self(int extra_argc, const char *const *extra_argv,
                     char *installed_path_out, size_t path_sz,
                     char *detail_out, size_t detail_sz);
bool ls_uninstall_self(char *detail_out, size_t detail_sz);

/* ---- Threading & synchronization ---- */
void ls_mutex_init(ls_mutex_t *mu);
void ls_mutex_destroy(ls_mutex_t *mu);
void ls_mutex_lock(ls_mutex_t *mu);
void ls_mutex_unlock(ls_mutex_t *mu);

void ls_cond_init(ls_cond_t *cv);
void ls_cond_destroy(ls_cond_t *cv);
void ls_cond_broadcast(ls_cond_t *cv);
bool ls_cond_wait_ms(ls_cond_t *cv, ls_mutex_t *mu, int timeout_ms);

typedef void (*ls_thread_fn)(void *arg);
bool ls_thread_spawn_detached(ls_thread_fn fn, void *arg);

/* ---- Paths, filesystem & hardened file operations ---- */
typedef struct {
    int64_t size;
    int64_t mtime_sec;
    int64_t mtime_nsec;
    uint64_t file_id;
    bool is_dir;
    bool is_reg;
    bool is_symlink;
} LsFileStat;

bool ls_get_config_dir(char *out, size_t out_sz);
bool ls_get_flutter_prefs_path(char *out, size_t out_sz);
const char *ls_platform_downloads_dir(char *buf, size_t sz);
const char *ls_platform_sock_path(char *buf, size_t sz);
const char *ls_platform_hostname(char *buf, size_t sz);
const char *ls_platform_device_model(char *buf, size_t sz);
bool ls_is_abs_path(const char *path);
bool ls_abspath(const char *path, char *out, size_t out_sz);
void ls_chdir_safe_dir(void);

bool ls_mkdir_p(const char *dir, bool private_only);
bool ls_stat_path(const char *path, bool follow_symlinks, LsFileStat *out);
bool ls_file_readable(const char *path);
bool ls_unlink_file(const char *path);

bool ls_read_file_small(const char *path, char **out, size_t *out_len, size_t max_sz);
bool ls_write_atomic_file(const char *path, const void *data, size_t len, bool private_only);
bool ls_append_private_file(const char *path, const void *data, size_t len);

static inline bool ls_file_valid(ls_file_t f) {
    return f != LS_INVALID_FILE;
}

ls_file_t ls_open_read_seq(const char *path);
ls_file_t ls_create_part_file(const char *part_path);
ssize_t ls_file_read(ls_file_t f, void *buf, size_t len);
bool ls_file_write_all(ls_file_t f, const void *buf, size_t len);
void ls_file_flush_window(ls_file_t f, int64_t total, int64_t *sync_off, int64_t *evict_off);
bool ls_file_sync_and_close(ls_file_t f, bool drop_cache);
void ls_file_close(ls_file_t f);

/* Directory walker callback for sending directories safely (skips symlinks/reparse points) */
typedef bool (*ls_walk_cb)(const char *abs_path, const char *rel_name, int64_t size, void *ctx);
bool ls_walk_path(const char *input_path, ls_walk_cb cb, void *ctx);

/* Hardened non-overwriting publish (refuses symlinks/reparse points in dest_dir/rel_path) */
bool ls_publish_unique_file(const char *part_path, const char *dest_dir, const char *rel_path,
                            char *final_out, size_t final_sz);

bool ls_create_temp_png(const void *data, size_t len, char *path_out, size_t path_sz);

/* ---- Network sockets ---- */
typedef struct {
    char name[64];
    int ifindex;
    struct in_addr ip;
    struct in_addr mask;
    char ip_str[INET_ADDRSTRLEN];
} LanIface;

static inline bool ls_sock_valid(ls_sock_t s) {
#ifdef _WIN32
    return s != INVALID_SOCKET;
#else
    return s >= 0;
#endif
}

void ls_sock_close(ls_sock_t s);
bool ls_sock_set_timeouts(ls_sock_t s, int timeout_ms);
bool ls_sock_set_nodelay(ls_sock_t s);
ssize_t ls_sock_recv(ls_sock_t s, void *buf, size_t len, bool peek);
ssize_t ls_sock_send(ls_sock_t s, const void *buf, size_t len);
bool ls_sock_wait_readable(ls_sock_t s, int timeout_ms);

int ls_platform_list_lan_ifaces(LanIface *out, int max_ifaces);
ls_sock_t ls_platform_tcp_listen(uint16_t port, bool loopback_only);
ls_sock_t ls_platform_tcp_accept(ls_sock_t listen_sock, struct sockaddr_storage *peer_out);
ls_sock_t ls_platform_tcp_connect_timeout(const char *ip, uint16_t port, int timeout_ms);
int ls_platform_tcp_probe_batch(const uint32_t *ips_host, int count, uint16_t port,
                                int timeout_ms, bool *open_out);

ls_sock_t ls_platform_udp_open(uint16_t port, bool loopback_only);
bool ls_platform_mcast_op(ls_sock_t udp_sock, bool join, const LanIface *iface);
void ls_platform_udp_send_mcast(ls_sock_t udp_sock, uint16_t port,
                                const char *data, size_t len, bool loopback_only);

/* ---- Authenticated Local IPC (Unix socket + peer UID / Named Pipe + User SID DACL) ---- */
typedef struct LsIpcServer LsIpcServer;

LsIpcServer *ls_ipc_listen(const char *sock_path);
void ls_ipc_server_close(LsIpcServer *srv);
ls_ipc_conn_t ls_ipc_accept(LsIpcServer *srv);

static inline bool ls_ipc_valid(ls_ipc_conn_t c) {
    return c != LS_INVALID_IPC;
}

void ls_ipc_close(ls_ipc_conn_t c);
ssize_t ls_ipc_read(ls_ipc_conn_t c, void *buf, size_t len);
bool ls_ipc_write_all(ls_ipc_conn_t c, const void *buf, size_t len);
char *ls_ipc_query(const char *sock_path, const char *cmd);

/* ---- Daemon event multiplexer ---- */
typedef struct LsPoller LsPoller;

typedef struct {
    bool tcp_ready;
    bool udp_ready;
    bool ipc_ready;
    bool net_changed;
} LsPollEvents;

LsPoller *ls_poller_create(ls_sock_t tcp_sock, ls_sock_t udp_sock,
                           LsIpcServer *ipc_srv, bool watch_net);
void ls_poller_destroy(LsPoller *p);
int ls_poller_wait(LsPoller *p, int timeout_ms, LsPollEvents *out);

/* ---- Clipboard & desktop notifications ---- */
typedef enum {
    LS_CLIP_NONE = 0,
    LS_CLIP_TEXT,
    LS_CLIP_PNG,
    LS_CLIP_FILES
} LsClipKind;

typedef struct {
    LsClipKind kind;
    char *data;       /* UTF-8 text, raw PNG bytes, or '\n'-separated UTF-8 file paths */
    size_t len;
} LsClipData;

void ls_clip_data_free(LsClipData *cd);
bool ls_clipboard_read(LsClipData *out);
void ls_clipboard_write_text(const char *text, size_t len);

uint32_t ls_notify_status(uint32_t replace_id, const char *icon,
                          const char *summary, const char *body, bool wait_id);
void ls_notify_simple(const char *app_name, const char *icon,
                      const char *summary, const char *body);
void ls_notify_received(const char *summary, const char *body,
                        const char *dest_dir, const char *saved_file);
