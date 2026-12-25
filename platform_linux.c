#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "platform.h"
#include "localsend.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <limits.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#ifdef __GLIBC__
#include <malloc.h>
#endif
#include <net/if.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

static volatile int *g_stop_ptr = NULL;

static void on_posix_stop_sig(int sig) {
    (void)sig;
    if (g_stop_ptr) *g_stop_ptr = 1;
}

void ls_platform_init(int *argc, char ***argv) {
    (void)argc;
    (void)argv;
    struct sigaction sa_ign;
    memset(&sa_ign, 0, sizeof(sa_ign));
    sa_ign.sa_handler = SIG_IGN;
    sigaction(SIGPIPE, &sa_ign, NULL);
}

void ls_platform_cleanup(void) {}

bool ls_getenv_utf8(const char *name, char *out, size_t out_sz) {
    if (!name || !out || out_sz == 0) return false;
    const char *v = getenv(name);
    if (!v || !*v) {
        out[0] = '\0';
        return false;
    }
    snprintf(out, out_sz, "%s", v);
    return true;
}

bool ls_is_ru(void) {
    const char *ov = getenv("LOCALSEND_LANG");
    if (ov && *ov) return ls_strncasecmp(ov, "ru", 2) == 0;
    const char *vars[] = { "LC_ALL", "LC_MESSAGES", "LANG" };
    for (size_t i = 0; i < 3; i++) {
        const char *v = getenv(vars[i]);
        if (v && *v && strcmp(v, "C") != 0 && strcmp(v, "POSIX") != 0) {
            return ls_strncasecmp(v, "ru", 2) == 0;
        }
    }
    return false;
}

void ls_printf(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stdout, fmt, ap);
    va_end(ap);
    fflush(stdout);
}

void ls_eprintf(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fflush(stderr);
}

bool ls_readline(char *buf, size_t sz) {
    if (!buf || sz == 0) return false;
    return fgets(buf, (int)sz, stdin) != NULL;
}

bool ls_stdin_is_tty(void) {
    return isatty(STDIN_FILENO) != 0;
}

bool ls_stdout_is_tty(void) {
    return isatty(STDOUT_FILENO) != 0;
}

bool ls_launched_standalone_console(void) {
    return false;
}

bool ls_handoff_to_installed_launcher(const char *installed_exe) {
    (void)installed_exe;
    return false;
}

void ls_chdir_safe_dir(void) {
    const char *home = getenv("HOME");
    if (!home || !*home || chdir(home) != 0) {
        if (chdir("/") != 0) {}
    }
}

bool ls_abspath(const char *path, char *out, size_t out_sz) {
    if (!path || !*path || !out || out_sz == 0) return false;
    char resolved[PATH_MAX];
    if (realpath(path, resolved)) {
        snprintf(out, out_sz, "%s", resolved);
        return true;
    }
    if (path[0] == '/') {
        if (out != path) snprintf(out, out_sz, "%s", path);
        return true;
    }
    char cwd[PATH_MAX];
    if (getcwd(cwd, sizeof(cwd))) {
        char combined[PATH_MAX * 2 + 2];
        snprintf(combined, sizeof(combined), "%s/%s", cwd, path);
        snprintf(out, out_sz, "%s", combined);
        return true;
    }
    if (out != path) snprintf(out, out_sz, "%s", path);
    return false;
}

bool ls_wait_pid_exit(int64_t pid, int timeout_ms) {
    if (pid <= 0) return true;
    int64_t deadline = ls_mono_ms() + (timeout_ms > 0 ? timeout_ms : 1000);
    while (true) {
        if (kill((pid_t)pid, 0) != 0 && errno == ESRCH) return true;
        if (ls_mono_ms() >= deadline) return false;
        ls_sleep_ms(50);
    }
}

bool ls_localtime(time_t t, struct tm *out_tm) {
    return localtime_r(&t, out_tm) != NULL;
}

int64_t ls_mono_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + (int64_t)(ts.tv_nsec / 1000000);
}

int64_t ls_mono_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec;
}

int64_t ls_wall_sec(void) {
    return (int64_t)time(NULL);
}

void ls_sleep_ms(int ms) {
    if (ms <= 0) return;
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (long)(ms % 1000) * 1000000L;
    while (nanosleep(&ts, &ts) == -1 && errno == EINTR) {}
}

int64_t ls_getpid(void) {
    return (int64_t)getpid();
}

void ls_install_daemon_signals(volatile int *stop_flag) {
    umask(0077);
    g_stop_ptr = stop_flag;

    struct sigaction sa_ign;
    memset(&sa_ign, 0, sizeof(sa_ign));
    sa_ign.sa_handler = SIG_IGN;
    sigaction(SIGPIPE, &sa_ign, NULL);
    sigaction(SIGHUP, &sa_ign, NULL);

    struct sigaction sa_chld;
    memset(&sa_chld, 0, sizeof(sa_chld));
    sa_chld.sa_handler = SIG_DFL;
    sa_chld.sa_flags = SA_NOCLDWAIT | SA_RESTART;
    sigaction(SIGCHLD, &sa_chld, NULL);

    struct sigaction sa_stop;
    memset(&sa_stop, 0, sizeof(sa_stop));
    sa_stop.sa_handler = on_posix_stop_sig;
    sigaction(SIGINT, &sa_stop, NULL);
    sigaction(SIGTERM, &sa_stop, NULL);
}

void ls_signal_daemon_stop(void) {
    if (g_stop_ptr) *g_stop_ptr = 1;
}

void ls_trim_heap(void) {
#ifdef __GLIBC__
    malloc_trim(0);
#endif
}

bool ls_get_memory_summary(int64_t pid, bool is_self, char *out, size_t out_sz) {
    if (!out || out_sz == 0) return false;
    out[0] = '\0';
    if (is_self && pid <= 0) pid = (int64_t)getpid();
    if (pid <= 0) return false;

    char spath[128];
    snprintf(spath, sizeof(spath), "/proc/%lld/smaps_rollup", (long long)pid);
    FILE *f = fopen(spath, "r");
    if (!f) return false;

    char line[256], pss[64] = "", pdirty[64] = "", panon[64] = "";
    while (fgets(line, sizeof(line), f)) {
        char *v = NULL;
        char *dst = NULL;
        if (strncmp(line, "Pss:", 4) == 0) {
            v = line + 4;
            dst = pss;
        } else if (strncmp(line, "Pss_Anon:", 9) == 0) {
            v = line + 9;
            dst = panon;
        } else if (strncmp(line, "Private_Dirty:", 14) == 0) {
            v = line + 14;
            dst = pdirty;
        }
        if (v && dst) {
            while (*v == ' ') v++;
            snprintf(dst, 64, "%.63s", v);
            dst[strcspn(dst, "\r\n")] = '\0';
        }
    }
    fclose(f);
    if (!*pss && !*pdirty) return false;
    snprintf(out, out_sz, "Private_Dirty %s · Pss_Anon %s · PSS %s",
             *pdirty ? pdirty : "-", *panon ? panon : "-", *pss ? pss : "-");
    return true;
}

bool ls_detach_console_if_needed(void) {
    return true;
}

static bool get_self_exe_path(char *out, size_t out_sz) {
    ssize_t n = readlink("/proc/self/exe", out, out_sz - 1);
    if (n <= 0) return false;
    out[n] = '\0';
    return true;
}

bool ls_spawn_background_daemon(int argc, char **argv, int skip_flag_idx, int64_t *out_pid) {
    char exe[PATH_MAX];
    if (!get_self_exe_path(exe, sizeof(exe))) return false;

    pid_t pid = fork();
    if (pid < 0) return false;
    if (pid == 0) {
        setsid();
        ls_chdir_safe_dir();
        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            dup2(devnull, STDIN_FILENO);
            dup2(devnull, STDOUT_FILENO);
            dup2(devnull, STDERR_FILENO);
            if (devnull > 2) close(devnull);
        }
        char **nargv = calloc((size_t)argc + 3, sizeof(char *));
        if (!nargv) _exit(127);
        int k = 0;
        bool has_nocon = false;
        nargv[k++] = exe;
        for (int i = 1; i < argc; i++) {
            if (i == skip_flag_idx) continue;
            if (strcmp(argv[i], "--no-console") == 0) has_nocon = true;
            nargv[k++] = argv[i];
        }
        if (!has_nocon) nargv[k++] = "--no-console";
        nargv[k] = NULL;
        execv(exe, nargv);
        _exit(127);
    }
    if (out_pid) *out_pid = (int64_t)pid;
    return true;
}

/* ---- Autostart via systemd --user ---- */

static bool get_systemd_unit_path(char *out, size_t out_sz) {
    const char *xdg = getenv("XDG_CONFIG_HOME");
    const char *home = getenv("HOME");
    if (xdg && *xdg) {
        snprintf(out, out_sz, "%s/systemd/user/localsend-lite.service", xdg);
        return true;
    }
    if (home && *home) {
        snprintf(out, out_sz, "%s/.config/systemd/user/localsend-lite.service", home);
        return true;
    }
    return false;
}

static int run_cmd_quiet(char *const argv[]) {
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            dup2(devnull, STDIN_FILENO);
            dup2(devnull, STDOUT_FILENO);
            dup2(devnull, STDERR_FILENO);
            if (devnull > 2) close(devnull);
        }
        execvp(argv[0], argv);
        _exit(127);
    }
    int st = 0;
    if (waitpid(pid, &st, 0) < 0) return -1;
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

static void systemd_append_quoted(SBuf *sb, const char *arg) {
    bool need = (*arg == '\0' || strpbrk(arg, " \t\"'\\$") != NULL);
    if (!need) {
        sbuf_append_cstr(sb, arg);
        return;
    }
    sbuf_append_ch(sb, '"');
    for (const char *p = arg; *p; p++) {
        if (*p == '\\' || *p == '"') sbuf_append_ch(sb, '\\');
        sbuf_append_ch(sb, *p);
    }
    sbuf_append_ch(sb, '"');
}

static bool linux_rewrite_unit_execstart(const char *unit_path, const char *exe) {
    char *raw = NULL;
    size_t rlen = 0;
    if (!ls_read_file_small(unit_path, &raw, &rlen, 65536)) return false;

    const char *home = getenv("HOME");
    char home_bin[PATH_MAX] = "";
    if (home && *home) snprintf(home_bin, sizeof(home_bin), "%s/.local/bin/send", home);

    SBuf out;
    sbuf_init(&out, rlen + 128);
    bool modified = false;
    bool found_exec = false;

    const char *p = raw;
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t llen = nl ? (size_t)(nl - p) : strlen(p);
        size_t trim = llen;
        if (trim > 0 && p[trim - 1] == '\r') trim--;

        if (trim >= 10 && strncmp(p, "ExecStart=", 10) == 0) {
            found_exec = true;
            char cur_line[PATH_MAX + 64];
            size_t cl = trim < sizeof(cur_line) - 1 ? trim : sizeof(cur_line) - 1;
            memcpy(cur_line, p + 10, cl);
            cur_line[cl] = '\0';

            bool matches_exe = (strncmp(cur_line, exe, strlen(exe)) == 0) &&
                               (cur_line[strlen(exe)] == ' ' || cur_line[strlen(exe)] == '\0');
            bool matches_pct_h = (home_bin[0] && strcmp(exe, home_bin) == 0 &&
                                  strncmp(cur_line, "%h/.local/bin/send", 18) == 0 &&
                                  (cur_line[18] == ' ' || cur_line[18] == '\0'));
            if (matches_exe || matches_pct_h) {
                sbuf_append(&out, p, llen);
            } else {
                sbuf_append_cstr(&out, "ExecStart=");
                systemd_append_quoted(&out, exe);
                sbuf_append_cstr(&out, " daemon");
                modified = true;
            }
        } else {
            sbuf_append(&out, p, llen);
        }
        if (nl) sbuf_append_ch(&out, '\n');
        p = nl ? nl + 1 : p + llen;
    }
    free(raw);

    bool ok = true;
    if (found_exec && modified && !out.oom) {
        ok = ls_write_atomic_file(unit_path, out.data, out.len, false);
    }
    sbuf_free(&out);
    return found_exec && ok;
}

static bool linux_autostart_enable_for_exe(const char *exe, int extra_argc,
                                           const char *const *extra_argv,
                                           bool force_rewrite,
                                           char *detail_out, size_t detail_sz) {
    char unit_path[PATH_MAX];
    if (!get_systemd_unit_path(unit_path, sizeof(unit_path)) || !exe || !*exe) {
        if (detail_out && detail_sz) snprintf(detail_out, detail_sz, "cannot resolve HOME or executable path");
        return false;
    }

    /* Preserve user's existing custom unit directives (Environment=, PartOf=, etc.) when extra_argc == 0 */
    bool exists = (access(unit_path, F_OK) == 0);
    bool updated_existing = false;
    if (exists && extra_argc == 0) {
        updated_existing = linux_rewrite_unit_execstart(unit_path, exe);
    }
    if (!exists || extra_argc > 0 || (force_rewrite && !updated_existing)) {
        char unit_dir[PATH_MAX];
        snprintf(unit_dir, sizeof(unit_dir), "%s", unit_path);
        char *sl = strrchr(unit_dir, '/');
        if (sl) {
            *sl = '\0';
            ls_mkdir_p(unit_dir, false);
        }
        SBuf sb;
        sbuf_init(&sb, 512);
        sbuf_append_cstr(&sb,
                         "[Unit]\n"
                         "Description=Ultra-light LocalSend v2 receiver and discovery daemon\n"
                         "After=network-online.target\n"
                         "Wants=network-online.target\n\n"
                         "[Service]\n"
                         "Type=simple\n"
                         "ExecStart=");
        systemd_append_quoted(&sb, exe);
        sbuf_append_cstr(&sb, " daemon");
        for (int i = 0; i < extra_argc; i++) {
            if (!extra_argv[i]) continue;
            sbuf_append_ch(&sb, ' ');
            systemd_append_quoted(&sb, extra_argv[i]);
        }
        sbuf_append_cstr(&sb,
                         "\n"
                         "Restart=on-failure\n"
                         "RestartSec=2\n"
                         "MemoryHigh=64M\n"
                         "MemoryMax=256M\n\n"
                         "[Install]\n"
                         "WantedBy=default.target\n");
        bool wok = !sb.oom && ls_write_atomic_file(unit_path, sb.data, sb.len, false);
        sbuf_free(&sb);
        if (!wok) {
            if (detail_out && detail_sz) snprintf(detail_out, detail_sz, "failed to write %s", unit_path);
            return false;
        }
    }

    char *const reload_argv[] = { "systemctl", "--user", "daemon-reload", NULL };
    (void)run_cmd_quiet(reload_argv);
    char *const en_argv[] = { "systemctl", "--user", "enable", "--now", "localsend-lite.service", NULL };
    int rc = run_cmd_quiet(en_argv);
    if (rc == 0 && force_rewrite) {
        char *const rest_argv[] = { "systemctl", "--user", "restart", "localsend-lite.service", NULL };
        (void)run_cmd_quiet(rest_argv);
    }
    if (detail_out && detail_sz) {
        if (rc == 0) {
            snprintf(detail_out, detail_sz, "systemd --user (%s)", unit_path);
        } else {
            snprintf(detail_out, detail_sz, "unit saved (%s), systemctl --user exit %d", unit_path, rc);
        }
    }
    return rc == 0 || access(unit_path, F_OK) == 0;
}

bool ls_autostart_enable(int extra_argc, const char *const *extra_argv,
                         char *detail_out, size_t detail_sz) {
    char exe[PATH_MAX];
    if (!get_self_exe_path(exe, sizeof(exe))) {
        if (detail_out && detail_sz) snprintf(detail_out, detail_sz, "cannot resolve /proc/self/exe");
        return false;
    }
    return linux_autostart_enable_for_exe(exe, extra_argc, extra_argv, false, detail_out, detail_sz);
}

bool ls_autostart_disable(char *detail_out, size_t detail_sz) {
    char *const dis_argv[] = { "systemctl", "--user", "disable", "--now", "localsend-lite.service", NULL };
    int rc = run_cmd_quiet(dis_argv);
    if (detail_out && detail_sz) {
        snprintf(detail_out, detail_sz, "systemctl --user disable --now localsend-lite.service (rc=%d)", rc);
    }
    return rc == 0;
}

bool ls_autostart_status(bool *out_enabled, char *detail_out, size_t detail_sz) {
    char unit_path[PATH_MAX] = "";
    get_systemd_unit_path(unit_path, sizeof(unit_path));
    char *const chk_argv[] = { "systemctl", "--user", "is-enabled", "localsend-lite.service", NULL };
    int rc = run_cmd_quiet(chk_argv);
    bool en = (rc == 0);
    if (!en && unit_path[0] && access(unit_path, F_OK) == 0) {
        if (detail_out && detail_sz) {
            snprintf(detail_out, detail_sz, "systemd unit present (%s), disabled", unit_path);
        }
        if (out_enabled) *out_enabled = false;
        return true;
    }
    if (out_enabled) *out_enabled = en;
    if (detail_out && detail_sz) {
        snprintf(detail_out, detail_sz, "systemd --user (%s)",
                 (unit_path[0] && access(unit_path, F_OK) == 0)
                     ? unit_path
                     : "/usr/lib/systemd/user/localsend-lite.service");
    }
    return true;
}

static bool copy_exec_atomic_posix(const char *src_path, const char *dst_path) {
    char *data = NULL;
    size_t len = 0;
    if (!ls_read_file_small(src_path, &data, &len, 32 * 1024 * 1024)) return false;
    char tmp[PATH_MAX + 64];
    char rnd[17];
    ls_random_hex(rnd, 8);
    snprintf(tmp, sizeof(tmp), "%s.tmp.%ld.%s", dst_path, (long)getpid(), rnd);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0755);
    if (fd < 0) {
        free(data);
        return false;
    }
    bool ok = ls_file_write_all(fd, data, len) && (fchmod(fd, 0755) == 0) && (fsync(fd) == 0);
    if (close(fd) != 0) ok = false;
    free(data);
    if (!ok || rename(tmp, dst_path) != 0) {
        unlink(tmp);
        return false;
    }
    return true;
}

bool ls_install_self(int extra_argc, const char *const *extra_argv,
                     char *installed_path_out, size_t path_sz,
                     char *detail_out, size_t detail_sz) {
    const char *home = getenv("HOME");
    char exe[PATH_MAX];
    if (!home || !*home || !get_self_exe_path(exe, sizeof(exe))) {
        if (detail_out && detail_sz) snprintf(detail_out, detail_sz, "cannot resolve HOME or executable");
        return false;
    }
    char bin_dir[PATH_MAX - 16], dst[PATH_MAX];
    snprintf(bin_dir, sizeof(bin_dir), "%s/.local/bin", home);
    if (!ls_mkdir_p(bin_dir, false)) return false;
    snprintf(dst, sizeof(dst), "%s/send", bin_dir);

    char sock_path[512];
    ls_platform_sock_path(sock_path, sizeof(sock_path));
    ls_stop_daemon_sync(sock_path, 4000);

    if (strcmp(exe, dst) != 0 && !copy_exec_atomic_posix(exe, dst)) {
        if (detail_out && detail_sz) snprintf(detail_out, detail_sz, "failed to copy to %s", dst);
        return false;
    }

    char auto_det[512] = "";
    linux_autostart_enable_for_exe(dst, extra_argc, extra_argv, true, auto_det, sizeof(auto_det));

    /* Fallback for non-systemd environments: start installed copy directly if IPC is not up */
    char *probe = ls_ipc_query(sock_path, "STATUS");
    if (probe) {
        free(probe);
    } else {
        pid_t pid = fork();
        if (pid == 0) {
            setsid();
            ls_chdir_safe_dir();
            int devnull = open("/dev/null", O_RDWR);
            if (devnull >= 0) {
                dup2(devnull, STDIN_FILENO);
                dup2(devnull, STDOUT_FILENO);
                dup2(devnull, STDERR_FILENO);
                if (devnull > 2) close(devnull);
            }
            char *nargv[24];
            int k = 0;
            nargv[k++] = dst;
            nargv[k++] = "daemon";
            nargv[k++] = "--no-console";
            for (int i = 0; i < extra_argc && k < 23; i++) {
                if (extra_argv[i]) nargv[k++] = (char *)extra_argv[i];
            }
            nargv[k] = NULL;
            execv(dst, nargv);
            _exit(127);
        }
        for (int w = 0; w < 60; w++) {
            probe = ls_ipc_query(sock_path, "STATUS");
            if (probe) {
                free(probe);
                break;
            }
            ls_sleep_ms(50);
        }
    }

    const char *path_env = getenv("PATH");
    bool in_path = (path_env && strstr(path_env, bin_dir) != NULL);
    if (installed_path_out && path_sz) snprintf(installed_path_out, path_sz, "%s", dst);
    if (detail_out && detail_sz) {
        snprintf(detail_out, detail_sz, "%s · %s",
                 in_path ? "PATH ok" : "add ~/.local/bin to PATH", auto_det);
    }
    return true;
}

bool ls_uninstall_self(char *detail_out, size_t detail_sz) {
    char sock_path[512];
    ls_platform_sock_path(sock_path, sizeof(sock_path));
    ls_stop_daemon_sync(sock_path, 4000);

    char dis_det[256] = "";
    ls_autostart_disable(dis_det, sizeof(dis_det));

    char unit_path[PATH_MAX];
    if (get_systemd_unit_path(unit_path, sizeof(unit_path))) unlink(unit_path);
    const char *home = getenv("HOME");
    if (home && *home) {
        char dst[PATH_MAX];
        snprintf(dst, sizeof(dst), "%s/.local/bin/send", home);
        unlink(dst);
    }
    if (detail_out && detail_sz) {
        snprintf(detail_out, detail_sz, "~/.local/bin/send and systemd user unit removed");
    }
    return true;
}

/* ---- Threading ---- */

void ls_mutex_init(ls_mutex_t *mu) { pthread_mutex_init(mu, NULL); }
void ls_mutex_destroy(ls_mutex_t *mu) { pthread_mutex_destroy(mu); }
void ls_mutex_lock(ls_mutex_t *mu) { pthread_mutex_lock(mu); }
void ls_mutex_unlock(ls_mutex_t *mu) { pthread_mutex_unlock(mu); }

void ls_cond_init(ls_cond_t *cv) { pthread_cond_init(cv, NULL); }
void ls_cond_destroy(ls_cond_t *cv) { pthread_cond_destroy(cv); }
void ls_cond_broadcast(ls_cond_t *cv) { pthread_cond_broadcast(cv); }

bool ls_cond_wait_ms(ls_cond_t *cv, ls_mutex_t *mu, int timeout_ms) {
    struct timespec dl;
    clock_gettime(CLOCK_REALTIME, &dl);
    dl.tv_sec += timeout_ms / 1000;
    dl.tv_nsec += (long)(timeout_ms % 1000) * 1000000L;
    if (dl.tv_nsec >= 1000000000L) {
        dl.tv_sec += 1;
        dl.tv_nsec -= 1000000000L;
    }
    return pthread_cond_timedwait(cv, mu, &dl) == 0;
}

typedef struct {
    ls_thread_fn fn;
    void *arg;
} PosixThreadWrap;

static void *posix_thread_entry(void *raw) {
    PosixThreadWrap *w = (PosixThreadWrap *)raw;
    ls_thread_fn fn = w->fn;
    void *arg = w->arg;
    free(w);
    fn(arg);
    return NULL;
}

bool ls_thread_spawn_detached(ls_thread_fn fn, void *arg) {
    PosixThreadWrap *w = malloc(sizeof(*w));
    if (!w) return false;
    w->fn = fn;
    w->arg = arg;

    pthread_t tid;
    pthread_attr_t attr;
    if (pthread_attr_init(&attr) != 0) {
        free(w);
        return false;
    }
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstacksize(&attr, 512 * 1024);
    int rc = pthread_create(&tid, &attr, posix_thread_entry, w);
    pthread_attr_destroy(&attr);
    if (rc != 0) {
        free(w);
        return false;
    }
    return true;
}

/* ---- Paths & Filesystem ---- */

bool ls_is_abs_path(const char *path) {
    return path && path[0] == '/';
}

bool ls_mkdir_p(const char *dir, bool private_only) {
    if (!dir || !*dir) return false;
    mode_t mode = private_only ? 0700 : 0755;
    char tmp[1024];
    int len = snprintf(tmp, sizeof(tmp), "%s", dir);
    if (len <= 0 || (size_t)len >= sizeof(tmp)) return false;
    while (len > 1 && tmp[len - 1] == '/') tmp[--len] = '\0';

    if (mkdir(tmp, mode) != 0 && errno != EEXIST) {
        if (errno != ENOENT) return false;
        for (char *p = tmp + 1; *p; p++) {
            if (*p != '/') continue;
            *p = '\0';
            int rc = mkdir(tmp, mode);
            *p = '/';
            if (rc != 0 && errno != EEXIST) return false;
        }
        if (mkdir(tmp, mode) != 0 && errno != EEXIST) return false;
    }
    if (private_only && chmod(tmp, 0700) != 0) return false;
    return true;
}

bool ls_get_config_dir(char *out, size_t out_sz) {
    const char *ov = getenv("LOCALSEND_LITE_CONFIG");
    int len = 0;
    if (ov && *ov) {
        len = snprintf(out, out_sz, "%s", ov);
    } else {
        const char *xdg = getenv("XDG_CONFIG_HOME");
        const char *home = getenv("HOME");
        if (xdg && *xdg) {
            len = snprintf(out, out_sz, "%s/localsend-lite", xdg);
        } else if (home && *home) {
            len = snprintf(out, out_sz, "%s/.config/localsend-lite", home);
        } else {
            return false;
        }
    }
    if (len <= 0 || (size_t)len >= out_sz) return false;
    return ls_mkdir_p(out, true);
}

bool ls_get_flutter_prefs_path(char *out, size_t out_sz) {
    const char *ov = getenv("LOCALSEND_LITE_FLUTTER_PREFS");
    if (ov && *ov) {
        snprintf(out, out_sz, "%s", ov);
        return true;
    }
    const char *home = getenv("HOME");
    if (!home || !*home) return false;
    snprintf(out, out_sz, "%s/.local/share/org.localsend.localsend_app/shared_preferences.json", home);
    return true;
}

const char *ls_platform_downloads_dir(char *buf, size_t sz) {
    const char *ov = getenv("LOCALSEND_DIR");
    if (ov && ov[0] == '/') {
        snprintf(buf, sz, "%s", ov);
        return buf;
    }
    const char *xdg = getenv("XDG_DOWNLOAD_DIR");
    if (xdg && xdg[0] == '/') {
        snprintf(buf, sz, "%s", xdg);
        return buf;
    }
    const char *home = getenv("HOME");
    if (!home || !*home) home = "/tmp";
    char lower[512], upper[512];
    snprintf(lower, sizeof(lower), "%s/downloads", home);
    snprintf(upper, sizeof(upper), "%s/Downloads", home);
    struct stat st;
    if (stat(lower, &st) == 0 && S_ISDIR(st.st_mode)) {
        snprintf(buf, sz, "%s", lower);
    } else if (stat(upper, &st) == 0 && S_ISDIR(st.st_mode)) {
        snprintf(buf, sz, "%s", upper);
    } else {
        snprintf(buf, sz, "%s", upper);
    }
    return buf;
}

const char *ls_platform_sock_path(char *buf, size_t sz) {
    const char *rt = getenv("XDG_RUNTIME_DIR");
    if (rt && *rt) {
        snprintf(buf, sz, "%s/localsend-lite.sock", rt);
    } else {
        snprintf(buf, sz, "/tmp/localsend-lite-%u.sock", (unsigned)getuid());
    }
    return buf;
}

const char *ls_platform_hostname(char *buf, size_t sz) {
    char tmp[128] = "";
    if (gethostname(tmp, sizeof(tmp)) == 0 && tmp[0]) {
        tmp[sizeof(tmp) - 1] = '\0';
        char *dot = strchr(tmp, '.');
        if (dot) *dot = '\0';
        snprintf(buf, sz, "%s", tmp);
    } else {
        snprintf(buf, sz, "linux");
    }
    return buf;
}

const char *ls_platform_device_model(char *buf, size_t sz) {
    static char cached[64] = "";
    if (cached[0]) {
        snprintf(buf, sz, "%s", cached);
        return buf;
    }
    FILE *f = fopen("/etc/os-release", "r");
    if (f) {
        char line[256];
        while (fgets(line, sizeof(line), f)) {
            if (strncmp(line, "NAME=", 5) == 0 || strncmp(line, "PRETTY_NAME=", 12) == 0) {
                char *v = strchr(line, '=');
                if (!v) continue;
                v++;
                v[strcspn(v, "\r\n")] = '\0';
                size_t l = strlen(v);
                if (l >= 2 && ((v[0] == '"' && v[l - 1] == '"') || (v[0] == '\'' && v[l - 1] == '\''))) {
                    v[l - 1] = '\0';
                    v++;
                }
                if (*v) {
                    snprintf(cached, sizeof(cached), "%.63s", v);
                    if (strncmp(line, "NAME=", 5) == 0) break;
                }
            }
        }
        fclose(f);
    }
    if (!cached[0]) snprintf(cached, sizeof(cached), "Linux");
    snprintf(buf, sz, "%s", cached);
    return buf;
}

bool ls_stat_path(const char *path, bool follow_symlinks, LsFileStat *out) {
    if (!path) return false;
    struct stat st;
    int rc = follow_symlinks ? stat(path, &st) : lstat(path, &st);
    if (rc != 0) return false;
    if (out) {
        memset(out, 0, sizeof(*out));
        out->size = (int64_t)st.st_size;
        out->mtime_sec = (int64_t)st.st_mtime;
        out->mtime_nsec = (int64_t)st.st_mtim.tv_nsec;
        out->file_id = (uint64_t)st.st_ino;
        out->is_dir = S_ISDIR(st.st_mode);
        out->is_reg = S_ISREG(st.st_mode);
        out->is_symlink = S_ISLNK(st.st_mode);
    }
    return true;
}

bool ls_file_readable(const char *path) {
    return path && access(path, R_OK) == 0;
}

bool ls_unlink_file(const char *path) {
    return path && unlink(path) == 0;
}

bool ls_read_file_small(const char *path, char **out, size_t *out_len, size_t max_sz) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size < 0 || (size_t)st.st_size > max_sz) {
        close(fd);
        return false;
    }
    if (st.st_size == 0) {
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

bool ls_write_atomic_file(const char *path, const void *data, size_t len, bool private_only) {
    mode_t mode = private_only ? 0600 : 0644;
    char tmp[1088];
    char rnd[17];
    ls_random_hex(rnd, 8);
    snprintf(tmp, sizeof(tmp), "%s.tmp.%ld.%s", path, (long)getpid(), rnd);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode);
    if (fd < 0) return false;
    const uint8_t *p = (const uint8_t *)data;
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, p + off, len - off);
        if (w <= 0) {
            if (w < 0 && errno == EINTR) continue;
            close(fd);
            unlink(tmp);
            return false;
        }
        off += (size_t)w;
    }
    fchmod(fd, mode);
    bool ok = (fsync(fd) == 0);
    if (close(fd) != 0) ok = false;
    if (!ok || rename(tmp, path) != 0) {
        unlink(tmp);
        return false;
    }
    return true;
}

bool ls_append_private_file(const char *path, const void *data, size_t len) {
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return false;
    fchmod(fd, 0600);
    const uint8_t *p = (const uint8_t *)data;
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, p + off, len - off);
        if (w <= 0) {
            if (w < 0 && errno == EINTR) continue;
            close(fd);
            return false;
        }
        off += (size_t)w;
    }
    close(fd);
    return true;
}

ls_file_t ls_open_read_seq(const char *path) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        (void)posix_fadvise(fd, 0, 0, POSIX_FADV_SEQUENTIAL);
    }
    return fd;
}

ls_file_t ls_create_part_file(const char *part_path) {
    return open(part_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
}

ssize_t ls_file_read(ls_file_t f, void *buf, size_t len) {
    while (true) {
        ssize_t r = read(f, buf, len);
        if (r < 0 && errno == EINTR) continue;
        return r;
    }
}

bool ls_file_write_all(ls_file_t f, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(f, p + off, len - off);
        if (w <= 0) {
            if (w < 0 && errno == EINTR) continue;
            return false;
        }
        off += (size_t)w;
    }
    return true;
}

void ls_file_flush_window(ls_file_t f, int64_t total, int64_t *sync_off, int64_t *evict_off) {
    const int64_t win = 16 * 1024 * 1024;
    if (f < 0 || total - *sync_off < win) return;
    if (*sync_off > *evict_off) {
        (void)posix_fadvise(f, *evict_off, *sync_off - *evict_off, POSIX_FADV_DONTNEED);
        *evict_off = *sync_off;
    }
    (void)sync_file_range(f, *sync_off, total - *sync_off, SYNC_FILE_RANGE_WRITE);
    *sync_off = total;
}

bool ls_file_sync_and_close(ls_file_t f, bool drop_cache) {
    if (f < 0) return false;
    bool ok = (fsync(f) == 0);
    if (drop_cache) (void)posix_fadvise(f, 0, 0, POSIX_FADV_DONTNEED);
    if (close(f) != 0) ok = false;
    return ok;
}

void ls_file_close(ls_file_t f) {
    if (f >= 0) close(f);
}

static bool walk_dir_rec(const char *abs_dir, const char *rel_dir, ls_walk_cb cb, void *ctx) {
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
            walk_dir_rec(child_abs, child_rel, cb, ctx);
        } else if (S_ISREG(st.st_mode)) {
            if (!cb(child_abs, child_rel, (int64_t)st.st_size, ctx)) {
                closedir(d);
                return false;
            }
        }
    }
    closedir(d);
    return true;
}

bool ls_walk_path(const char *input_path, ls_walk_cb cb, void *ctx) {
    if (!input_path || !*input_path) return false;
    char path[1024];
    snprintf(path, sizeof(path), "%s", input_path);
    size_t len = strlen(path);
    while (len > 1 && path[len - 1] == '/') path[--len] = '\0';

    struct stat st;
    if (lstat(path, &st) != 0) return false;
    if (S_ISLNK(st.st_mode)) return false;

    const char *base = strrchr(path, '/');
    base = (base && base[1]) ? base + 1 : path;
    if (S_ISREG(st.st_mode)) {
        return cb(path, base, (int64_t)st.st_size, ctx);
    }
    if (S_ISDIR(st.st_mode)) {
        return walk_dir_rec(path, base, cb, ctx);
    }
    return false;
}

static int open_safe_subdir(const char *dest_dir, const char *rel_dir) {
    int dfd = open(dest_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0) return -1;
    if (!rel_dir || !*rel_dir) return dfd;

    char buf[512];
    snprintf(buf, sizeof(buf), "%s", rel_dir);
    char *save = NULL;
    for (char *seg = ls_strtok_r(buf, "/", &save); seg; seg = ls_strtok_r(NULL, "/", &save)) {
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

bool ls_publish_unique_file(const char *part_path, const char *dest_dir, const char *rel_path,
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
        snprintf(cand_name, sizeof(cand_name), "%.*s (%d)%s", (int)stem_len, base_name, n, ext);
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

bool ls_create_temp_png(const void *data, size_t len, char *path_out, size_t path_sz) {
    const char *rt = getenv("XDG_RUNTIME_DIR");
    snprintf(path_out, path_sz, "%s/localsend-clip-XXXXXX.png", (rt && *rt) ? rt : "/tmp");
    int fd = mkstemps(path_out, 4);
    if (fd < 0) {
        path_out[0] = '\0';
        return false;
    }
    fchmod(fd, 0600);
    fcntl(fd, F_SETFD, FD_CLOEXEC);
    bool ok = ls_file_write_all(fd, data, len);
    close(fd);
    if (!ok) {
        unlink(path_out);
        path_out[0] = '\0';
        return false;
    }
    return true;
}

/* ---- Network sockets ---- */

static bool is_virtual_iface_name(const char *name) {
    if (!name || !*name) return true;
    static const char *const prefixes[] = {
        "lo", "Meta", "meta", "tun", "tap", "utun",
        "wg", "docker", "br-", "veth", "virbr", "tailscale", "zt"
    };
    for (size_t i = 0; i < sizeof(prefixes) / sizeof(prefixes[0]); i++) {
        size_t plen = strlen(prefixes[i]);
        if (strcmp(prefixes[i], "lo") == 0) {
            if (strcmp(name, "lo") == 0) return true;
        } else if (strncmp(name, prefixes[i], plen) == 0) {
            return true;
        }
    }
    return false;
}

static bool is_disallowed_ipv4(uint32_t ip_host) {
    if ((ip_host >> 24) == 127) return true;
    if ((ip_host >> 16) == 0xA9FEu) return true;
    if ((ip_host & 0xFFFE0000u) == 0xC6120000u) return true;
    if (ip_host == 0) return true;
    return false;
}

int ls_platform_list_lan_ifaces(LanIface *out, int max_ifaces) {
    struct ifaddrs *ifa = NULL;
    if (getifaddrs(&ifa) != 0) return 0;
    int count = 0;
    for (struct ifaddrs *it = ifa; it && count < max_ifaces; it = it->ifa_next) {
        if (!it->ifa_addr || it->ifa_addr->sa_family != AF_INET) continue;
        if (!(it->ifa_flags & IFF_UP)) continue;
        if (it->ifa_flags & (IFF_LOOPBACK | IFF_POINTOPOINT)) continue;
        if (is_virtual_iface_name(it->ifa_name)) continue;

        const struct sockaddr_in *sin = (const struct sockaddr_in *)it->ifa_addr;
        uint32_t ip_host = ntohl(sin->sin_addr.s_addr);
        if (is_disallowed_ipv4(ip_host)) continue;

        unsigned int idx = if_nametoindex(it->ifa_name);
        if (idx == 0) continue;

        LanIface *li = &out[count];
        memset(li, 0, sizeof(*li));
        snprintf(li->name, sizeof(li->name), "%s", it->ifa_name);
        li->ifindex = (int)idx;
        li->ip = sin->sin_addr;
        if (it->ifa_netmask && it->ifa_netmask->sa_family == AF_INET) {
            li->mask = ((const struct sockaddr_in *)it->ifa_netmask)->sin_addr;
        } else {
            li->mask.s_addr = htonl(0xFFFFFF00u);
        }
        inet_ntop(AF_INET, &li->ip, li->ip_str, sizeof(li->ip_str));
        count++;
    }
    freeifaddrs(ifa);
    return count;
}

void ls_sock_close(ls_sock_t s) {
    if (s >= 0) close(s);
}

bool ls_sock_set_timeouts(ls_sock_t s, int timeout_ms) {
    if (s < 0) return false;
    struct timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    return true;
}

bool ls_sock_set_nodelay(ls_sock_t s) {
    if (s < 0) return false;
    int one = 1;
    return setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one)) == 0;
}

ssize_t ls_sock_recv(ls_sock_t s, void *buf, size_t len, bool peek) {
    int flags = peek ? MSG_PEEK : 0;
    while (true) {
        ssize_t r = recv(s, buf, len, flags);
        if (r < 0 && errno == EINTR) continue;
        return r;
    }
}

ssize_t ls_sock_send(ls_sock_t s, const void *buf, size_t len) {
    while (true) {
        ssize_t w = send(s, buf, len, MSG_NOSIGNAL);
        if (w < 0 && errno == EINTR) continue;
        return w;
    }
}

bool ls_sock_wait_readable(ls_sock_t s, int timeout_ms) {
    struct pollfd pfd = { .fd = s, .events = POLLIN };
    int pr = poll(&pfd, 1, timeout_ms);
    return pr > 0 && (pfd.revents & POLLIN) != 0;
}

ls_sock_t ls_platform_tcp_listen(uint16_t port, bool loopback_only) {
    int fd = -1;
    if (!loopback_only) {
        fd = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd >= 0) {
            int off = 0, one = 1;
            setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof(off));
            setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
            struct sockaddr_in6 addr6;
            memset(&addr6, 0, sizeof(addr6));
            addr6.sin6_family = AF_INET6;
            addr6.sin6_addr = in6addr_any;
            addr6.sin6_port = htons(port);
            if (bind(fd, (struct sockaddr *)&addr6, sizeof(addr6)) == 0 && listen(fd, 64) == 0) {
                return fd;
            }
            close(fd);
            fd = -1;
        }
    }

    fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr4;
    memset(&addr4, 0, sizeof(addr4));
    addr4.sin_family = AF_INET;
    addr4.sin_port = htons(port);
    addr4.sin_addr.s_addr = loopback_only ? htonl(INADDR_LOOPBACK) : htonl(INADDR_ANY);
    if (bind(fd, (struct sockaddr *)&addr4, sizeof(addr4)) != 0 || listen(fd, 64) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

ls_sock_t ls_platform_tcp_accept(ls_sock_t listen_sock, struct sockaddr_storage *peer_out) {
    struct sockaddr_storage ss;
    socklen_t slen = sizeof(ss);
    memset(&ss, 0, sizeof(ss));
    int cfd = accept4(listen_sock, (struct sockaddr *)&ss, &slen, SOCK_CLOEXEC);
    if (cfd >= 0 && peer_out) *peer_out = ss;
    return cfd;
}

ls_sock_t ls_platform_tcp_connect_timeout(const char *ip, uint16_t port, int timeout_ms) {
    struct sockaddr_storage ss;
    socklen_t slen = 0;
    memset(&ss, 0, sizeof(ss));
    struct sockaddr_in *s4 = (struct sockaddr_in *)&ss;
    struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&ss;
    if (inet_pton(AF_INET, ip, &s4->sin_addr) == 1) {
        s4->sin_family = AF_INET;
        s4->sin_port = htons(port);
        slen = sizeof(*s4);
    } else if (inet_pton(AF_INET6, ip, &s6->sin6_addr) == 1) {
        s6->sin6_family = AF_INET6;
        s6->sin6_port = htons(port);
        slen = sizeof(*s6);
    } else {
        return -1;
    }

    int fd = socket(ss.ss_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    int rc = connect(fd, (struct sockaddr *)&ss, slen);
    if (rc != 0 && errno != EINPROGRESS) {
        close(fd);
        return -1;
    }
    if (rc != 0) {
        struct pollfd pfd = { .fd = fd, .events = POLLOUT };
        int pr = poll(&pfd, 1, timeout_ms);
        if (pr <= 0 || !(pfd.revents & POLLOUT)) {
            close(fd);
            return -1;
        }
        int err = 0;
        socklen_t elen = sizeof(err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &elen) != 0 || err != 0) {
            close(fd);
            return -1;
        }
    }
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) fcntl(fd, F_SETFL, flags & ~O_NONBLOCK);
    ls_sock_set_nodelay(fd);
    ls_sock_set_timeouts(fd, timeout_ms > 1000 ? timeout_ms : 5000);
    return fd;
}

int ls_platform_tcp_probe_batch(const uint32_t *ips_host, int count, uint16_t port,
                                int timeout_ms, bool *open_out) {
    if (!ips_host || !open_out || count <= 0) return 0;
    if (count > 64) count = 64;
    int fds[64];
    int map_idx[64];
    struct pollfd pfds[64];
    int batch = 0;

    for (int i = 0; i < count; i++) {
        open_out[i] = false;
        int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (fd < 0) continue;
        struct sockaddr_in s4;
        memset(&s4, 0, sizeof(s4));
        s4.sin_family = AF_INET;
        s4.sin_port = htons(port);
        s4.sin_addr.s_addr = htonl(ips_host[i]);
        int rc = connect(fd, (struct sockaddr *)&s4, sizeof(s4));
        if (rc == 0 || errno == EINPROGRESS) {
            fds[batch] = fd;
            map_idx[batch] = i;
            pfds[batch] = (struct pollfd){ .fd = fd, .events = POLLOUT };
            batch++;
        } else {
            close(fd);
        }
    }

    int hits = 0;
    if (batch > 0) {
        poll(pfds, (nfds_t)batch, timeout_ms);
        for (int b = 0; b < batch; b++) {
            if (pfds[b].revents & POLLOUT) {
                int err = 0;
                socklen_t elen = sizeof(err);
                if (getsockopt(fds[b], SOL_SOCKET, SO_ERROR, &err, &elen) == 0 && err == 0) {
                    open_out[map_idx[b]] = true;
                    hits++;
                }
            }
            close(fds[b]);
        }
    }
    return hits;
}

ls_sock_t ls_platform_udp_open(uint16_t port, bool loopback_only) {
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));

    unsigned char ttl = 1;
    setsockopt(fd, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, sizeof(ttl));
    unsigned char loop = loopback_only ? 1 : 0;
    setsockopt(fd, IPPROTO_IP, IP_MULTICAST_LOOP, &loop, sizeof(loop));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = loopback_only ? htonl(INADDR_LOOPBACK) : htonl(INADDR_ANY);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }

    if (loopback_only) {
        struct ip_mreqn mreq;
        memset(&mreq, 0, sizeof(mreq));
        inet_pton(AF_INET, LS_MCAST_ADDR, &mreq.imr_multiaddr);
        mreq.imr_address.s_addr = htonl(INADDR_LOOPBACK);
        setsockopt(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq, sizeof(mreq));
    } else {
        LanIface ifaces[16];
        int n = ls_platform_list_lan_ifaces(ifaces, 16);
        for (int i = 0; i < n; i++) {
            ls_platform_mcast_op(fd, true, &ifaces[i]);
        }
    }
    return fd;
}

bool ls_platform_mcast_op(ls_sock_t udp_sock, bool join, const LanIface *iface) {
    struct ip_mreqn mreq;
    memset(&mreq, 0, sizeof(mreq));
    inet_pton(AF_INET, LS_MCAST_ADDR, &mreq.imr_multiaddr);
    mreq.imr_address = iface->ip;
    mreq.imr_ifindex = iface->ifindex;
    int opt = join ? IP_ADD_MEMBERSHIP : IP_DROP_MEMBERSHIP;
    if (setsockopt(udp_sock, IPPROTO_IP, opt, &mreq, sizeof(mreq)) == 0) return true;
    return join && errno == EADDRINUSE;
}

void ls_platform_udp_send_mcast(ls_sock_t udp_sock, uint16_t port,
                                const char *data, size_t len, bool loopback_only) {
    if (udp_sock < 0 || !data || len == 0) return;
    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons(port);

    if (loopback_only) {
        dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sendto(udp_sock, data, len, 0, (struct sockaddr *)&dst, sizeof(dst));
        return;
    }

    inet_pton(AF_INET, LS_MCAST_ADDR, &dst.sin_addr);
    LanIface ifaces[16];
    int n = ls_platform_list_lan_ifaces(ifaces, 16);
    for (int i = 0; i < n; i++) {
        struct ip_mreqn mreq;
        memset(&mreq, 0, sizeof(mreq));
        mreq.imr_address = ifaces[i].ip;
        mreq.imr_ifindex = ifaces[i].ifindex;
        if (setsockopt(udp_sock, IPPROTO_IP, IP_MULTICAST_IF, &mreq, sizeof(mreq)) == 0) {
            sendto(udp_sock, data, len, 0, (struct sockaddr *)&dst, sizeof(dst));
        }
    }
}

/* ---- Local IPC (Unix socket + SO_PEERCRED UID verification) ---- */

struct LsIpcServer {
    int fd;
    char path[512];
};

LsIpcServer *ls_ipc_listen(const char *sock_path) {
    if (!sock_path || strlen(sock_path) >= sizeof(((struct sockaddr_un *)0)->sun_path)) return NULL;
    struct stat st;
    if (lstat(sock_path, &st) == 0) {
        if (!S_ISSOCK(st.st_mode)) return NULL;
        if (unlink(sock_path) != 0) return NULL;
    } else if (errno != ENOENT) {
        return NULL;
    }

    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return NULL;
    struct sockaddr_un un;
    memset(&un, 0, sizeof(un));
    un.sun_family = AF_UNIX;
    snprintf(un.sun_path, sizeof(un.sun_path), "%s", sock_path);
    if (bind(fd, (struct sockaddr *)&un, sizeof(un)) != 0 || listen(fd, 8) != 0) {
        close(fd);
        return NULL;
    }
    chmod(sock_path, 0600);

    LsIpcServer *srv = calloc(1, sizeof(*srv));
    if (!srv) {
        close(fd);
        unlink(sock_path);
        return NULL;
    }
    srv->fd = fd;
    snprintf(srv->path, sizeof(srv->path), "%s", sock_path);
    return srv;
}

void ls_ipc_server_close(LsIpcServer *srv) {
    if (!srv) return;
    if (srv->fd >= 0) close(srv->fd);
    if (srv->path[0]) unlink(srv->path);
    free(srv);
}

ls_ipc_conn_t ls_ipc_accept(LsIpcServer *srv) {
    if (!srv || srv->fd < 0) return -1;
    int cfd = accept4(srv->fd, NULL, NULL, SOCK_CLOEXEC);
    if (cfd < 0) return -1;

    struct ucred cred;
    socklen_t clen = sizeof(cred);
    if (getsockopt(cfd, SOL_SOCKET, SO_PEERCRED, &cred, &clen) != 0 || cred.uid != getuid()) {
        close(cfd);
        return -1;
    }
    ls_sock_set_timeouts(cfd, 2000);
    return cfd;
}

void ls_ipc_close(ls_ipc_conn_t c) {
    if (c >= 0) close(c);
}

ssize_t ls_ipc_read(ls_ipc_conn_t c, void *buf, size_t len) {
    while (true) {
        ssize_t r = read(c, buf, len);
        if (r < 0 && errno == EINTR) continue;
        return r;
    }
}

bool ls_ipc_write_all(ls_ipc_conn_t c, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t w = send(c, p + off, len - off, MSG_NOSIGNAL);
        if (w <= 0) {
            if (w < 0 && errno == EINTR) continue;
            return false;
        }
        off += (size_t)w;
    }
    return true;
}

char *ls_ipc_query(const char *sock_path, const char *cmd) {
    if (!sock_path || strlen(sock_path) >= sizeof(((struct sockaddr_un *)0)->sun_path)) return NULL;
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return NULL;
    struct sockaddr_un un;
    memset(&un, 0, sizeof(un));
    un.sun_family = AF_UNIX;
    snprintf(un.sun_path, sizeof(un.sun_path), "%s", sock_path);
    if (connect(fd, (struct sockaddr *)&un, sizeof(un)) != 0) {
        close(fd);
        return NULL;
    }
    ls_sock_set_timeouts(fd, 3000);

    char line[128];
    snprintf(line, sizeof(line), "%s\n", cmd);
    if (!ls_ipc_write_all(fd, line, strlen(line))) {
        close(fd);
        return NULL;
    }

    SBuf sb;
    sbuf_init(&sb, 512);
    char buf[1024];
    bool read_err = false;
    while (sb.len < 256 * 1024) {
        ssize_t r = ls_ipc_read(fd, buf, sizeof(buf));
        if (r < 0) {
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

/* ---- Daemon Event Multiplexer (poll + AF_NETLINK) ---- */

struct LsPoller {
    int tcp_fd;
    int udp_fd;
    int ipc_fd;
    int nl_fd;
};

static int netlink_open(void) {
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (fd < 0) return -1;
    struct sockaddr_nl sa;
    memset(&sa, 0, sizeof(sa));
    sa.nl_family = AF_NETLINK;
    sa.nl_groups = RTMGRP_IPV4_IFADDR | RTMGRP_LINK;
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

LsPoller *ls_poller_create(ls_sock_t tcp_sock, ls_sock_t udp_sock,
                           LsIpcServer *ipc_srv, bool watch_net) {
    LsPoller *p = calloc(1, sizeof(*p));
    if (!p) return NULL;
    p->tcp_fd = tcp_sock;
    p->udp_fd = udp_sock;
    p->ipc_fd = ipc_srv ? ipc_srv->fd : -1;
    p->nl_fd = watch_net ? netlink_open() : -1;
    return p;
}

void ls_poller_destroy(LsPoller *p) {
    if (!p) return;
    if (p->nl_fd >= 0) close(p->nl_fd);
    free(p);
}

int ls_poller_wait(LsPoller *p, int timeout_ms, LsPollEvents *out) {
    memset(out, 0, sizeof(*out));
    struct pollfd pfds[4] = {
        { .fd = p->tcp_fd, .events = POLLIN },
        { .fd = p->udp_fd, .events = POLLIN },
        { .fd = p->ipc_fd, .events = POLLIN },
        { .fd = p->nl_fd, .events = POLLIN },
    };
    nfds_t nfds = (p->nl_fd >= 0) ? 4 : 3;
    int pr = poll(pfds, nfds, timeout_ms);
    if (pr < 0) return (errno == EINTR) ? 0 : -1;
    if (pr == 0) return 0;

    out->tcp_ready = (pfds[0].revents & POLLIN) != 0;
    out->udp_ready = (pfds[1].revents & POLLIN) != 0;
    out->ipc_ready = (pfds[2].revents & POLLIN) != 0;
    if (p->nl_fd >= 0 && (pfds[3].revents & (POLLIN | POLLERR))) {
        char nlbuf[4096];
        while (recv(p->nl_fd, nlbuf, sizeof(nlbuf), MSG_DONTWAIT) > 0) {}
        out->net_changed = true;
    }
    return pr;
}

/* ---- Clipboard & Notifications ---- */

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
        if (p[0] == '%' && isxdigit((unsigned char)p[1]) && isxdigit((unsigned char)p[2])) {
            char h[3] = { p[1], p[2], '\0' };
            *d++ = (char)strtol(h, NULL, 16);
            p += 2;
        } else {
            *d++ = *p;
        }
    }
    *d = '\0';
}

void ls_clip_data_free(LsClipData *cd) {
    if (!cd) return;
    free(cd->data);
    cd->data = NULL;
    cd->len = 0;
    cd->kind = LS_CLIP_NONE;
}

bool ls_clipboard_read(LsClipData *out) {
    memset(out, 0, sizeof(*out));
    char *const largv[] = { "wl-paste", "--list-types", NULL };
    size_t tlen = 0;
    char *types = run_capture_stdout(largv, &tlen);
    if (types && strstr(types, "image/png")) {
        char *const pargv[] = { "wl-paste", "--type", "image/png", NULL };
        size_t ilen = 0;
        char *img = run_capture_stdout(pargv, &ilen);
        free(types);
        if (img && ilen > 0) {
            out->kind = LS_CLIP_PNG;
            out->data = img;
            out->len = ilen;
            return true;
        }
        free(img);
        types = NULL;
    } else if (types && strstr(types, "text/uri-list")) {
        char *const uargv[] = { "wl-paste", "--type", "text/uri-list", NULL };
        size_t ulen = 0;
        char *uris = run_capture_stdout(uargv, &ulen);
        if (uris) {
            SBuf paths;
            sbuf_init(&paths, 256);
            char *save = NULL;
            for (char *ln = ls_strtok_r(uris, "\r\n", &save); ln; ln = ls_strtok_r(NULL, "\r\n", &save)) {
                if (strncmp(ln, "file://", 7) == 0) {
                    char *path = ln + 7;
                    url_decode_str(path);
                    if (paths.len > 0) sbuf_append_ch(&paths, '\n');
                    sbuf_append_cstr(&paths, path);
                }
            }
            free(uris);
            if (!paths.oom && paths.len > 0) {
                free(types);
                out->kind = LS_CLIP_FILES;
                out->data = paths.data;
                out->len = paths.len;
                return true;
            }
            sbuf_free(&paths);
        }
    }
    free(types);

    size_t clen = 0;
    char *const targv[] = { "wl-paste", "--no-newline", NULL };
    char *txt = run_capture_stdout(targv, &clen);
    if (!txt || clen == 0) {
        free(txt);
        char *const xargv[] = { "xclip", "-o", "-selection", "clipboard", NULL };
        txt = run_capture_stdout(xargv, &clen);
    }
    if (!txt || clen == 0) {
        free(txt);
        char *const sargv[] = { "xsel", "--clipboard", "--output", NULL };
        txt = run_capture_stdout(sargv, &clen);
    }
    if (txt && clen > 0) {
        out->kind = LS_CLIP_TEXT;
        out->data = txt;
        out->len = clen;
        return true;
    }
    free(txt);
    return false;
}

void ls_clipboard_write_text(const char *text, size_t len) {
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

uint32_t ls_notify_status(uint32_t replace_id, const char *icon,
                          const char *summary, const char *body, bool wait_id) {
    char esc_body[1280] = "";
    if (body && *body) ls_escape_markup(body, esc_body, sizeof(esc_body));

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
        argv[n++] = summary ? summary : "LocalSend";
        if (esc_body[0]) argv[n++] = esc_body;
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

void ls_notify_simple(const char *app_name, const char *icon,
                      const char *summary, const char *body) {
    char esc_body[1280] = "";
    if (body && *body) ls_escape_markup(body, esc_body, sizeof(esc_body));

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
    if (esc_body[0]) argv[n++] = esc_body;
    argv[n] = NULL;
    execvp("notify-send", (char *const *)argv);
    _exit(127);
}

void ls_notify_received(const char *summary, const char *body,
                        const char *dest_dir, const char *saved_file) {
    char esc_body[1280] = "";
    if (body && *body) ls_escape_markup(body, esc_body, sizeof(esc_body));

    char folder[PATH_MAX];
    if (saved_file) {
        snprintf(folder, sizeof(folder), "%s", saved_file);
        char *slash = strrchr(folder, '/');
        if (slash == folder) slash[1] = '\0';
        else if (slash) *slash = '\0';
        else snprintf(folder, sizeof(folder), "%s", dest_dir);
    } else {
        snprintf(folder, sizeof(folder), "%s", dest_dir);
    }
    char absolute[PATH_MAX];
    if (!realpath(folder, absolute)) {
        ls_notify_simple("LocalSend", "folder-download-symbolic", summary, body);
        return;
    }

    const char *script = ls_is_ru()
        ? "action=$(notify-send -a LocalSend -i folder-download-symbolic -t 4000 "
          "-A 'default=Открыть папку' -- \"$1\" \"$2\") || exit; "
          "case \"$action\" in default) exec xdg-open \"$3\";; esac"
        : "action=$(notify-send -a LocalSend -i folder-download-symbolic -t 4000 "
          "-A 'default=Open folder' -- \"$1\" \"$2\") || exit; "
          "case \"$action\" in default) exec xdg-open \"$3\";; esac";

    char *const argv[] = {
        "sh", "-c", (char *)script,
        "localsend-notify", (char *)(summary ? summary : "LocalSend"), esc_body, absolute, NULL
    };
    posix_spawn_file_actions_t actions;
    if (posix_spawn_file_actions_init(&actions) != 0) {
        ls_notify_simple("LocalSend", "folder-download-symbolic", summary, body);
        return;
    }
    int err = posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0);
    if (!err) err = posix_spawn_file_actions_addopen(&actions, STDOUT_FILENO, "/dev/null", O_WRONLY, 0);
    if (!err) err = posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0);
    pid_t pid;
    if (!err) err = posix_spawnp(&pid, "sh", &actions, NULL, argv, environ);
    posix_spawn_file_actions_destroy(&actions);
    if (err) {
        ls_notify_simple("LocalSend", "folder-download-symbolic", summary, body);
    }
}
