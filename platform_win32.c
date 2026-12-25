#ifdef _WIN32

#include "platform.h"
#include "localsend.h"

#include <ctype.h>
#include <iphlpapi.h>
#include <process.h>
#include <psapi.h>
#include <sddl.h>
#include <shellapi.h>
#include <shlobj.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile int *g_win_stop_ptr = NULL;
static HANDLE g_win_stop_event = NULL;
static char **g_utf8_argv = NULL;
static int g_utf8_argc = 0;
static UINT g_orig_in_cp = 0;
static UINT g_orig_out_cp = 0;
static bool g_console_detached = false;
static bool g_standalone_console = false;

/* ---- UTF-8 <-> UTF-16 helpers ---- */

static bool utf8_to_wide(const char *src, wchar_t *dst, size_t dst_cap) {
    if (!src || !dst || dst_cap == 0) return false;
    int n = MultiByteToWideChar(CP_UTF8, 0, src, -1, dst, (int)dst_cap);
    if (n <= 0) {
        dst[0] = L'\0';
        return false;
    }
    return true;
}

static wchar_t *utf8_to_wide_alloc(const char *src) {
    if (!src) return NULL;
    int n = MultiByteToWideChar(CP_UTF8, 0, src, -1, NULL, 0);
    if (n <= 0) return NULL;
    wchar_t *w = malloc((size_t)n * sizeof(wchar_t));
    if (!w) return NULL;
    MultiByteToWideChar(CP_UTF8, 0, src, -1, w, n);
    return w;
}

static bool wide_to_utf8(const wchar_t *src, char *dst, size_t dst_cap) {
    if (!src || !dst || dst_cap == 0) return false;
    int n = WideCharToMultiByte(CP_UTF8, 0, src, -1, dst, (int)dst_cap, NULL, NULL);
    if (n <= 0) {
        dst[0] = '\0';
        return false;
    }
    return true;
}

static char *wide_to_utf8_alloc(const wchar_t *src) {
    if (!src) return NULL;
    int n = WideCharToMultiByte(CP_UTF8, 0, src, -1, NULL, 0, NULL, NULL);
    if (n <= 0) return NULL;
    char *s = malloc((size_t)n);
    if (!s) return NULL;
    WideCharToMultiByte(CP_UTF8, 0, src, -1, s, n, NULL, NULL);
    return s;
}

static bool win_getenv_utf8(const wchar_t *name, char *out, size_t out_sz) {
    wchar_t wbuf[1024];
    DWORD n = GetEnvironmentVariableW(name, wbuf, 1024);
    if (n == 0 || n >= 1024) return false;
    return wide_to_utf8(wbuf, out, out_sz) && out[0] != '\0';
}

/* ---- Security Descriptor (Current User + SYSTEM + Admins only) ---- */

static bool get_current_user_sid_w(wchar_t *out, size_t cap) {
    HANDLE tok = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return false;
    DWORD len = 0;
    GetTokenInformation(tok, TokenUser, NULL, 0, &len);
    if (len == 0) {
        CloseHandle(tok);
        return false;
    }
    TOKEN_USER *tu = malloc(len);
    bool ok = false;
    if (tu && GetTokenInformation(tok, TokenUser, tu, len, &len)) {
        LPWSTR sid_str = NULL;
        if (ConvertSidToStringSidW(tu->User.Sid, &sid_str)) {
            wcsncpy(out, sid_str, cap - 1);
            out[cap - 1] = L'\0';
            LocalFree(sid_str);
            ok = true;
        }
    }
    free(tu);
    CloseHandle(tok);
    return ok;
}

static PSECURITY_DESCRIPTOR make_owner_sd(bool is_dir) {
    wchar_t sid[128];
    if (!get_current_user_sid_w(sid, 128)) return NULL;
    wchar_t sddl[320];
    if (is_dir) {
        _snwprintf(sddl, 320, L"D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)(A;OICI;GA;;;%ls)", sid);
    } else {
        _snwprintf(sddl, 320, L"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;%ls)", sid);
    }
    sddl[319] = L'\0';
    PSECURITY_DESCRIPTOR psd = NULL;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &psd, NULL)) {
        return NULL;
    }
    return psd;
}

/* ---- Startup, Console UTF-8 & Locale ---- */

void ls_platform_init(int *argc, char ***argv) {
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
    g_orig_in_cp = GetConsoleCP();
    g_orig_out_cp = GetConsoleOutputCP();
    if (g_orig_in_cp != 0 && g_orig_in_cp != CP_UTF8) SetConsoleCP(CP_UTF8);
    if (g_orig_out_cp != 0 && g_orig_out_cp != CP_UTF8) SetConsoleOutputCP(CP_UTF8);

    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD cmode = 0;
    if (hOut && hOut != INVALID_HANDLE_VALUE && GetFileType(hOut) == FILE_TYPE_CHAR &&
        GetConsoleMode(hOut, &cmode)) {
        DWORD pids[4];
        if (GetConsoleProcessList(pids, 4) == 1) {
            g_standalone_console = true;
        }
    }

    int wargc = 0;
    LPWSTR *wargv = CommandLineToArgvW(GetCommandLineW(), &wargc);
    if (wargv && wargc > 0) {
        g_utf8_argv = calloc((size_t)wargc + 1, sizeof(char *));
        if (g_utf8_argv) {
            bool all_ok = true;
            for (int i = 0; i < wargc; i++) {
                g_utf8_argv[i] = wide_to_utf8_alloc(wargv[i]);
                if (!g_utf8_argv[i]) all_ok = false;
            }
            if (all_ok && argc && argv) {
                g_utf8_argc = wargc;
                *argc = g_utf8_argc;
                *argv = g_utf8_argv;
            }
        }
        LocalFree(wargv);
    }
}

void ls_platform_cleanup(void) {
    if (!g_console_detached) {
        if (g_orig_in_cp != 0 && g_orig_in_cp != CP_UTF8) SetConsoleCP(g_orig_in_cp);
        if (g_orig_out_cp != 0 && g_orig_out_cp != CP_UTF8) SetConsoleOutputCP(g_orig_out_cp);
    }
    if (g_win_stop_event) {
        CloseHandle(g_win_stop_event);
        g_win_stop_event = NULL;
    }
    if (g_utf8_argv) {
        for (int i = 0; i < g_utf8_argc; i++) free(g_utf8_argv[i]);
        free(g_utf8_argv);
        g_utf8_argv = NULL;
        g_utf8_argc = 0;
    }
    WSACleanup();
}

bool ls_getenv_utf8(const char *name, char *out, size_t out_sz) {
    if (!name || !out || out_sz == 0) return false;
    wchar_t wname[128];
    if (!utf8_to_wide(name, wname, 128)) {
        out[0] = '\0';
        return false;
    }
    if (!win_getenv_utf8(wname, out, out_sz)) {
        out[0] = '\0';
        return false;
    }
    return true;
}

bool ls_is_ru(void) {
    char v[64];
    if (win_getenv_utf8(L"LOCALSEND_LANG", v, sizeof(v))) {
        return ls_strncasecmp(v, "ru", 2) == 0;
    }
    if (win_getenv_utf8(L"LC_ALL", v, sizeof(v)) ||
        win_getenv_utf8(L"LC_MESSAGES", v, sizeof(v)) ||
        win_getenv_utf8(L"LANG", v, sizeof(v))) {
        if (strcmp(v, "C") != 0 && strcmp(v, "POSIX") != 0) {
            return ls_strncasecmp(v, "ru", 2) == 0;
        }
    }
    LANGID lid = GetUserDefaultUILanguage();
    return (lid & 0x3FF) == LANG_RUSSIAN;
}

static void win_write_stream(DWORD std_id, const char *fmt, va_list ap) {
    va_list ap2;
    va_copy(ap2, ap);
    char stack_buf[2048];
    int n = vsnprintf(stack_buf, sizeof(stack_buf), fmt, ap);
    if (n < 0) {
        va_end(ap2);
        return;
    }
    char *msg = stack_buf;
    if ((size_t)n >= sizeof(stack_buf)) {
        msg = malloc((size_t)n + 1);
        if (!msg) {
            va_end(ap2);
            return;
        }
        vsnprintf(msg, (size_t)n + 1, fmt, ap2);
    }
    va_end(ap2);

    HANDLE h = GetStdHandle(std_id);
    DWORD mode = 0;
    if (h && h != INVALID_HANDLE_VALUE && GetFileType(h) == FILE_TYPE_CHAR && GetConsoleMode(h, &mode)) {
        wchar_t *w = utf8_to_wide_alloc(msg);
        if (w) {
            DWORD written = 0;
            WriteConsoleW(h, w, (DWORD)wcslen(w), &written, NULL);
            free(w);
        }
    } else if (h && h != INVALID_HANDLE_VALUE) {
        DWORD written = 0;
        WriteFile(h, msg, (DWORD)n, &written, NULL);
    }
    if (msg != stack_buf) free(msg);
}

void ls_printf(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    win_write_stream(STD_OUTPUT_HANDLE, fmt, ap);
    va_end(ap);
}

void ls_eprintf(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    win_write_stream(STD_ERROR_HANDLE, fmt, ap);
    va_end(ap);
}

bool ls_stdin_is_tty(void) {
    HANDLE h = GetStdHandle(STD_INPUT_HANDLE);
    DWORD mode = 0;
    return h && h != INVALID_HANDLE_VALUE && GetFileType(h) == FILE_TYPE_CHAR && GetConsoleMode(h, &mode);
}

bool ls_stdout_is_tty(void) {
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD mode = 0;
    return h && h != INVALID_HANDLE_VALUE && GetFileType(h) == FILE_TYPE_CHAR && GetConsoleMode(h, &mode);
}

bool ls_launched_standalone_console(void) {
    return g_standalone_console && ls_stdin_is_tty();
}

static bool win_get_safe_cwd_w(wchar_t *out_w, size_t cap) {
    if (!out_w || cap < 4) return false;
    wchar_t prof[512];
    DWORD n = GetEnvironmentVariableW(L"USERPROFILE", prof, 512);
    if (n > 0 && n < 512) {
        DWORD attr = GetFileAttributesW(prof);
        if (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY)) {
            wcsncpy(out_w, prof, cap - 1);
            out_w[cap - 1] = L'\0';
            return true;
        }
    }
    n = GetWindowsDirectoryW(out_w, (UINT)cap);
    if (n > 0 && n < cap) return true;
    wcsncpy(out_w, L"C:\\", cap - 1);
    out_w[cap - 1] = L'\0';
    return true;
}

void ls_chdir_safe_dir(void) {
    wchar_t safe_w[512];
    if (win_get_safe_cwd_w(safe_w, 512)) {
        SetCurrentDirectoryW(safe_w);
    }
}

bool ls_abspath(const char *path, char *out, size_t out_sz) {
    if (!path || !*path || !out || out_sz == 0) return false;
    if (strncmp(path, "\\\\.\\pipe\\", 9) == 0) {
        if (out != path) snprintf(out, out_sz, "%s", path);
        return true;
    }
    wchar_t *wpath = utf8_to_wide_alloc(path);
    if (!wpath) {
        if (out != path) snprintf(out, out_sz, "%s", path);
        return false;
    }
    wchar_t wfull[1024];
    DWORD n = GetFullPathNameW(wpath, 1024, wfull, NULL);
    free(wpath);
    if (n == 0 || n >= 1024) {
        if (out != path) snprintf(out, out_sz, "%s", path);
        return false;
    }
    return wide_to_utf8(wfull, out, out_sz);
}

bool ls_wait_pid_exit(int64_t pid, int timeout_ms) {
    if (pid <= 0) return true;
    HANDLE h = OpenProcess(SYNCHRONIZE, FALSE, (DWORD)pid);
    if (!h) {
        DWORD err = GetLastError();
        if (err == ERROR_INVALID_PARAMETER) return true;
        h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, (DWORD)pid);
        if (!h) return true;
        int64_t deadline = ls_mono_ms() + (timeout_ms > 0 ? timeout_ms : 1000);
        while (true) {
            DWORD code = 0;
            if (!GetExitCodeProcess(h, &code) || code != STILL_ACTIVE) {
                CloseHandle(h);
                return true;
            }
            if (ls_mono_ms() >= deadline) {
                CloseHandle(h);
                return false;
            }
            ls_sleep_ms(50);
        }
    }
    DWORD rc = WaitForSingleObject(h, timeout_ms < 0 ? INFINITE : (DWORD)timeout_ms);
    CloseHandle(h);
    return rc == WAIT_OBJECT_0;
}

static bool win_is_interactive_desktop(void);
static bool win_get_install_dir(char *dir_u8, size_t dir_sz);
static bool win_is_dir_in_user_path(const char *dir_u8);
static void append_quoted_win_arg(SBuf *sb, const char *arg);

static bool win_resolve_daemon_exe(char *exe_u8, size_t exe_sz, wchar_t *exe_w, size_t exe_wcap) {
    char force[16];
    if (!win_getenv_utf8(L"LS_FORCE_SELF_EXE", force, sizeof(force))) {
        char install_dir[768];
        if (win_get_install_dir(install_dir, sizeof(install_dir)) &&
            win_is_dir_in_user_path(install_dir)) {
            char cand[900];
            snprintf(cand, sizeof(cand), "%s\\send.exe", install_dir);
            if (ls_file_readable(cand)) {
                wchar_t *wcand = utf8_to_wide_alloc(cand);
                if (wcand) {
                    size_t wlen = wcslen(wcand);
                    if (wlen < exe_wcap) {
                        wcscpy(exe_w, wcand);
                        free(wcand);
                        snprintf(exe_u8, exe_sz, "%s", cand);
                        return true;
                    }
                    free(wcand);
                }
            }
        }
    }
    DWORD elen = GetModuleFileNameW(NULL, exe_w, (DWORD)exe_wcap);
    if (elen == 0 || elen >= exe_wcap) return false;
    return wide_to_utf8(exe_w, exe_u8, exe_sz);
}

bool ls_handoff_to_installed_launcher(const char *installed_exe) {
    if (!installed_exe || !*installed_exe || !win_is_interactive_desktop()) return false;
    wchar_t cur_w[MAX_PATH];
    DWORD elen = GetModuleFileNameW(NULL, cur_w, MAX_PATH);
    if (elen == 0 || elen >= MAX_PATH) return false;
    char cur_u8[1024];
    if (!wide_to_utf8(cur_w, cur_u8, sizeof(cur_u8))) return false;
    if (ls_strcasecmp(cur_u8, installed_exe) == 0) return false;

    wchar_t *wexe = utf8_to_wide_alloc(installed_exe);
    if (!wexe) return false;
    SBuf cmd;
    sbuf_init(&cmd, 512);
    append_quoted_win_arg(&cmd, installed_exe);
    sbuf_append_cstr(&cmd, " --launcher-installed");
    wchar_t *wcmd = !cmd.oom ? utf8_to_wide_alloc(cmd.data) : NULL;
    sbuf_free(&cmd);
    if (!wcmd) {
        free(wexe);
        return false;
    }

    wchar_t safe_cwd[512];
    const wchar_t *cwd_ptr = win_get_safe_cwd_w(safe_cwd, 512) ? safe_cwd : NULL;

    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    BOOL ok = CreateProcessW(wexe, wcmd, NULL, NULL, FALSE,
                             CREATE_NEW_CONSOLE | CREATE_NEW_PROCESS_GROUP,
                             NULL, cwd_ptr, &si, &pi);
    free(wcmd);
    free(wexe);
    if (!ok) return false;
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return true;
}

bool ls_readline(char *buf, size_t sz) {
    if (!buf || sz == 0) return false;
    if (ls_stdin_is_tty()) {
        HANDLE h = GetStdHandle(STD_INPUT_HANDLE);
        wchar_t wbuf[512];
        DWORD got = 0;
        if (!ReadConsoleW(h, wbuf, 511, &got, NULL) || got == 0) return false;
        wbuf[got] = L'\0';
        return wide_to_utf8(wbuf, buf, sz);
    }
    return fgets(buf, (int)sz, stdin) != NULL;
}

bool ls_localtime(time_t t, struct tm *out_tm) {
    return localtime_s(out_tm, &t) == 0;
}

int64_t ls_mono_ms(void) {
    return (int64_t)GetTickCount64();
}

int64_t ls_mono_sec(void) {
    return (int64_t)(GetTickCount64() / 1000ULL);
}

int64_t ls_wall_sec(void) {
    return (int64_t)time(NULL);
}

void ls_sleep_ms(int ms) {
    if (ms > 0) Sleep((DWORD)ms);
}

int64_t ls_getpid(void) {
    return (int64_t)GetCurrentProcessId();
}

/* ---- Signals, memory & background daemon ---- */

static BOOL WINAPI on_win_ctrl(DWORD ctrl_type) {
    if (ctrl_type == CTRL_C_EVENT || ctrl_type == CTRL_BREAK_EVENT ||
        ctrl_type == CTRL_CLOSE_EVENT || ctrl_type == CTRL_SHUTDOWN_EVENT) {
        ls_signal_daemon_stop();
        return TRUE;
    }
    return FALSE;
}

void ls_install_daemon_signals(volatile int *stop_flag) {
    g_win_stop_ptr = stop_flag;
    if (!g_win_stop_event) {
        g_win_stop_event = CreateEventW(NULL, TRUE, FALSE, NULL);
    } else {
        ResetEvent(g_win_stop_event);
    }
    SetConsoleCtrlHandler(on_win_ctrl, TRUE);
}

void ls_signal_daemon_stop(void) {
    if (g_win_stop_ptr) *g_win_stop_ptr = 1;
    if (g_win_stop_event) SetEvent(g_win_stop_event);
}

void ls_trim_heap(void) {
    _heapmin();
}

bool ls_get_memory_summary(int64_t pid, bool is_self, char *out, size_t out_sz) {
    if (!out || out_sz == 0) return false;
    out[0] = '\0';
    HANDLE hProc = NULL;
    bool need_close = false;
    if (is_self || pid <= 0 || (DWORD)pid == GetCurrentProcessId()) {
        hProc = GetCurrentProcess();
    } else {
        hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, FALSE, (DWORD)pid);
        if (!hProc) hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, (DWORD)pid);
        if (!hProc) return false;
        need_close = true;
    }

    PROCESS_MEMORY_COUNTERS_EX pmc;
    memset(&pmc, 0, sizeof(pmc));
    pmc.cb = sizeof(pmc);
    BOOL ok = GetProcessMemoryInfo(hProc, (PROCESS_MEMORY_COUNTERS *)&pmc, sizeof(pmc));
    if (need_close) CloseHandle(hProc);
    if (!ok) return false;

    char priv_s[32], ws_s[32];
    ls_format_bytes((int64_t)pmc.PrivateUsage, priv_s, sizeof(priv_s));
    ls_format_bytes((int64_t)pmc.WorkingSetSize, ws_s, sizeof(ws_s));
    snprintf(out, out_sz, "Private %s · WorkingSet %s", priv_s, ws_s);
    return true;
}

bool ls_detach_console_if_needed(void) {
    g_console_detached = true;
    FreeConsole();
    return true;
}

static void append_quoted_win_arg(SBuf *sb, const char *arg) {
    bool need_quote = (*arg == '\0' || strpbrk(arg, " \t\"") != NULL);
    if (!need_quote) {
        sbuf_append_cstr(sb, arg);
        return;
    }
    sbuf_append_ch(sb, '"');
    size_t bs = 0;
    for (const char *p = arg; *p; p++) {
        if (*p == '\\') {
            bs++;
        } else if (*p == '"') {
            for (size_t i = 0; i < bs * 2 + 1; i++) sbuf_append_ch(sb, '\\');
            sbuf_append_ch(sb, '"');
            bs = 0;
        } else {
            for (size_t i = 0; i < bs; i++) sbuf_append_ch(sb, '\\');
            sbuf_append_ch(sb, *p);
            bs = 0;
        }
    }
    for (size_t i = 0; i < bs * 2; i++) sbuf_append_ch(sb, '\\');
    sbuf_append_ch(sb, '"');
}

bool ls_spawn_background_daemon(int argc, char **argv, int skip_flag_idx, int64_t *out_pid) {
    wchar_t exe_w[MAX_PATH];
    char exe_u8[1024];
    if (!win_resolve_daemon_exe(exe_u8, sizeof(exe_u8), exe_w, MAX_PATH)) return false;

    SBuf cmd;
    sbuf_init(&cmd, 512);
    append_quoted_win_arg(&cmd, exe_u8);
    bool added_nocon = false;
    for (int i = 1; i < argc; i++) {
        if (i == skip_flag_idx) continue;
        if (strcmp(argv[i], "--no-console") == 0) added_nocon = true;
        sbuf_append_ch(&cmd, ' ');
        append_quoted_win_arg(&cmd, argv[i]);
    }
    if (!added_nocon) sbuf_append_cstr(&cmd, " --no-console");
    if (cmd.oom) {
        sbuf_free(&cmd);
        return false;
    }

    wchar_t *cmd_w = utf8_to_wide_alloc(cmd.data);
    sbuf_free(&cmd);
    if (!cmd_w) return false;

    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));

    SECURITY_ATTRIBUTES sa_nul = { sizeof(sa_nul), NULL, TRUE };
    HANDLE hNul = CreateFileW(L"NUL", GENERIC_READ | GENERIC_WRITE,
                              FILE_SHARE_READ | FILE_SHARE_WRITE,
                              &sa_nul, OPEN_EXISTING, 0, NULL);
    BOOL inherit = FALSE;
    if (hNul != INVALID_HANDLE_VALUE) {
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdInput = hNul;
        si.hStdOutput = hNul;
        si.hStdError = hNul;
        inherit = TRUE;
    }

    wchar_t safe_cwd[512];
    const wchar_t *cwd_ptr = win_get_safe_cwd_w(safe_cwd, 512) ? safe_cwd : NULL;

    BOOL ok = CreateProcessW(exe_w, cmd_w, NULL, NULL, inherit,
                             CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP,
                             NULL, cwd_ptr, &si, &pi);
    if (hNul != INVALID_HANDLE_VALUE) CloseHandle(hNul);
    free(cmd_w);
    if (!ok) return false;
    if (out_pid) *out_pid = (int64_t)pi.dwProcessId;
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return true;
}

static bool win_spawn_exe_daemon(const char *exe_u8, int extra_argc, const char *const *extra_argv,
                                 int64_t *out_pid) {
    wchar_t *exe_w = utf8_to_wide_alloc(exe_u8);
    if (!exe_w) return false;

    SBuf cmd;
    sbuf_init(&cmd, 512);
    append_quoted_win_arg(&cmd, exe_u8);
    sbuf_append_cstr(&cmd, " daemon --no-console");
    for (int i = 0; i < extra_argc; i++) {
        if (!extra_argv[i]) continue;
        sbuf_append_ch(&cmd, ' ');
        append_quoted_win_arg(&cmd, extra_argv[i]);
    }
    if (cmd.oom) {
        sbuf_free(&cmd);
        free(exe_w);
        return false;
    }

    wchar_t *cmd_w = utf8_to_wide_alloc(cmd.data);
    sbuf_free(&cmd);
    if (!cmd_w) {
        free(exe_w);
        return false;
    }

    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));

    SECURITY_ATTRIBUTES sa_nul = { sizeof(sa_nul), NULL, TRUE };
    HANDLE hNul = CreateFileW(L"NUL", GENERIC_READ | GENERIC_WRITE,
                              FILE_SHARE_READ | FILE_SHARE_WRITE,
                              &sa_nul, OPEN_EXISTING, 0, NULL);
    BOOL inherit = FALSE;
    if (hNul != INVALID_HANDLE_VALUE) {
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdInput = hNul;
        si.hStdOutput = hNul;
        si.hStdError = hNul;
        inherit = TRUE;
    }

    wchar_t safe_cwd[512];
    const wchar_t *cwd_ptr = win_get_safe_cwd_w(safe_cwd, 512) ? safe_cwd : NULL;

    BOOL ok = CreateProcessW(exe_w, cmd_w, NULL, NULL, inherit,
                             CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP,
                             NULL, cwd_ptr, &si, &pi);
    if (hNul != INVALID_HANDLE_VALUE) CloseHandle(hNul);
    free(cmd_w);
    free(exe_w);
    if (!ok) return false;
    if (out_pid) *out_pid = (int64_t)pi.dwProcessId;
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return true;
}

/* ---- Autostart via HKCU\Software\Microsoft\Windows\CurrentVersion\Run ---- */

#define LS_WIN_RUN_KEY L"Software\\Microsoft\\Windows\\CurrentVersion\\Run"
#define LS_WIN_RUN_VAL L"LocalSendLite"

static bool win_autostart_enable_for_exe(const char *exe_u8, int extra_argc,
                                         const char *const *extra_argv,
                                         char *detail_out, size_t detail_sz) {
    SBuf cmd;
    sbuf_init(&cmd, 512);
    append_quoted_win_arg(&cmd, exe_u8);
    sbuf_append_cstr(&cmd, " daemon --no-console");
    for (int i = 0; i < extra_argc; i++) {
        if (!extra_argv[i]) continue;
        sbuf_append_ch(&cmd, ' ');
        append_quoted_win_arg(&cmd, extra_argv[i]);
    }
    wchar_t *val_w = !cmd.oom ? utf8_to_wide_alloc(cmd.data) : NULL;
    if (!val_w) {
        sbuf_free(&cmd);
        return false;
    }

    HKEY hk = NULL;
    LONG rc = RegCreateKeyExW(HKEY_CURRENT_USER, LS_WIN_RUN_KEY, 0, NULL, 0,
                              KEY_SET_VALUE | KEY_QUERY_VALUE, NULL, &hk, NULL);
    if (rc != ERROR_SUCCESS) {
        free(val_w);
        sbuf_free(&cmd);
        if (detail_out && detail_sz) snprintf(detail_out, detail_sz, "RegCreateKeyExW error %ld", (long)rc);
        return false;
    }

    DWORD cb = (DWORD)((wcslen(val_w) + 1) * sizeof(wchar_t));
    rc = RegSetValueExW(hk, LS_WIN_RUN_VAL, 0, REG_SZ, (const BYTE *)val_w, cb);
    RegCloseKey(hk);
    free(val_w);

    if (rc != ERROR_SUCCESS) {
        sbuf_free(&cmd);
        if (detail_out && detail_sz) snprintf(detail_out, detail_sz, "RegSetValueExW error %ld", (long)rc);
        return false;
    }
    if (detail_out && detail_sz) {
        snprintf(detail_out, detail_sz,
                 "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\LocalSendLite = %s",
                 cmd.data);
    }
    sbuf_free(&cmd);
    return true;
}

bool ls_autostart_enable(int extra_argc, const char *const *extra_argv,
                         char *detail_out, size_t detail_sz) {
    wchar_t exe_w[MAX_PATH];
    char exe_u8[1024];
    if (!win_resolve_daemon_exe(exe_u8, sizeof(exe_u8), exe_w, MAX_PATH)) {
        if (detail_out && detail_sz) snprintf(detail_out, detail_sz, "GetModuleFileNameW failed");
        return false;
    }
    return win_autostart_enable_for_exe(exe_u8, extra_argc, extra_argv, detail_out, detail_sz);
}

bool ls_autostart_disable(char *detail_out, size_t detail_sz) {
    HKEY hk = NULL;
    LONG rc = RegOpenKeyExW(HKEY_CURRENT_USER, LS_WIN_RUN_KEY, 0, KEY_SET_VALUE, &hk);
    if (rc == ERROR_FILE_NOT_FOUND) {
        if (detail_out && detail_sz) snprintf(detail_out, detail_sz, "HKCU\\...\\Run\\LocalSendLite already absent");
        return true;
    }
    if (rc != ERROR_SUCCESS) {
        if (detail_out && detail_sz) snprintf(detail_out, detail_sz, "RegOpenKeyExW error %ld", (long)rc);
        return false;
    }
    rc = RegDeleteValueW(hk, LS_WIN_RUN_VAL);
    RegCloseKey(hk);
    if (rc != ERROR_SUCCESS && rc != ERROR_FILE_NOT_FOUND) {
        if (detail_out && detail_sz) snprintf(detail_out, detail_sz, "RegDeleteValueW error %ld", (long)rc);
        return false;
    }
    if (detail_out && detail_sz) {
        snprintf(detail_out, detail_sz, "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\LocalSendLite removed");
    }
    return true;
}

bool ls_autostart_status(bool *out_enabled, char *detail_out, size_t detail_sz) {
    if (out_enabled) *out_enabled = false;
    HKEY hk = NULL;
    LONG rc = RegOpenKeyExW(HKEY_CURRENT_USER, LS_WIN_RUN_KEY, 0, KEY_QUERY_VALUE, &hk);
    if (rc != ERROR_SUCCESS) {
        if (detail_out && detail_sz) {
            snprintf(detail_out, detail_sz, "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\LocalSendLite");
        }
        return true;
    }
    wchar_t wval[1024];
    DWORD type = 0, cb = sizeof(wval) - sizeof(wchar_t);
    rc = RegQueryValueExW(hk, LS_WIN_RUN_VAL, NULL, &type, (LPBYTE)wval, &cb);
    RegCloseKey(hk);
    if (rc == ERROR_SUCCESS && (type == REG_SZ || type == REG_EXPAND_SZ)) {
        wval[cb / sizeof(wchar_t)] = L'\0';
        char u8[1024];
        wide_to_utf8(wval, u8, sizeof(u8));
        if (out_enabled) *out_enabled = (u8[0] != '\0');
        if (detail_out && detail_sz) {
            snprintf(detail_out, detail_sz,
                     "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\LocalSendLite = %s", u8);
        }
    } else if (detail_out && detail_sz) {
        snprintf(detail_out, detail_sz, "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\LocalSendLite");
    }
    return true;
}

/* ---- Per-user install into %LOCALAPPDATA%\Programs\localsend-lite + HKCU\Environment\Path ---- */

static bool win_get_install_dir(char *dir_u8, size_t dir_sz) {
    PWSTR local_w = NULL;
    if (SUCCEEDED(SHGetKnownFolderPath(&FOLDERID_LocalAppData, 0, NULL, &local_w)) && local_w) {
        char base[512];
        bool ok = wide_to_utf8(local_w, base, sizeof(base));
        CoTaskMemFree(local_w);
        if (ok && base[0]) {
            snprintf(dir_u8, dir_sz, "%s\\Programs\\localsend-lite", base);
            return true;
        }
    }
    char env_v[512];
    if (win_getenv_utf8(L"LOCALAPPDATA", env_v, sizeof(env_v))) {
        snprintf(dir_u8, dir_sz, "%s\\Programs\\localsend-lite", env_v);
        return true;
    }
    if (win_getenv_utf8(L"USERPROFILE", env_v, sizeof(env_v))) {
        snprintf(dir_u8, dir_sz, "%s\\AppData\\Local\\Programs\\localsend-lite", env_v);
        return true;
    }
    return false;
}

static bool win_path_seg_equals(const char *seg, size_t seg_len, const char *dir_u8) {
    while (seg_len > 0 && (*seg == ' ' || *seg == '\t' || *seg == '"')) {
        seg++;
        seg_len--;
    }
    while (seg_len > 0 && (seg[seg_len - 1] == ' ' || seg[seg_len - 1] == '\t' ||
                           seg[seg_len - 1] == '"' || seg[seg_len - 1] == '\\' ||
                           seg[seg_len - 1] == '/')) {
        seg_len--;
    }
    size_t dlen = strlen(dir_u8);
    while (dlen > 0 && (dir_u8[dlen - 1] == '\\' || dir_u8[dlen - 1] == '/')) dlen--;
    if (seg_len != dlen) return false;
    return ls_strncasecmp(seg, dir_u8, dlen) == 0;
}

static bool win_is_dir_in_user_path(const char *dir_u8) {
    if (!dir_u8 || !*dir_u8) return false;
    HKEY hk = NULL;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Environment", 0, KEY_QUERY_VALUE, &hk) != ERROR_SUCCESS) {
        return false;
    }
    DWORD type = 0, cb = 0;
    bool found = false;
    if (RegQueryValueExW(hk, L"Path", NULL, &type, NULL, &cb) == ERROR_SUCCESS &&
        cb > 0 && (type == REG_SZ || type == REG_EXPAND_SZ)) {
        wchar_t *wcur = calloc(cb / sizeof(wchar_t) + 2, sizeof(wchar_t));
        if (wcur) {
            if (RegQueryValueExW(hk, L"Path", NULL, &type, (LPBYTE)wcur, &cb) == ERROR_SUCCESS) {
                char *cur_u8 = wide_to_utf8_alloc(wcur);
                if (cur_u8) {
                    const char *p = cur_u8;
                    while (*p) {
                        const char *semi = strchr(p, ';');
                        size_t slen = semi ? (size_t)(semi - p) : strlen(p);
                        if (slen > 0 && win_path_seg_equals(p, slen, dir_u8)) {
                            found = true;
                            break;
                        }
                        if (!semi) break;
                        p = semi + 1;
                    }
                    free(cur_u8);
                }
            }
            free(wcur);
        }
    }
    RegCloseKey(hk);
    return found;
}

static bool win_update_user_path(const char *dir_u8, bool add, bool *changed_out) {
    if (changed_out) *changed_out = false;
    HKEY hk = NULL;
    LONG rc = RegCreateKeyExW(HKEY_CURRENT_USER, L"Environment", 0, NULL, 0,
                              KEY_QUERY_VALUE | KEY_SET_VALUE, NULL, &hk, NULL);
    if (rc != ERROR_SUCCESS) return false;

    DWORD type = REG_EXPAND_SZ;
    DWORD cb = 0;
    rc = RegQueryValueExW(hk, L"Path", NULL, &type, NULL, &cb);
    char *cur_u8 = NULL;
    if (rc == ERROR_SUCCESS && cb > 0 && (type == REG_SZ || type == REG_EXPAND_SZ)) {
        wchar_t *wcur = calloc(cb / sizeof(wchar_t) + 2, sizeof(wchar_t));
        if (wcur) {
            if (RegQueryValueExW(hk, L"Path", NULL, &type, (LPBYTE)wcur, &cb) == ERROR_SUCCESS) {
                cur_u8 = wide_to_utf8_alloc(wcur);
            }
            free(wcur);
        }
    }

    SBuf rebuilt;
    sbuf_init(&rebuilt, (cur_u8 ? strlen(cur_u8) : 0) + strlen(dir_u8) + 16);
    bool found = false;
    if (cur_u8 && *cur_u8) {
        const char *p = cur_u8;
        while (*p) {
            const char *semi = strchr(p, ';');
            size_t slen = semi ? (size_t)(semi - p) : strlen(p);
            if (slen > 0) {
                if (win_path_seg_equals(p, slen, dir_u8)) {
                    found = true;
                    if (add) {
                        if (rebuilt.len > 0) sbuf_append_ch(&rebuilt, ';');
                        sbuf_append(&rebuilt, p, slen);
                    }
                } else {
                    if (rebuilt.len > 0) sbuf_append_ch(&rebuilt, ';');
                    sbuf_append(&rebuilt, p, slen);
                }
            }
            if (!semi) break;
            p = semi + 1;
        }
    }
    free(cur_u8);

    bool need_write = false;
    if (add && !found) {
        if (rebuilt.len > 0) sbuf_append_ch(&rebuilt, ';');
        sbuf_append_cstr(&rebuilt, dir_u8);
        need_write = true;
    } else if (!add && found) {
        need_write = true;
    }

    bool ok = true;
    if (need_write && !rebuilt.oom) {
        wchar_t *wnew = utf8_to_wide_alloc(rebuilt.data);
        if (wnew) {
            DWORD wcb = (DWORD)((wcslen(wnew) + 1) * sizeof(wchar_t));
            DWORD save_type = (type == REG_SZ || type == REG_EXPAND_SZ) ? type : REG_EXPAND_SZ;
            ok = (RegSetValueExW(hk, L"Path", 0, save_type, (const BYTE *)wnew, wcb) == ERROR_SUCCESS);
            free(wnew);
            if (ok) {
                if (changed_out) *changed_out = true;
                DWORD_PTR dummy = 0;
                SendMessageTimeoutW(HWND_BROADCAST, WM_SETTINGCHANGE, 0,
                                    (LPARAM)L"Environment", SMTO_ABORTIFHUNG, 2000, &dummy);
            }
        } else {
            ok = false;
        }
    }
    sbuf_free(&rebuilt);
    RegCloseKey(hk);
    return ok;
}

bool ls_install_self(int extra_argc, const char *const *extra_argv,
                     char *installed_path_out, size_t path_sz,
                     char *detail_out, size_t detail_sz) {
    char install_dir[768];
    if (!win_get_install_dir(install_dir, sizeof(install_dir))) {
        if (detail_out && detail_sz) snprintf(detail_out, detail_sz, "cannot resolve LOCALAPPDATA");
        return false;
    }
    if (!ls_mkdir_p(install_dir, false)) {
        if (detail_out && detail_sz) snprintf(detail_out, detail_sz, "cannot create %s", install_dir);
        return false;
    }

    char dst_exe[900];
    snprintf(dst_exe, sizeof(dst_exe), "%s\\send.exe", install_dir);

    wchar_t cur_w[MAX_PATH];
    DWORD elen = GetModuleFileNameW(NULL, cur_w, MAX_PATH);
    if (elen == 0 || elen >= MAX_PATH) return false;
    char cur_u8[1024];
    if (!wide_to_utf8(cur_w, cur_u8, sizeof(cur_u8))) return false;

    /* Stop any existing daemon synchronously so we can safely overwrite installed send.exe */
    char sock_path[512];
    ls_platform_sock_path(sock_path, sizeof(sock_path));
    ls_stop_daemon_sync(sock_path, 4000);

    if (ls_strcasecmp(cur_u8, dst_exe) != 0) {
        wchar_t *wdst = utf8_to_wide_alloc(dst_exe);
        if (!wdst) return false;
        BOOL copied = FALSE;
        for (int attempt = 0; attempt < 15; attempt++) {
            copied = CopyFileW(cur_w, wdst, FALSE);
            if (copied) break;
            ls_sleep_ms(100);
        }
        DWORD cerr = GetLastError();
        free(wdst);
        if (!copied) {
            if (detail_out && detail_sz) {
                snprintf(detail_out, detail_sz, "CopyFileW to %s failed (err %lu)", dst_exe, (unsigned long)cerr);
            }
            return false;
        }
    }

    bool path_changed = false;
    bool path_ok = win_update_user_path(install_dir, true, &path_changed);

    char auto_det[512] = "";
    bool auto_ok = win_autostart_enable_for_exe(dst_exe, extra_argc, extra_argv, auto_det, sizeof(auto_det));

    int64_t bg_pid = 0;
    bool bg_ready = false;
    if (win_spawn_exe_daemon(dst_exe, extra_argc, extra_argv, &bg_pid)) {
        for (int w = 0; w < 100; w++) {
            char *probe = ls_ipc_query(sock_path, "STATUS");
            if (probe) {
                free(probe);
                bg_ready = true;
                break;
            }
            ls_sleep_ms(50);
        }
    }

    if (installed_path_out && path_sz) snprintf(installed_path_out, path_sz, "%s", dst_exe);
    if (detail_out && detail_sz) {
        snprintf(detail_out, detail_sz,
                 "PATH: %s · autostart: %s · daemon: %s (PID %lld)",
                 path_ok ? (path_changed ? "added" : "ok") : "failed",
                 auto_ok ? "enabled" : "failed",
                 bg_ready ? "running" : "check port",
                 (long long)bg_pid);
    }
    return path_ok && auto_ok;
}

bool ls_uninstall_self(char *detail_out, size_t detail_sz) {
    char sock_path[512];
    ls_platform_sock_path(sock_path, sizeof(sock_path));
    ls_stop_daemon_sync(sock_path, 4000);

    char auto_det[256] = "";
    ls_autostart_disable(auto_det, sizeof(auto_det));

    char install_dir[768] = "";
    if (!win_get_install_dir(install_dir, sizeof(install_dir))) {
        if (detail_out && detail_sz) snprintf(detail_out, detail_sz, "autostart removed");
        return true;
    }

    bool path_changed = false;
    win_update_user_path(install_dir, false, &path_changed);

    char dst_exe[900];
    snprintf(dst_exe, sizeof(dst_exe), "%s\\send.exe", install_dir);

    wchar_t cur_w[MAX_PATH] = L"";
    GetModuleFileNameW(NULL, cur_w, MAX_PATH);
    char cur_u8[1024] = "";
    wide_to_utf8(cur_w, cur_u8, sizeof(cur_u8));

    if (ls_strcasecmp(cur_u8, dst_exe) == 0) {
        /* Running from the installed binary: schedule retrying self-delete after process exit */
        SBuf cmd;
        sbuf_init(&cmd, 512);
        sbuf_append_cstr(&cmd, "cmd.exe /d /c \"for /l %i in (1,1,30) do @((del /f /q ");
        append_quoted_win_arg(&cmd, dst_exe);
        sbuf_append_cstr(&cmd, " >nul 2>&1) & if not exist ");
        append_quoted_win_arg(&cmd, dst_exe);
        sbuf_append_cstr(&cmd, " (rmdir ");
        append_quoted_win_arg(&cmd, install_dir);
        sbuf_append_cstr(&cmd, " >nul 2>&1 & exit /b 0) & ping -n 2 127.0.0.1 >nul)\"");
        wchar_t *wcmd = !cmd.oom ? utf8_to_wide_alloc(cmd.data) : NULL;
        sbuf_free(&cmd);
        if (wcmd) {
            wchar_t safe_cwd[512];
            const wchar_t *cwd_ptr = win_get_safe_cwd_w(safe_cwd, 512) ? safe_cwd : NULL;
            STARTUPINFOW si;
            PROCESS_INFORMATION pi;
            memset(&si, 0, sizeof(si));
            si.cb = sizeof(si);
            memset(&pi, 0, sizeof(pi));
            if (CreateProcessW(NULL, wcmd, NULL, NULL, FALSE, CREATE_NO_WINDOW,
                               NULL, cwd_ptr, &si, &pi)) {
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            }
            free(wcmd);
        }
    } else {
        ls_unlink_file(dst_exe);
        wchar_t *wdir = utf8_to_wide_alloc(install_dir);
        if (wdir) {
            RemoveDirectoryW(wdir);
            free(wdir);
        }
    }

    if (detail_out && detail_sz) {
        snprintf(detail_out, detail_sz, "%s removed from PATH, Run, and disk", dst_exe);
    }
    return true;
}

/* ---- Threading (SRWLOCK + CONDITION_VARIABLE + _beginthreadex) ---- */

void ls_mutex_init(ls_mutex_t *mu) { InitializeSRWLock(mu); }
void ls_mutex_destroy(ls_mutex_t *mu) { (void)mu; }
void ls_mutex_lock(ls_mutex_t *mu) { AcquireSRWLockExclusive(mu); }
void ls_mutex_unlock(ls_mutex_t *mu) { ReleaseSRWLockExclusive(mu); }

void ls_cond_init(ls_cond_t *cv) { InitializeConditionVariable(cv); }
void ls_cond_destroy(ls_cond_t *cv) { (void)cv; }
void ls_cond_broadcast(ls_cond_t *cv) { WakeAllConditionVariable(cv); }

bool ls_cond_wait_ms(ls_cond_t *cv, ls_mutex_t *mu, int timeout_ms) {
    DWORD ms = timeout_ms < 0 ? INFINITE : (DWORD)timeout_ms;
    return SleepConditionVariableSRW(cv, mu, ms, 0) != 0;
}

typedef struct {
    ls_thread_fn fn;
    void *arg;
} WinThreadWrap;

static unsigned __stdcall win_thread_entry(void *raw) {
    WinThreadWrap *w = (WinThreadWrap *)raw;
    ls_thread_fn fn = w->fn;
    void *arg = w->arg;
    free(w);
    fn(arg);
    return 0;
}

bool ls_thread_spawn_detached(ls_thread_fn fn, void *arg) {
    WinThreadWrap *w = malloc(sizeof(*w));
    if (!w) return false;
    w->fn = fn;
    w->arg = arg;
    uintptr_t h = _beginthreadex(NULL, 512 * 1024, win_thread_entry, w, 0, NULL);
    if (h == 0) {
        free(w);
        return false;
    }
    CloseHandle((HANDLE)h);
    return true;
}

/* ---- Paths & Hardened Filesystem ---- */

bool ls_is_abs_path(const char *path) {
    if (!path || !*path) return false;
    if ((isalpha((unsigned char)path[0]) && path[1] == ':' &&
         (path[2] == '\\' || path[2] == '/')) ||
        ((path[0] == '\\' || path[0] == '/') && (path[1] == '\\' || path[1] == '/'))) {
        return true;
    }
    return false;
}

bool ls_mkdir_p(const char *dir, bool private_only) {
    if (!dir || !*dir) return false;
    wchar_t wtmp[1024];
    if (!utf8_to_wide(dir, wtmp, 1024)) return false;

    for (wchar_t *p = wtmp; *p; p++) {
        if (*p == L'/') *p = L'\\';
    }
    size_t len = wcslen(wtmp);
    while (len > 3 && wtmp[len - 1] == L'\\') wtmp[--len] = L'\0';

    PSECURITY_DESCRIPTOR psd = private_only ? make_owner_sd(true) : NULL;
    SECURITY_ATTRIBUTES sa = { sizeof(sa), psd, FALSE };

    wchar_t *start = wtmp;
    if (isalpha((unsigned char)start[0]) && start[1] == L':' && start[2] == L'\\') {
        start += 3;
    } else if (start[0] == L'\\' && start[1] == L'\\') {
        start += 2;
        while (*start && *start != L'\\') start++;
        if (*start == L'\\') start++;
    }

    for (wchar_t *p = start; *p; p++) {
        if (*p == L'\\') {
            *p = L'\0';
            CreateDirectoryW(wtmp, NULL);
            *p = L'\\';
        }
    }
    BOOL ok = CreateDirectoryW(wtmp, private_only && psd ? &sa : NULL);
    DWORD err = GetLastError();
    if (psd) LocalFree(psd);
    if (!ok && err != ERROR_ALREADY_EXISTS) return false;

    DWORD attr = GetFileAttributesW(wtmp);
    return (attr != INVALID_FILE_ATTRIBUTES) && ((attr & FILE_ATTRIBUTE_DIRECTORY) != 0);
}

bool ls_get_config_dir(char *out, size_t out_sz) {
    char env_v[1024];
    if (win_getenv_utf8(L"LOCALSEND_LITE_CONFIG", env_v, sizeof(env_v))) {
        snprintf(out, out_sz, "%s", env_v);
        return ls_mkdir_p(out, true);
    }
    PWSTR appdata_w = NULL;
    if (SUCCEEDED(SHGetKnownFolderPath(&FOLDERID_RoamingAppData, 0, NULL, &appdata_w)) && appdata_w) {
        char base[512];
        bool ok = wide_to_utf8(appdata_w, base, sizeof(base));
        CoTaskMemFree(appdata_w);
        if (ok && base[0]) {
            snprintf(out, out_sz, "%s\\localsend-lite", base);
            return ls_mkdir_p(out, true);
        }
    }
    if (win_getenv_utf8(L"APPDATA", env_v, sizeof(env_v))) {
        snprintf(out, out_sz, "%s\\localsend-lite", env_v);
        return ls_mkdir_p(out, true);
    }
    if (win_getenv_utf8(L"USERPROFILE", env_v, sizeof(env_v))) {
        snprintf(out, out_sz, "%s\\.config\\localsend-lite", env_v);
        return ls_mkdir_p(out, true);
    }
    return false;
}

bool ls_get_flutter_prefs_path(char *out, size_t out_sz) {
    if (win_getenv_utf8(L"LOCALSEND_LITE_FLUTTER_PREFS", out, out_sz)) return true;
    char appdata[512];
    if (win_getenv_utf8(L"APPDATA", appdata, sizeof(appdata))) {
        static const char *const rels[] = {
            "org.localsend\\localsend_app\\shared_preferences.json",
            "LocalSend\\LocalSend\\shared_preferences.json",
            "LocalSend\\shared_preferences.json"
        };
        for (size_t i = 0; i < sizeof(rels) / sizeof(rels[0]); i++) {
            snprintf(out, out_sz, "%s\\%s", appdata, rels[i]);
            if (ls_file_readable(out)) return true;
        }
        snprintf(out, out_sz, "%s\\%s", appdata, rels[0]);
        return true;
    }
    return false;
}

const char *ls_platform_downloads_dir(char *buf, size_t sz) {
    char ov[512];
    if (win_getenv_utf8(L"LOCALSEND_DIR", ov, sizeof(ov)) && ls_is_abs_path(ov)) {
        snprintf(buf, sz, "%s", ov);
        return buf;
    }
    PWSTR dl_w = NULL;
    if (SUCCEEDED(SHGetKnownFolderPath(&FOLDERID_Downloads, 0, NULL, &dl_w)) && dl_w) {
        bool ok = wide_to_utf8(dl_w, buf, sz);
        CoTaskMemFree(dl_w);
        if (ok && buf[0]) return buf;
    }
    char prof[512];
    if (win_getenv_utf8(L"USERPROFILE", prof, sizeof(prof))) {
        snprintf(buf, sz, "%s\\Downloads", prof);
        return buf;
    }
    snprintf(buf, sz, "C:\\Temp");
    return buf;
}

const char *ls_platform_sock_path(char *buf, size_t sz) {
    wchar_t sid[128] = L"";
    if (get_current_user_sid_w(sid, 128)) {
        char sid_u8[128];
        if (wide_to_utf8(sid, sid_u8, sizeof(sid_u8))) {
            snprintf(buf, sz, "\\\\.\\pipe\\localsend-lite-%s", sid_u8);
            return buf;
        }
    }
    snprintf(buf, sz, "\\\\.\\pipe\\localsend-lite-default");
    return buf;
}

const char *ls_platform_hostname(char *buf, size_t sz) {
    wchar_t wname[128];
    DWORD n = 128;
    if (GetComputerNameExW(ComputerNameDnsHostname, wname, &n) && n > 0) {
        if (wide_to_utf8(wname, buf, sz) && buf[0]) return buf;
    }
    n = 128;
    if (GetComputerNameW(wname, &n) && n > 0) {
        if (wide_to_utf8(wname, buf, sz) && buf[0]) return buf;
    }
    snprintf(buf, sz, "windows");
    return buf;
}

const char *ls_platform_device_model(char *buf, size_t sz) {
    typedef LONG(WINAPI * RtlGetVersionFn)(PRTL_OSVERSIONINFOW);
    HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
    if (hNtdll) {
        RtlGetVersionFn fn = (RtlGetVersionFn)(void *)GetProcAddress(hNtdll, "RtlGetVersion");
        if (fn) {
            RTL_OSVERSIONINFOW vi;
            memset(&vi, 0, sizeof(vi));
            vi.dwOSVersionInfoSize = sizeof(vi);
            if (fn(&vi) == 0 && vi.dwMajorVersion >= 10) {
                snprintf(buf, sz, "%s", vi.dwBuildNumber >= 22000 ? "Windows 11" : "Windows 10");
                return buf;
            }
        }
    }
    snprintf(buf, sz, "Windows");
    return buf;
}

static uint64_t filetime_to_unix_ns(FILETIME ft, int64_t *sec_out, int64_t *nsec_out) {
    ULARGE_INTEGER ui;
    ui.LowPart = ft.dwLowDateTime;
    ui.HighPart = ft.dwHighDateTime;
    const uint64_t EPOCH_DIFF = 116444736000000000ULL;
    if (ui.QuadPart < EPOCH_DIFF) {
        *sec_out = 0;
        *nsec_out = 0;
        return 0;
    }
    uint64_t ticks = ui.QuadPart - EPOCH_DIFF;
    *sec_out = (int64_t)(ticks / 10000000ULL);
    *nsec_out = (int64_t)((ticks % 10000000ULL) * 100ULL);
    return ticks;
}

bool ls_stat_path(const char *path, bool follow_symlinks, LsFileStat *out) {
    wchar_t *wpath = utf8_to_wide_alloc(path);
    if (!wpath) return false;

    DWORD flags = FILE_FLAG_BACKUP_SEMANTICS;
    if (!follow_symlinks) flags |= FILE_FLAG_OPEN_REPARSE_POINT;

    HANDLE h = CreateFileW(wpath, FILE_READ_ATTRIBUTES,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING, flags, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        WIN32_FILE_ATTRIBUTE_DATA fad;
        if (!GetFileAttributesExW(wpath, GetFileExInfoStandard, &fad)) {
            free(wpath);
            return false;
        }
        free(wpath);
        if (out) {
            memset(out, 0, sizeof(*out));
            ULARGE_INTEGER sz;
            sz.LowPart = fad.nFileSizeLow;
            sz.HighPart = fad.nFileSizeHigh;
            out->size = (int64_t)sz.QuadPart;
            filetime_to_unix_ns(fad.ftLastWriteTime, &out->mtime_sec, &out->mtime_nsec);
            out->is_symlink = (fad.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
            out->is_dir = (fad.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 && !out->is_symlink;
            out->is_reg = !out->is_dir && !out->is_symlink;
        }
        return true;
    }
    free(wpath);

    BY_HANDLE_FILE_INFORMATION info;
    if (!GetFileInformationByHandle(h, &info)) {
        CloseHandle(h);
        return false;
    }
    CloseHandle(h);

    if (out) {
        memset(out, 0, sizeof(*out));
        ULARGE_INTEGER sz;
        sz.LowPart = info.nFileSizeLow;
        sz.HighPart = info.nFileSizeHigh;
        out->size = (int64_t)sz.QuadPart;
        filetime_to_unix_ns(info.ftLastWriteTime, &out->mtime_sec, &out->mtime_nsec);
        out->file_id = ((uint64_t)info.nFileIndexHigh << 32) | (uint64_t)info.nFileIndexLow;
        out->is_symlink = !follow_symlinks && ((info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0);
        out->is_dir = ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) && !out->is_symlink;
        out->is_reg = !out->is_dir && !out->is_symlink;
    }
    return true;
}

bool ls_file_readable(const char *path) {
    wchar_t *w = utf8_to_wide_alloc(path);
    if (!w) return false;
    HANDLE h = CreateFileW(w, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    free(w);
    if (h == INVALID_HANDLE_VALUE) return false;
    CloseHandle(h);
    return true;
}

bool ls_unlink_file(const char *path) {
    wchar_t *w = utf8_to_wide_alloc(path);
    if (!w) return false;
    SetFileAttributesW(w, FILE_ATTRIBUTE_NORMAL);
    BOOL ok = DeleteFileW(w);
    free(w);
    return ok != 0;
}

bool ls_read_file_small(const char *path, char **out, size_t *out_len, size_t max_sz) {
    wchar_t *w = utf8_to_wide_alloc(path);
    if (!w) return false;
    HANDLE h = CreateFileW(w, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    free(w);
    if (h == INVALID_HANDLE_VALUE) return false;

    LARGE_INTEGER fsz;
    if (!GetFileSizeEx(h, &fsz) || fsz.QuadPart <= 0 || (uint64_t)fsz.QuadPart > max_sz) {
        CloseHandle(h);
        return false;
    }
    size_t sz = (size_t)fsz.QuadPart;
    char *buf = malloc(sz + 1);
    if (!buf) {
        CloseHandle(h);
        return false;
    }
    size_t off = 0;
    while (off < sz) {
        DWORD got = 0;
        DWORD want = (sz - off) > (1024 * 1024) ? (1024 * 1024) : (DWORD)(sz - off);
        if (!ReadFile(h, buf + off, want, &got, NULL) || got == 0) {
            free(buf);
            CloseHandle(h);
            return false;
        }
        off += got;
    }
    CloseHandle(h);
    buf[off] = '\0';
    *out = buf;
    if (out_len) *out_len = off;
    return true;
}

bool ls_write_atomic_file(const char *path, const void *data, size_t len, bool private_only) {
    char tmp_u8[1100];
    char rnd[17];
    ls_random_hex(rnd, 8);
    snprintf(tmp_u8, sizeof(tmp_u8), "%s.tmp.%lu.%s", path, (unsigned long)GetCurrentProcessId(), rnd);

    wchar_t *wtmp = utf8_to_wide_alloc(tmp_u8);
    wchar_t *wdst = utf8_to_wide_alloc(path);
    if (!wtmp || !wdst) {
        free(wtmp);
        free(wdst);
        return false;
    }

    PSECURITY_DESCRIPTOR psd = private_only ? make_owner_sd(false) : NULL;
    SECURITY_ATTRIBUTES sa = { sizeof(sa), psd, FALSE };

    HANDLE h = CreateFileW(wtmp, GENERIC_WRITE, 0, private_only && psd ? &sa : NULL,
                           CREATE_NEW, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (psd) LocalFree(psd);
    if (h == INVALID_HANDLE_VALUE) {
        free(wtmp);
        free(wdst);
        return false;
    }

    bool ok = ls_file_write_all(h, data, len) && (FlushFileBuffers(h) != 0);
    CloseHandle(h);
    if (!ok || !MoveFileExW(wtmp, wdst, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        DeleteFileW(wtmp);
        free(wtmp);
        free(wdst);
        return false;
    }
    free(wtmp);
    free(wdst);
    return true;
}

bool ls_append_private_file(const char *path, const void *data, size_t len) {
    wchar_t *w = utf8_to_wide_alloc(path);
    if (!w) return false;

    PSECURITY_DESCRIPTOR psd = make_owner_sd(false);
    SECURITY_ATTRIBUTES sa = { sizeof(sa), psd, FALSE };

    HANDLE h = CreateFileW(w, FILE_APPEND_DATA | SYNCHRONIZE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE,
                           psd ? &sa : NULL, OPEN_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (psd) LocalFree(psd);
    free(w);
    if (h == INVALID_HANDLE_VALUE) return false;

    BY_HANDLE_FILE_INFORMATION info;
    if (GetFileInformationByHandle(h, &info) && (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
        CloseHandle(h);
        return false;
    }

    DWORD written = 0;
    BOOL ok = WriteFile(h, data, (DWORD)len, &written, NULL) && (written == (DWORD)len);
    CloseHandle(h);
    return ok;
}

ls_file_t ls_open_read_seq(const char *path) {
    wchar_t *w = utf8_to_wide_alloc(path);
    if (!w) return INVALID_HANDLE_VALUE;
    HANDLE h = CreateFileW(w, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                           FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    free(w);
    return h;
}

ls_file_t ls_create_part_file(const char *part_path) {
    wchar_t *w = utf8_to_wide_alloc(part_path);
    if (!w) return INVALID_HANDLE_VALUE;
    for (wchar_t *p = w; *p; p++) {
        if (*p == L'/') *p = L'\\';
    }

    PSECURITY_DESCRIPTOR psd = make_owner_sd(false);
    SECURITY_ATTRIBUTES sa = { sizeof(sa), psd, FALSE };

    HANDLE h = CreateFileW(w, GENERIC_WRITE, 0, psd ? &sa : NULL, CREATE_NEW,
                           FILE_ATTRIBUTE_HIDDEN | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (psd) LocalFree(psd);
    free(w);
    return h;
}

ssize_t ls_file_read(ls_file_t f, void *buf, size_t len) {
    if (f == INVALID_HANDLE_VALUE) return -1;
    DWORD want = len > (16 * 1024 * 1024) ? (16 * 1024 * 1024) : (DWORD)len;
    DWORD got = 0;
    if (!ReadFile(f, buf, want, &got, NULL)) return -1;
    return (ssize_t)got;
}

bool ls_file_write_all(ls_file_t f, const void *buf, size_t len) {
    if (f == INVALID_HANDLE_VALUE) return false;
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        DWORD chunk = (len - off) > (16 * 1024 * 1024) ? (16 * 1024 * 1024) : (DWORD)(len - off);
        DWORD written = 0;
        if (!WriteFile(f, p + off, chunk, &written, NULL) || written == 0) return false;
        off += written;
    }
    return true;
}

void ls_file_flush_window(ls_file_t f, int64_t total, int64_t *sync_off, int64_t *evict_off) {
    (void)f;
    (void)total;
    (void)sync_off;
    (void)evict_off;
}

bool ls_file_sync_and_close(ls_file_t f, bool drop_cache) {
    (void)drop_cache;
    if (f == INVALID_HANDLE_VALUE) return false;
    BOOL ok = FlushFileBuffers(f);
    CloseHandle(f);
    return ok != 0;
}

void ls_file_close(ls_file_t f) {
    if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
}

static bool walk_win_dir_rec(const char *abs_dir, const char *rel_dir, ls_walk_cb cb, void *ctx) {
    char pat[1088];
    snprintf(pat, sizeof(pat), "%s\\*", abs_dir);
    wchar_t *wpat = utf8_to_wide_alloc(pat);
    if (!wpat) return false;

    WIN32_FIND_DATAW fd;
    HANDLE hFind = FindFirstFileW(wpat, &fd);
    free(wpat);
    if (hFind == INVALID_HANDLE_VALUE) return false;

    do {
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;

        char name_u8[260];
        if (!wide_to_utf8(fd.cFileName, name_u8, sizeof(name_u8))) continue;
        char child_abs[1024], child_rel[512];
        snprintf(child_abs, sizeof(child_abs), "%s\\%s", abs_dir, name_u8);
        snprintf(child_rel, sizeof(child_rel), "%s/%s", rel_dir, name_u8);

        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            walk_win_dir_rec(child_abs, child_rel, cb, ctx);
        } else {
            ULARGE_INTEGER sz;
            sz.LowPart = fd.nFileSizeLow;
            sz.HighPart = fd.nFileSizeHigh;
            if (!cb(child_abs, child_rel, (int64_t)sz.QuadPart, ctx)) {
                FindClose(hFind);
                return false;
            }
        }
    } while (FindNextFileW(hFind, &fd));

    FindClose(hFind);
    return true;
}

bool ls_walk_path(const char *input_path, ls_walk_cb cb, void *ctx) {
    if (!input_path || !*input_path) return false;
    char path[1024];
    snprintf(path, sizeof(path), "%s", input_path);
    size_t len = strlen(path);
    while (len > 1 && (path[len - 1] == '\\' || path[len - 1] == '/')) {
        if (len == 3 && path[1] == ':') break;
        path[--len] = '\0';
    }

    LsFileStat st;
    if (!ls_stat_path(path, false, &st) || st.is_symlink) return false;

    const char *sl1 = strrchr(path, '\\');
    const char *sl2 = strrchr(path, '/');
    const char *sl = (sl1 && sl2) ? (sl1 > sl2 ? sl1 : sl2) : (sl1 ? sl1 : sl2);
    const char *base = (sl && sl[1]) ? sl + 1 : path;

    if (st.is_reg) return cb(path, base, st.size, ctx);
    if (st.is_dir) return walk_win_dir_rec(path, base, cb, ctx);
    return false;
}

static bool verify_dir_not_reparse_w(const wchar_t *wdir) {
    HANDLE h = CreateFileW(wdir, FILE_READ_ATTRIBUTES,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING,
                           FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (h == INVALID_HANDLE_VALUE) return false;
    BY_HANDLE_FILE_INFORMATION info;
    BOOL ok = GetFileInformationByHandle(h, &info);
    CloseHandle(h);
    if (!ok) return false;
    if (!(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) return false;
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) return false;
    return true;
}

static bool ensure_safe_subdir_win32(const char *dest_dir, const char *rel_dir,
                                     char *out_dir_u8, size_t out_sz) {
    char cur[1024];
    snprintf(cur, sizeof(cur), "%s", dest_dir);
    for (char *p = cur; *p; p++) {
        if (*p == '/') *p = '\\';
    }
    size_t clen = strlen(cur);
    while (clen > 3 && cur[clen - 1] == '\\') cur[--clen] = '\0';

    wchar_t *wroot = utf8_to_wide_alloc(cur);
    if (!wroot) return false;
    bool root_ok = verify_dir_not_reparse_w(wroot);
    free(wroot);
    if (!root_ok) return false;

    if (rel_dir && *rel_dir) {
        char rbuf[512];
        snprintf(rbuf, sizeof(rbuf), "%s", rel_dir);
        char *save = NULL;
        for (char *seg = ls_strtok_r(rbuf, "/\\", &save); seg; seg = ls_strtok_r(NULL, "/\\", &save)) {
            if (!*seg || strcmp(seg, ".") == 0 || strcmp(seg, "..") == 0 || strchr(seg, ':') != NULL) {
                return false;
            }
            size_t sl = strlen(seg);
            if (clen + 1 + sl >= sizeof(cur)) return false;
            cur[clen++] = '\\';
            memcpy(cur + clen, seg, sl + 1);
            clen += sl;

            wchar_t *wseg = utf8_to_wide_alloc(cur);
            if (!wseg) return false;
            CreateDirectoryW(wseg, NULL);
            bool seg_ok = verify_dir_not_reparse_w(wseg);
            free(wseg);
            if (!seg_ok) return false;
        }
    }

    snprintf(out_dir_u8, out_sz, "%s", cur);
    return true;
}

bool ls_publish_unique_file(const char *part_path, const char *dest_dir, const char *rel_path,
                            char *final_out, size_t final_sz) {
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
    if (!*base_name || strcmp(base_name, ".") == 0 || strcmp(base_name, "..") == 0 ||
        strchr(base_name, ':') != NULL) {
        return false;
    }

    char target_dir[1024];
    if (!ensure_safe_subdir_win32(dest_dir, rel_dir, target_dir, sizeof(target_dir))) {
        return false;
    }

    wchar_t *wpart = utf8_to_wide_alloc(part_path);
    if (!wpart) return false;
    for (wchar_t *p = wpart; *p; p++) {
        if (*p == L'/') *p = L'\\';
    }

    char cand_u8[1280];
    snprintf(cand_u8, sizeof(cand_u8), "%s\\%s", target_dir, base_name);
    wchar_t *wcand = utf8_to_wide_alloc(cand_u8);
    if (wcand) {
        if (MoveFileExW(wpart, wcand, 0)) {
            SetFileAttributesW(wcand, FILE_ATTRIBUTE_NORMAL);
            free(wcand);
            free(wpart);
            snprintf(final_out, final_sz, "%s", cand_u8);
            return true;
        }
        DWORD err = GetLastError();
        free(wcand);
        if (err != ERROR_ALREADY_EXISTS && err != ERROR_FILE_EXISTS) {
            free(wpart);
            return false;
        }
    }

    const char *dot = strrchr(base_name, '.');
    size_t stem_len = (dot && dot != base_name) ? (size_t)(dot - base_name) : strlen(base_name);
    const char *ext = (dot && dot != base_name) ? dot : "";

    for (int n = 2; n < 10000; n++) {
        snprintf(cand_u8, sizeof(cand_u8), "%s\\%.*s (%d)%s",
                 target_dir, (int)stem_len, base_name, n, ext);
        wcand = utf8_to_wide_alloc(cand_u8);
        if (!wcand) break;
        if (MoveFileExW(wpart, wcand, 0)) {
            SetFileAttributesW(wcand, FILE_ATTRIBUTE_NORMAL);
            free(wcand);
            free(wpart);
            snprintf(final_out, final_sz, "%s", cand_u8);
            return true;
        }
        DWORD err = GetLastError();
        free(wcand);
        if (err != ERROR_ALREADY_EXISTS && err != ERROR_FILE_EXISTS) break;
    }

    free(wpart);
    return false;
}

bool ls_create_temp_png(const void *data, size_t len, char *path_out, size_t path_sz) {
    wchar_t wtmp_dir[MAX_PATH];
    DWORD dlen = GetTempPathW(MAX_PATH, wtmp_dir);
    if (dlen == 0 || dlen >= MAX_PATH) return false;
    char tmp_dir[512];
    if (!wide_to_utf8(wtmp_dir, tmp_dir, sizeof(tmp_dir))) return false;
    size_t tlen = strlen(tmp_dir);
    while (tlen > 3 && (tmp_dir[tlen - 1] == '\\' || tmp_dir[tlen - 1] == '/')) tmp_dir[--tlen] = '\0';

    char rnd[17];
    ls_random_hex(rnd, 8);
    snprintf(path_out, path_sz, "%s\\localsend-clip-%s.png", tmp_dir, rnd);

    ls_file_t f = ls_create_part_file(path_out);
    if (!ls_file_valid(f)) {
        path_out[0] = '\0';
        return false;
    }
    bool ok = ls_file_write_all(f, data, len);
    ls_file_close(f);
    if (!ok) {
        ls_unlink_file(path_out);
        path_out[0] = '\0';
        return false;
    }
    return true;
}

/* ---- Network sockets (Winsock2 + GetAdaptersAddresses) ---- */

static bool is_virtual_win_adapter(const char *name, const char *desc) {
    static const char *const needles[] = {
        "loopback", "wintun", "wireguard", "tap-windows", "tailscale",
        "zerotier", "vethernet", "vmnet", "host-only", "wsl", "docker",
        "clash", "mihomo", "npcap", "teredo", "isatap"
    };
    for (size_t i = 0; i < sizeof(needles) / sizeof(needles[0]); i++) {
        if (name && ls_strcasestr(name, needles[i]) != NULL) return true;
        if (desc && ls_strcasestr(desc, needles[i]) != NULL) return true;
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
    ULONG buflen = 32768;
    IP_ADAPTER_ADDRESSES *addrs = malloc(buflen);
    if (!addrs) return 0;

    ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    ULONG rc = GetAdaptersAddresses(AF_INET, flags, NULL, addrs, &buflen);
    if (rc == ERROR_BUFFER_OVERFLOW) {
        IP_ADAPTER_ADDRESSES *na = realloc(addrs, buflen);
        if (!na) {
            free(addrs);
            return 0;
        }
        addrs = na;
        rc = GetAdaptersAddresses(AF_INET, flags, NULL, addrs, &buflen);
    }
    if (rc != NO_ERROR) {
        free(addrs);
        return 0;
    }

    int count = 0;
    for (IP_ADAPTER_ADDRESSES *ad = addrs; ad && count < max_ifaces; ad = ad->Next) {
        if (ad->OperStatus != IfOperStatusUp) continue;
        if (ad->IfType == IF_TYPE_SOFTWARE_LOOPBACK || ad->IfType == IF_TYPE_TUNNEL ||
            ad->IfType == IF_TYPE_PPP) {
            continue;
        }
        char friendly[128] = "", desc[128] = "";
        if (ad->FriendlyName) wide_to_utf8(ad->FriendlyName, friendly, sizeof(friendly));
        if (ad->Description) wide_to_utf8(ad->Description, desc, sizeof(desc));
        if (is_virtual_win_adapter(friendly, desc)) continue;

        for (IP_ADAPTER_UNICAST_ADDRESS *ua = ad->FirstUnicastAddress;
             ua && count < max_ifaces; ua = ua->Next) {
            if (!ua->Address.lpSockaddr || ua->Address.lpSockaddr->sa_family != AF_INET) continue;
            const struct sockaddr_in *sin = (const struct sockaddr_in *)ua->Address.lpSockaddr;
            uint32_t ip_h = ntohl(sin->sin_addr.s_addr);
            if (is_disallowed_ipv4(ip_h)) continue;

            LanIface *li = &out[count];
            memset(li, 0, sizeof(*li));
            snprintf(li->name, sizeof(li->name), "%s", friendly[0] ? friendly : "eth");
            li->ifindex = (int)ad->IfIndex;
            li->ip = sin->sin_addr;
            uint8_t plen = ua->OnLinkPrefixLength;
            if (plen > 0 && plen <= 32) {
                uint32_t m = (plen == 32) ? 0xFFFFFFFFu : (~0u << (32 - plen));
                li->mask.s_addr = htonl(m);
            } else {
                li->mask.s_addr = htonl(0xFFFFFF00u);
            }
            inet_ntop(AF_INET, &li->ip, li->ip_str, sizeof(li->ip_str));
            count++;
        }
    }
    free(addrs);
    return count;
}

void ls_sock_close(ls_sock_t s) {
    if (s != INVALID_SOCKET) closesocket(s);
}

bool ls_sock_set_timeouts(ls_sock_t s, int timeout_ms) {
    if (s == INVALID_SOCKET) return false;
    DWORD tv = (DWORD)(timeout_ms > 0 ? timeout_ms : 1);
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char *)&tv, sizeof(tv));
    return true;
}

bool ls_sock_set_nodelay(ls_sock_t s) {
    if (s == INVALID_SOCKET) return false;
    BOOL one = TRUE;
    return setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof(one)) == 0;
}

ssize_t ls_sock_recv(ls_sock_t s, void *buf, size_t len, bool peek) {
    int flags = peek ? MSG_PEEK : 0;
    int chunk = len > 0x7FFFFFFF ? 0x7FFFFFFF : (int)len;
    return (ssize_t)recv(s, (char *)buf, chunk, flags);
}

ssize_t ls_sock_send(ls_sock_t s, const void *buf, size_t len) {
    int chunk = len > 0x7FFFFFFF ? 0x7FFFFFFF : (int)len;
    return (ssize_t)send(s, (const char *)buf, chunk, 0);
}

bool ls_sock_wait_readable(ls_sock_t s, int timeout_ms) {
    WSAPOLLFD pfd = { .fd = s, .events = POLLRDNORM, .revents = 0 };
    int pr = WSAPoll(&pfd, 1, timeout_ms);
    return pr > 0 && (pfd.revents & (POLLRDNORM | POLLHUP)) != 0;
}

ls_sock_t ls_platform_tcp_listen(uint16_t port, bool loopback_only) {
    SOCKET s = INVALID_SOCKET;
    if (!loopback_only) {
        s = WSASocketW(AF_INET6, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_NO_HANDLE_INHERIT);
        if (s == INVALID_SOCKET) s = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
        if (s != INVALID_SOCKET) {
            SetHandleInformation((HANDLE)s, HANDLE_FLAG_INHERIT, 0);
            DWORD off = 0;
            BOOL excl = TRUE;
            setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, (const char *)&off, sizeof(off));
            setsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&excl, sizeof(excl));
            struct sockaddr_in6 addr6;
            memset(&addr6, 0, sizeof(addr6));
            addr6.sin6_family = AF_INET6;
            addr6.sin6_addr = in6addr_any;
            addr6.sin6_port = htons(port);
            if (bind(s, (struct sockaddr *)&addr6, sizeof(addr6)) == 0 && listen(s, 64) == 0) {
                return s;
            }
            closesocket(s);
            s = INVALID_SOCKET;
        }
    }

    s = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_NO_HANDLE_INHERIT);
    if (s == INVALID_SOCKET) s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return INVALID_SOCKET;
    SetHandleInformation((HANDLE)s, HANDLE_FLAG_INHERIT, 0);
    BOOL excl = TRUE;
    setsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&excl, sizeof(excl));
    struct sockaddr_in addr4;
    memset(&addr4, 0, sizeof(addr4));
    addr4.sin_family = AF_INET;
    addr4.sin_port = htons(port);
    addr4.sin_addr.s_addr = loopback_only ? htonl(INADDR_LOOPBACK) : htonl(INADDR_ANY);
    if (bind(s, (struct sockaddr *)&addr4, sizeof(addr4)) != 0 || listen(s, 64) != 0) {
        closesocket(s);
        return INVALID_SOCKET;
    }
    return s;
}

ls_sock_t ls_platform_tcp_accept(ls_sock_t listen_sock, struct sockaddr_storage *peer_out) {
    struct sockaddr_storage ss;
    int slen = sizeof(ss);
    memset(&ss, 0, sizeof(ss));
    SOCKET cs = accept(listen_sock, (struct sockaddr *)&ss, &slen);
    if (cs == INVALID_SOCKET) return INVALID_SOCKET;
    SetHandleInformation((HANDLE)cs, HANDLE_FLAG_INHERIT, 0);
    /* Clear inherited WSAEventSelect non-blocking mode from listen_sock! */
    WSAEventSelect(cs, NULL, 0);
    u_long nb = 0;
    ioctlsocket(cs, FIONBIO, &nb);
    if (peer_out) *peer_out = ss;
    return cs;
}

ls_sock_t ls_platform_tcp_connect_timeout(const char *ip, uint16_t port, int timeout_ms) {
    struct sockaddr_storage ss;
    int slen = 0;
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
        return INVALID_SOCKET;
    }

    SOCKET s = WSASocketW(ss.ss_family, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_NO_HANDLE_INHERIT);
    if (s == INVALID_SOCKET) s = socket(ss.ss_family, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return INVALID_SOCKET;
    SetHandleInformation((HANDLE)s, HANDLE_FLAG_INHERIT, 0);

    u_long nb = 1;
    ioctlsocket(s, FIONBIO, &nb);
    int rc = connect(s, (struct sockaddr *)&ss, slen);
    if (rc != 0) {
        int werr = WSAGetLastError();
        if (werr != WSAEWOULDBLOCK && werr != WSAEINPROGRESS) {
            closesocket(s);
            return INVALID_SOCKET;
        }
        WSAPOLLFD pfd = { .fd = s, .events = POLLWRNORM, .revents = 0 };
        int pr = WSAPoll(&pfd, 1, timeout_ms);
        if (pr <= 0 || !(pfd.revents & POLLWRNORM) || (pfd.revents & (POLLERR | POLLHUP))) {
            closesocket(s);
            return INVALID_SOCKET;
        }
        int err = 0;
        int elen = sizeof(err);
        if (getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&err, &elen) != 0 || err != 0) {
            closesocket(s);
            return INVALID_SOCKET;
        }
    }
    nb = 0;
    ioctlsocket(s, FIONBIO, &nb);
    ls_sock_set_nodelay(s);
    ls_sock_set_timeouts(s, timeout_ms > 1000 ? timeout_ms : 5000);
    return s;
}

int ls_platform_tcp_probe_batch(const uint32_t *ips_host, int count, uint16_t port,
                                int timeout_ms, bool *open_out) {
    if (!ips_host || !open_out || count <= 0) return 0;
    if (count > 64) count = 64;
    SOCKET socks[64];
    int map_idx[64];
    WSAPOLLFD pfds[64];
    int batch = 0;

    for (int i = 0; i < count; i++) {
        open_out[i] = false;
        SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (s == INVALID_SOCKET) continue;
        SetHandleInformation((HANDLE)s, HANDLE_FLAG_INHERIT, 0);
        u_long nb = 1;
        ioctlsocket(s, FIONBIO, &nb);
        struct sockaddr_in s4;
        memset(&s4, 0, sizeof(s4));
        s4.sin_family = AF_INET;
        s4.sin_port = htons(port);
        s4.sin_addr.s_addr = htonl(ips_host[i]);
        int rc = connect(s, (struct sockaddr *)&s4, sizeof(s4));
        int werr = (rc == 0) ? 0 : WSAGetLastError();
        if (rc == 0 || werr == WSAEWOULDBLOCK || werr == WSAEINPROGRESS) {
            socks[batch] = s;
            map_idx[batch] = i;
            pfds[batch] = (WSAPOLLFD){ .fd = s, .events = POLLWRNORM, .revents = 0 };
            batch++;
        } else {
            closesocket(s);
        }
    }

    int hits = 0;
    if (batch > 0) {
        WSAPoll(pfds, (ULONG)batch, timeout_ms);
        for (int b = 0; b < batch; b++) {
            if ((pfds[b].revents & POLLWRNORM) && !(pfds[b].revents & (POLLERR | POLLHUP))) {
                int err = 0;
                int elen = sizeof(err);
                if (getsockopt(socks[b], SOL_SOCKET, SO_ERROR, (char *)&err, &elen) == 0 && err == 0) {
                    open_out[map_idx[b]] = true;
                    hits++;
                }
            }
            closesocket(socks[b]);
        }
    }
    return hits;
}

ls_sock_t ls_platform_udp_open(uint16_t port, bool loopback_only) {
    SOCKET s = WSASocketW(AF_INET, SOCK_DGRAM, IPPROTO_UDP, NULL, 0, WSA_FLAG_NO_HANDLE_INHERIT);
    if (s == INVALID_SOCKET) s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET) return INVALID_SOCKET;
    SetHandleInformation((HANDLE)s, HANDLE_FLAG_INHERIT, 0);

    BOOL one = TRUE;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof(one));
    DWORD ttl = 1;
    setsockopt(s, IPPROTO_IP, IP_MULTICAST_TTL, (const char *)&ttl, sizeof(ttl));
    DWORD loop = loopback_only ? 1 : 0;
    setsockopt(s, IPPROTO_IP, IP_MULTICAST_LOOP, (const char *)&loop, sizeof(loop));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = loopback_only ? htonl(INADDR_LOOPBACK) : htonl(INADDR_ANY);
    if (bind(s, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        closesocket(s);
        return INVALID_SOCKET;
    }

    if (loopback_only) {
        struct ip_mreq mreq;
        memset(&mreq, 0, sizeof(mreq));
        inet_pton(AF_INET, LS_MCAST_ADDR, &mreq.imr_multiaddr);
        mreq.imr_interface.s_addr = htonl(INADDR_LOOPBACK);
        setsockopt(s, IPPROTO_IP, IP_ADD_MEMBERSHIP, (const char *)&mreq, sizeof(mreq));
    } else {
        LanIface ifaces[16];
        int n = ls_platform_list_lan_ifaces(ifaces, 16);
        for (int i = 0; i < n; i++) {
            ls_platform_mcast_op(s, true, &ifaces[i]);
        }
    }
    return s;
}

bool ls_platform_mcast_op(ls_sock_t udp_sock, bool join, const LanIface *iface) {
    struct ip_mreq mreq;
    memset(&mreq, 0, sizeof(mreq));
    inet_pton(AF_INET, LS_MCAST_ADDR, &mreq.imr_multiaddr);
    mreq.imr_interface = iface->ip;
    int opt = join ? IP_ADD_MEMBERSHIP : IP_DROP_MEMBERSHIP;
    if (setsockopt(udp_sock, IPPROTO_IP, opt, (const char *)&mreq, sizeof(mreq)) == 0) return true;
    return join && WSAGetLastError() == WSAEADDRINUSE;
}

void ls_platform_udp_send_mcast(ls_sock_t udp_sock, uint16_t port,
                                const char *data, size_t len, bool loopback_only) {
    if (udp_sock == INVALID_SOCKET || !data || len == 0) return;
    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons(port);

    if (loopback_only) {
        dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sendto(udp_sock, data, (int)len, 0, (struct sockaddr *)&dst, sizeof(dst));
        return;
    }

    inet_pton(AF_INET, LS_MCAST_ADDR, &dst.sin_addr);
    LanIface ifaces[16];
    int n = ls_platform_list_lan_ifaces(ifaces, 16);
    for (int i = 0; i < n; i++) {
        if (setsockopt(udp_sock, IPPROTO_IP, IP_MULTICAST_IF,
                       (const char *)&ifaces[i].ip, sizeof(ifaces[i].ip)) == 0) {
            sendto(udp_sock, data, (int)len, 0, (struct sockaddr *)&dst, sizeof(dst));
        }
    }
}

/* ---- Authenticated Local IPC (Named Pipe + Current-User DACL) ---- */

struct LsIpcServer {
    wchar_t pipe_name[256];
    HANDLE hPipe;
    OVERLAPPED ov;
    bool ready_now;
};

static void normalize_pipe_name(const char *sock_path, wchar_t *out_w, size_t cap) {
    if (sock_path && strncmp(sock_path, "\\\\.\\pipe\\", 9) == 0) {
        utf8_to_wide(sock_path, out_w, cap);
        return;
    }
    /* Map custom --sock file path deterministically to a local user pipe name */
    uint64_t h = 1469598103934665603ULL;
    const char *s = (sock_path && *sock_path) ? sock_path : "default";
    for (; *s; s++) {
        h ^= (unsigned char)*s;
        h *= 1099511628211ULL;
    }
    wchar_t sid[128] = L"local";
    get_current_user_sid_w(sid, 128);
    _snwprintf(out_w, cap, L"\\\\.\\pipe\\localsend-lite-%ls-%016llx",
               sid, (unsigned long long)h);
    out_w[cap - 1] = L'\0';
}

static bool arm_pipe_instance(LsIpcServer *srv, bool first) {
    PSECURITY_DESCRIPTOR psd = make_owner_sd(false);
    SECURITY_ATTRIBUTES sa = { sizeof(sa), psd, FALSE };

    DWORD open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
    if (first) open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
    DWORD pipe_mode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;

    HANDLE hp = CreateNamedPipeW(srv->pipe_name, open_mode, pipe_mode,
                                 PIPE_UNLIMITED_INSTANCES, 16384, 16384, 2000,
                                 psd ? &sa : NULL);
    if (hp == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER) {
        pipe_mode &= ~PIPE_REJECT_REMOTE_CLIENTS;
        hp = CreateNamedPipeW(srv->pipe_name, open_mode, pipe_mode,
                              PIPE_UNLIMITED_INSTANCES, 16384, 16384, 2000,
                              psd ? &sa : NULL);
    }
    if (psd) LocalFree(psd);
    if (hp == INVALID_HANDLE_VALUE) return false;

    srv->hPipe = hp;
    srv->ready_now = false;
    ResetEvent(srv->ov.hEvent);
    BOOL ok = ConnectNamedPipe(hp, &srv->ov);
    if (ok) {
        srv->ready_now = true;
        SetEvent(srv->ov.hEvent);
        return true;
    }
    DWORD err = GetLastError();
    if (err == ERROR_PIPE_CONNECTED) {
        srv->ready_now = true;
        SetEvent(srv->ov.hEvent);
        return true;
    }
    if (err == ERROR_IO_PENDING) {
        return true;
    }
    CloseHandle(hp);
    srv->hPipe = INVALID_HANDLE_VALUE;
    return false;
}

LsIpcServer *ls_ipc_listen(const char *sock_path) {
    LsIpcServer *srv = calloc(1, sizeof(*srv));
    if (!srv) return NULL;
    srv->hPipe = INVALID_HANDLE_VALUE;
    normalize_pipe_name(sock_path, srv->pipe_name, 256);
    srv->ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!srv->ov.hEvent || !arm_pipe_instance(srv, true)) {
        if (srv->ov.hEvent) CloseHandle(srv->ov.hEvent);
        free(srv);
        return NULL;
    }
    return srv;
}

void ls_ipc_server_close(LsIpcServer *srv) {
    if (!srv) return;
    if (srv->hPipe != INVALID_HANDLE_VALUE) {
        CancelIo(srv->hPipe);
        CloseHandle(srv->hPipe);
    }
    if (srv->ov.hEvent) CloseHandle(srv->ov.hEvent);
    free(srv);
}

ls_ipc_conn_t ls_ipc_accept(LsIpcServer *srv) {
    if (!srv || srv->hPipe == INVALID_HANDLE_VALUE) return INVALID_HANDLE_VALUE;
    if (!srv->ready_now) {
        DWORD dummy = 0;
        if (!GetOverlappedResult(srv->hPipe, &srv->ov, &dummy, FALSE)) {
            return INVALID_HANDLE_VALUE;
        }
    }
    HANDLE client_h = srv->hPipe;
    srv->hPipe = INVALID_HANDLE_VALUE;
    arm_pipe_instance(srv, false);
    return client_h;
}

void ls_ipc_close(ls_ipc_conn_t c) {
    if (c != INVALID_HANDLE_VALUE) {
        /* Do NOT call DisconnectNamedPipe here: the handle is not reused,
         * and CloseHandle preserves buffered response bytes for the client
         * before signaling ERROR_BROKEN_PIPE without blocking the event loop. */
        CloseHandle(c);
    }
}

ssize_t ls_ipc_read(ls_ipc_conn_t c, void *buf, size_t len) {
    if (c == INVALID_HANDLE_VALUE) return -1;
    OVERLAPPED ov;
    memset(&ov, 0, sizeof(ov));
    ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!ov.hEvent) return -1;

    DWORD got = 0;
    BOOL ok = ReadFile(c, buf, (DWORD)len, &got, &ov);
    if (!ok) {
        DWORD err = GetLastError();
        if (err == ERROR_BROKEN_PIPE || err == ERROR_PIPE_NOT_CONNECTED || err == ERROR_HANDLE_EOF) {
            CloseHandle(ov.hEvent);
            return 0;
        }
        if (err != ERROR_IO_PENDING) {
            CloseHandle(ov.hEvent);
            return -1;
        }
        if (WaitForSingleObject(ov.hEvent, 2500) != WAIT_OBJECT_0) {
            CancelIo(c);
            CloseHandle(ov.hEvent);
            return -1;
        }
        if (!GetOverlappedResult(c, &ov, &got, FALSE)) {
            DWORD gerr = GetLastError();
            CloseHandle(ov.hEvent);
            if (gerr == ERROR_BROKEN_PIPE || gerr == ERROR_PIPE_NOT_CONNECTED || gerr == ERROR_HANDLE_EOF) {
                return 0;
            }
            return -1;
        }
    }
    CloseHandle(ov.hEvent);
    return (ssize_t)got;
}

bool ls_ipc_write_all(ls_ipc_conn_t c, const void *buf, size_t len) {
    if (c == INVALID_HANDLE_VALUE) return false;
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        OVERLAPPED ov;
        memset(&ov, 0, sizeof(ov));
        ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (!ov.hEvent) return false;

        DWORD written = 0;
        BOOL ok = WriteFile(c, p + off, (DWORD)(len - off), &written, &ov);
        if (!ok) {
            if (GetLastError() != ERROR_IO_PENDING ||
                WaitForSingleObject(ov.hEvent, 2500) != WAIT_OBJECT_0 ||
                !GetOverlappedResult(c, &ov, &written, FALSE)) {
                CancelIo(c);
                CloseHandle(ov.hEvent);
                return false;
            }
        }
        CloseHandle(ov.hEvent);
        if (written == 0) return false;
        off += written;
    }
    return true;
}

char *ls_ipc_query(const char *sock_path, const char *cmd) {
    wchar_t pipe_w[256];
    normalize_pipe_name(sock_path, pipe_w, 256);

    HANDLE h = INVALID_HANDLE_VALUE;
    for (int attempt = 0; attempt < 5; attempt++) {
        h = CreateFileW(pipe_w, GENERIC_READ | GENERIC_WRITE, 0, NULL,
                        OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        if (h != INVALID_HANDLE_VALUE) break;
        DWORD err = GetLastError();
        if (err != ERROR_PIPE_BUSY) return NULL;
        if (!WaitNamedPipeW(pipe_w, 500)) return NULL;
    }
    if (h == INVALID_HANDLE_VALUE) return NULL;

    char line[128];
    snprintf(line, sizeof(line), "%s\n", cmd);
    if (!ls_ipc_write_all(h, line, strlen(line))) {
        CloseHandle(h);
        return NULL;
    }

    SBuf sb;
    sbuf_init(&sb, 512);
    char buf[1024];
    bool read_err = false;
    while (sb.len < 256 * 1024) {
        ssize_t r = ls_ipc_read(h, buf, sizeof(buf));
        if (r < 0) {
            read_err = true;
            break;
        }
        if (r == 0) break;
        sbuf_append(&sb, buf, (size_t)r);
    }
    CloseHandle(h);
    if (read_err || sb.oom || sb.len == 0) {
        sbuf_free(&sb);
        return NULL;
    }
    return sb.data;
}

/* ---- Daemon Event Multiplexer (WSAEventSelect + Overlapped Pipe + Stop Event) ---- */

struct LsPoller {
    SOCKET tcp_sock;
    SOCKET udp_sock;
    WSAEVENT tcp_ev;
    WSAEVENT udp_ev;
    LsIpcServer *ipc_srv;
    bool watch_net;
    OVERLAPPED net_ov;
    HANDLE net_hand;
    bool net_armed;
};

static void arm_net_change(LsPoller *p) {
    if (!p->watch_net || !p->net_ov.hEvent) return;
    ResetEvent(p->net_ov.hEvent);
    p->net_hand = NULL;
    DWORD rc = NotifyAddrChange(&p->net_hand, &p->net_ov);
    p->net_armed = (rc == NO_ERROR || rc == ERROR_IO_PENDING);
}

LsPoller *ls_poller_create(ls_sock_t tcp_sock, ls_sock_t udp_sock,
                           LsIpcServer *ipc_srv, bool watch_net) {
    LsPoller *p = calloc(1, sizeof(*p));
    if (!p) return NULL;
    p->tcp_sock = tcp_sock;
    p->udp_sock = udp_sock;
    p->ipc_srv = ipc_srv;
    p->watch_net = watch_net;

    p->tcp_ev = WSACreateEvent();
    p->udp_ev = WSACreateEvent();
    if (p->tcp_ev) WSAEventSelect(tcp_sock, p->tcp_ev, FD_ACCEPT);
    if (p->udp_ev) WSAEventSelect(udp_sock, p->udp_ev, FD_READ);
    if (watch_net) {
        p->net_ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        arm_net_change(p);
    }
    return p;
}

void ls_poller_destroy(LsPoller *p) {
    if (!p) return;
    if (p->net_armed) {
        CancelIPChangeNotify(&p->net_ov);
        p->net_armed = false;
    }
    if (p->net_ov.hEvent) CloseHandle(p->net_ov.hEvent);
    if (p->tcp_ev) WSACloseEvent(p->tcp_ev);
    if (p->udp_ev) WSACloseEvent(p->udp_ev);
    free(p);
}

int ls_poller_wait(LsPoller *p, int timeout_ms, LsPollEvents *out) {
    memset(out, 0, sizeof(*out));
    HANDLE handles[5];
    int idx_tcp = -1, idx_udp = -1, idx_ipc = -1, idx_net = -1, idx_stop = -1;
    DWORD nh = 0;

    if (p->tcp_ev) { idx_tcp = (int)nh; handles[nh++] = p->tcp_ev; }
    if (p->udp_ev) { idx_udp = (int)nh; handles[nh++] = p->udp_ev; }
    if (p->ipc_srv && p->ipc_srv->ov.hEvent) {
        idx_ipc = (int)nh;
        handles[nh++] = p->ipc_srv->ov.hEvent;
    }
    if (p->net_armed && p->net_ov.hEvent) {
        idx_net = (int)nh;
        handles[nh++] = p->net_ov.hEvent;
    }
    if (g_win_stop_event) {
        idx_stop = (int)nh;
        handles[nh++] = g_win_stop_event;
    }

    DWORD w = WaitForMultipleObjects(nh, handles, FALSE,
                                     timeout_ms < 0 ? INFINITE : (DWORD)timeout_ms);
    if (w == WAIT_TIMEOUT) return 0;
    if (w == WAIT_FAILED) return -1;

    int ready = 0;
    if (idx_stop >= 0 && WaitForSingleObject(handles[idx_stop], 0) == WAIT_OBJECT_0) {
        return 0;
    }
    if (idx_tcp >= 0 && WaitForSingleObject(handles[idx_tcp], 0) == WAIT_OBJECT_0) {
        WSANETWORKEVENTS ne;
        if (WSAEnumNetworkEvents(p->tcp_sock, p->tcp_ev, &ne) == 0 && (ne.lNetworkEvents & FD_ACCEPT)) {
            out->tcp_ready = true;
            ready++;
        }
    }
    if (idx_udp >= 0 && WaitForSingleObject(handles[idx_udp], 0) == WAIT_OBJECT_0) {
        WSANETWORKEVENTS ne;
        if (WSAEnumNetworkEvents(p->udp_sock, p->udp_ev, &ne) == 0 && (ne.lNetworkEvents & FD_READ)) {
            out->udp_ready = true;
            ready++;
        }
    }
    if (idx_ipc >= 0 && WaitForSingleObject(handles[idx_ipc], 0) == WAIT_OBJECT_0) {
        out->ipc_ready = true;
        ready++;
    }
    if (idx_net >= 0 && WaitForSingleObject(handles[idx_net], 0) == WAIT_OBJECT_0) {
        out->net_changed = true;
        ready++;
        arm_net_change(p);
    }
    return ready;
}

/* ---- Native Win32 Clipboard (CF_HDROP files, PNG image, CF_UNICODETEXT) ---- */

void ls_clip_data_free(LsClipData *cd) {
    if (!cd) return;
    free(cd->data);
    cd->data = NULL;
    cd->len = 0;
    cd->kind = LS_CLIP_NONE;
}

bool ls_clipboard_read(LsClipData *out) {
    memset(out, 0, sizeof(*out));
    if (!OpenClipboard(NULL)) return false;

    /* 1. Copied files/folders from Windows Explorer (CF_HDROP) */
    if (IsClipboardFormatAvailable(CF_HDROP)) {
        HDROP hDrop = (HDROP)GetClipboardData(CF_HDROP);
        if (hDrop) {
            UINT cnt = DragQueryFileW(hDrop, 0xFFFFFFFF, NULL, 0);
            SBuf paths;
            sbuf_init(&paths, 256);
            for (UINT i = 0; i < cnt; i++) {
                wchar_t wf[MAX_PATH];
                if (DragQueryFileW(hDrop, i, wf, MAX_PATH) > 0) {
                    char u8[1024];
                    if (wide_to_utf8(wf, u8, sizeof(u8))) {
                        if (paths.len > 0) sbuf_append_ch(&paths, '\n');
                        sbuf_append_cstr(&paths, u8);
                    }
                }
            }
            if (!paths.oom && paths.len > 0) {
                CloseClipboard();
                out->kind = LS_CLIP_FILES;
                out->data = paths.data;
                out->len = paths.len;
                return true;
            }
            sbuf_free(&paths);
        }
    }

    /* 2. PNG screenshot/image on clipboard ("PNG" format) */
    UINT cf_png = RegisterClipboardFormatW(L"PNG");
    if (cf_png && IsClipboardFormatAvailable(cf_png)) {
        HANDLE hPng = GetClipboardData(cf_png);
        if (hPng) {
            SIZE_T sz = GlobalSize(hPng);
            const void *ptr = GlobalLock(hPng);
            if (ptr && sz > 8 && sz <= 32 * 1024 * 1024) {
                char *copy = malloc(sz);
                if (copy) {
                    memcpy(copy, ptr, sz);
                    GlobalUnlock(hPng);
                    CloseClipboard();
                    out->kind = LS_CLIP_PNG;
                    out->data = copy;
                    out->len = (size_t)sz;
                    return true;
                }
            }
            if (ptr) GlobalUnlock(hPng);
        }
    }

    /* 3. Unicode text (CF_UNICODETEXT) */
    if (IsClipboardFormatAvailable(CF_UNICODETEXT)) {
        HANDLE hTxt = GetClipboardData(CF_UNICODETEXT);
        if (hTxt) {
            const wchar_t *wptr = (const wchar_t *)GlobalLock(hTxt);
            if (wptr && *wptr) {
                char *u8 = wide_to_utf8_alloc(wptr);
                GlobalUnlock(hTxt);
                CloseClipboard();
                if (u8 && *u8) {
                    out->kind = LS_CLIP_TEXT;
                    out->data = u8;
                    out->len = strlen(u8);
                    return true;
                }
                free(u8);
                return false;
            }
            if (wptr) GlobalUnlock(hTxt);
        }
    }

    CloseClipboard();
    return false;
}

void ls_clipboard_write_text(const char *text, size_t len) {
    if (!text) return;
    char *tmp = malloc(len + 1);
    if (!tmp) return;
    memcpy(tmp, text, len);
    tmp[len] = '\0';

    wchar_t *w = utf8_to_wide_alloc(tmp);
    free(tmp);
    if (!w) return;

    size_t wbytes = (wcslen(w) + 1) * sizeof(wchar_t);
    HGLOBAL hMem = GlobalAlloc(GMEM_MOVEABLE, wbytes);
    if (!hMem) {
        free(w);
        return;
    }
    void *dst = GlobalLock(hMem);
    if (dst) {
        memcpy(dst, w, wbytes);
        GlobalUnlock(hMem);
        if (OpenClipboard(NULL)) {
            EmptyClipboard();
            if (!SetClipboardData(CF_UNICODETEXT, hMem)) {
                GlobalFree(hMem);
            }
            CloseClipboard();
        } else {
            GlobalFree(hMem);
        }
    } else {
        GlobalFree(hMem);
    }
    free(w);
}

/* ---- Non-blocking Win32 Tray Balloon Notification (with Explorer click action) ---- */

#define LS_WM_TRAYICON (WM_APP + 1)

typedef struct {
    wchar_t title[64];
    wchar_t body[256];
    wchar_t open_dir[512];
    wchar_t select_file[512];
    bool clicked;
} WinNotifyTask;

static bool win_is_interactive_desktop(void) {
    char headless[16];
    if (win_getenv_utf8(L"LS_NO_GUI", headless, sizeof(headless))) return false;
    HWINSTA hw = GetProcessWindowStation();
    if (!hw) return false;
    USEROBJECTFLAGS uof;
    memset(&uof, 0, sizeof(uof));
    if (!GetUserObjectInformationW(hw, UOI_FLAGS, &uof, sizeof(uof), NULL)) return false;
    if (!(uof.dwFlags & WSF_VISIBLE)) return false;
    /* Detect Wine headless (no explorer tray window) so tests never block */
    if (!FindWindowW(L"Shell_TrayWnd", NULL)) return false;
    return true;
}

static void win_open_received_location(const WinNotifyTask *t) {
    if (!t) return;
    if (t->select_file[0]) {
        wchar_t params[600];
        _snwprintf(params, 600, L"/select,\"%ls\"", t->select_file);
        params[599] = L'\0';
        ShellExecuteW(NULL, L"open", L"explorer.exe", params, NULL, SW_SHOWNORMAL);
    } else if (t->open_dir[0]) {
        ShellExecuteW(NULL, L"explore", t->open_dir, NULL, NULL, SW_SHOWNORMAL);
    }
}

static LRESULT CALLBACK win_notify_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    if (msg == LS_WM_TRAYICON) {
        if (lp == NIN_BALLOONUSERCLICK) {
            WinNotifyTask *t = (WinNotifyTask *)(LONG_PTR)GetWindowLongPtrW(hwnd, GWLP_USERDATA);
            if (t && !t->clicked) {
                t->clicked = true;
                win_open_received_location(t);
            }
            PostQuitMessage(0);
            return 0;
        }
        if (lp == NIN_BALLOONTIMEOUT || lp == NIN_BALLOONHIDE) {
            PostQuitMessage(0);
            return 0;
        }
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static void win_notify_worker(void *arg) {
    WinNotifyTask *t = (WinNotifyTask *)arg;
    HINSTANCE hInst = GetModuleHandleW(NULL);
    static const wchar_t *kCls = L"LocalSendLiteNotifyWnd";
    WNDCLASSEXW wc;
    memset(&wc, 0, sizeof(wc));
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = win_notify_wndproc;
    wc.hInstance = hInst;
    wc.lpszClassName = kCls;
    RegisterClassExW(&wc);

    HWND hwnd = CreateWindowExW(0, kCls, L"LocalSendLiteNotify", 0,
                                0, 0, 0, 0, HWND_MESSAGE, NULL, hInst, NULL);
    if (hwnd) {
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, (LONG_PTR)t);
        NOTIFYICONDATAW nid;
        memset(&nid, 0, sizeof(nid));
        nid.cbSize = sizeof(nid);
        nid.hWnd = hwnd;
        nid.uID = (UINT)(GetCurrentThreadId() & 0xFFFFu);
        nid.uFlags = NIF_ICON | NIF_TIP | NIF_INFO | NIF_MESSAGE;
        nid.uCallbackMessage = LS_WM_TRAYICON;
        nid.hIcon = LoadIconW(NULL, (LPCWSTR)IDI_INFORMATION);
        wcsncpy(nid.szTip, L"LocalSend Lite", 63);
        wcsncpy(nid.szInfoTitle, t->title, 63);
        wcsncpy(nid.szInfo, t->body, 255);
        nid.dwInfoFlags = NIIF_INFO;
        if (Shell_NotifyIconW(NIM_ADD, &nid)) {
            ULONGLONG deadline = GetTickCount64() + 5500ULL;
            while (true) {
                ULONGLONG now = GetTickCount64();
                if (now >= deadline) break;
                DWORD wait_ms = (DWORD)(deadline - now);
                DWORD rc = MsgWaitForMultipleObjects(0, NULL, FALSE, wait_ms, QS_ALLINPUT);
                if (rc == WAIT_TIMEOUT) break;
                MSG m;
                bool quit = false;
                while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
                    if (m.message == WM_QUIT) {
                        quit = true;
                        break;
                    }
                    TranslateMessage(&m);
                    DispatchMessageW(&m);
                }
                if (quit) break;
            }
            Shell_NotifyIconW(NIM_DELETE, &nid);
        }
        DestroyWindow(hwnd);
    }
    free(t);
}

static void win_notify_spawn(const char *summary, const char *body,
                             const char *dest_dir, const char *saved_file) {
    if (!win_is_interactive_desktop()) return;
    WinNotifyTask *t = calloc(1, sizeof(*t));
    if (!t) return;
    utf8_to_wide((summary && *summary) ? summary : "LocalSend", t->title, 64);
    utf8_to_wide((body && *body) ? body : "", t->body, 256);
    if (dest_dir && *dest_dir) {
        utf8_to_wide(dest_dir, t->open_dir, 512);
        for (wchar_t *p = t->open_dir; *p; p++) {
            if (*p == L'/') *p = L'\\';
        }
    }
    if (saved_file && *saved_file) {
        utf8_to_wide(saved_file, t->select_file, 512);
        for (wchar_t *p = t->select_file; *p; p++) {
            if (*p == L'/') *p = L'\\';
        }
    }
    if (!ls_thread_spawn_detached(win_notify_worker, t)) free(t);
}

void ls_notify_simple(const char *app_name, const char *icon,
                      const char *summary, const char *body) {
    (void)app_name;
    (void)icon;
    win_notify_spawn(summary, body, NULL, NULL);
}

uint32_t ls_notify_status(uint32_t replace_id, const char *icon,
                          const char *summary, const char *body, bool wait_id) {
    (void)wait_id;
    ls_notify_simple("LocalSend", icon, summary, body);
    return replace_id + 1;
}

void ls_notify_received(const char *summary, const char *body,
                        const char *dest_dir, const char *saved_file) {
    win_notify_spawn(summary, body, dest_dir, saved_file);
}

#endif /* _WIN32 */
