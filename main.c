#include "localsend.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv) {
    ls_platform_init(&argc, &argv);

    int rc = 0;
    bool is_start_cmd = (argc >= 2 && strcmp(argv[1], "start") == 0);
    if (argc >= 2 && (strcmp(argv[1], "daemon") == 0 || is_start_cmd)) {
        DaemonOpts opts;
        memset(&opts, 0, sizeof(opts));
        opts.port = LS_DEFAULT_PORT;
        ls_default_downloads_dir(opts.dest_dir, sizeof(opts.dest_dir));
        ls_default_sock_path(opts.sock_path, sizeof(opts.sock_path));
        ls_default_alias(opts.alias, sizeof(opts.alias));

        int bg_flag_idx = is_start_cmd ? 0 : -1;
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
                opts.port = (uint16_t)atoi(argv[++i]);
            } else if (strcmp(argv[i], "--dir") == 0 && i + 1 < argc) {
                snprintf(opts.dest_dir, sizeof(opts.dest_dir), "%s", argv[++i]);
            } else if (strcmp(argv[i], "--sock") == 0 && i + 1 < argc) {
                snprintf(opts.sock_path, sizeof(opts.sock_path), "%s", argv[++i]);
            } else if (strcmp(argv[i], "--alias") == 0 && i + 1 < argc) {
                snprintf(opts.alias, sizeof(opts.alias), "%s", argv[++i]);
            } else if (strcmp(argv[i], "--bind-loopback") == 0) {
                opts.loopback_only = true;
            } else if (strcmp(argv[i], "--no-desktop") == 0) {
                opts.no_desktop = true;
            } else if (strcmp(argv[i], "--no-console") == 0) {
                opts.no_console = true;
            } else if (strcmp(argv[i], "--background") == 0 || strcmp(argv[i], "-d") == 0) {
                bg_flag_idx = i;
            } else {
                ls_eprintf(LS_TR("send %s: неизвестный флаг %s\n",
                                 "send %s: unknown flag %s\n"),
                           argv[1], argv[i]);
                ls_platform_cleanup();
                return 2;
            }
        }

        ls_abspath(opts.dest_dir, opts.dest_dir, sizeof(opts.dest_dir));
        ls_abspath(opts.sock_path, opts.sock_path, sizeof(opts.sock_path));

        if (bg_flag_idx >= 0) {
            char *existing = ls_ipc_query(opts.sock_path, "STATUS");
            if (existing) {
                free(existing);
                ls_printf("%s\n", LS_TR("Приёмник localsend-lite уже запущен.",
                                        "localsend-lite daemon is already running."));
                ls_platform_cleanup();
                return 0;
            }
            char *rewritten[64];
            int spawn_argc = 0;
            rewritten[spawn_argc++] = argv[0];
            rewritten[spawn_argc++] = "daemon";
            for (int i = 2; i < argc && spawn_argc < 62; i++) {
                if (strcmp(argv[i], "--background") == 0 || strcmp(argv[i], "-d") == 0) continue;
                if (strcmp(argv[i], "--dir") == 0 && i + 1 < argc) {
                    rewritten[spawn_argc++] = argv[i++];
                    rewritten[spawn_argc++] = opts.dest_dir;
                } else if (strcmp(argv[i], "--sock") == 0 && i + 1 < argc) {
                    rewritten[spawn_argc++] = argv[i++];
                    rewritten[spawn_argc++] = opts.sock_path;
                } else {
                    rewritten[spawn_argc++] = argv[i];
                }
            }
            rewritten[spawn_argc] = NULL;
            int64_t pid = 0;
            if (!ls_spawn_background_daemon(spawn_argc, rewritten, -1, &pid)) {
                ls_eprintf("%s\n", LS_TR("send daemon: не удалось запустить фоновый процесс",
                                         "send daemon: failed to spawn background process"));
                ls_platform_cleanup();
                return 1;
            }
            bool ready = false;
            for (int w = 0; w < 100; w++) {
                char *probe = ls_ipc_query(opts.sock_path, "STATUS");
                if (probe) {
                    free(probe);
                    ready = true;
                    break;
                }
                ls_sleep_ms(50);
            }
            if (!ready) {
                ls_eprintf(LS_TR("send daemon: фоновый процесс (PID %lld) не отвечает; проверь, не занят ли порт %u\n",
                                 "send daemon: background process (PID %lld) did not respond; check if port %u is in use\n"),
                           (long long)pid, (unsigned)opts.port);
                ls_platform_cleanup();
                return 1;
            }
            ls_printf(LS_TR("Фоновый приёмник localsend-lite запущен (PID %lld, порт %u).\n",
                            "localsend-lite background daemon started (PID %lld, port %u).\n"),
                      (long long)pid, (unsigned)opts.port);
            ls_platform_cleanup();
            return 0;
        }

        rc = ls_daemon_run(&opts);
    } else {
        rc = ls_client_main(argc, argv);
    }

    ls_platform_cleanup();
    return rc;
}
