#include "localsend.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv) {
    ls_platform_init(&argc, &argv);

    int rc = 0;
    if (argc >= 2 && strcmp(argv[1], "daemon") == 0) {
        DaemonOpts opts;
        memset(&opts, 0, sizeof(opts));
        opts.port = LS_DEFAULT_PORT;
        ls_default_downloads_dir(opts.dest_dir, sizeof(opts.dest_dir));
        ls_default_sock_path(opts.sock_path, sizeof(opts.sock_path));
        ls_default_alias(opts.alias, sizeof(opts.alias));

        int bg_flag_idx = -1;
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
                ls_eprintf(LS_TR("send daemon: неизвестный флаг %s\n",
                                 "send daemon: unknown flag %s\n"),
                           argv[i]);
                ls_platform_cleanup();
                return 2;
            }
        }

        if (bg_flag_idx > 0) {
            int64_t pid = 0;
            if (!ls_spawn_background_daemon(argc, argv, bg_flag_idx, &pid)) {
                ls_eprintf("%s\n", LS_TR("send daemon: не удалось запустить фоновый процесс",
                                         "send daemon: failed to spawn background process"));
                ls_platform_cleanup();
                return 1;
            }
            ls_printf(LS_TR("Фоновый приёмник localsend-lite запущен (PID %lld).\n",
                            "localsend-lite background daemon started (PID %lld).\n"),
                      (long long)pid);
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
