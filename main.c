#include "localsend.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "daemon") == 0) {
        DaemonOpts opts;
        memset(&opts, 0, sizeof(opts));
        opts.port = LS_DEFAULT_PORT;
        ls_default_downloads_dir(opts.dest_dir, sizeof(opts.dest_dir));
        ls_default_sock_path(opts.sock_path, sizeof(opts.sock_path));
        ls_default_alias(opts.alias, sizeof(opts.alias));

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
            } else {
                fprintf(stderr, "send daemon: unknown flag %s\n", argv[i]);
                return 2;
            }
        }
        return ls_daemon_run(&opts);
    }

    return ls_client_main(argc, argv);
}
