#!/bin/bash
set -eu
unit="$1/usr/lib/systemd/user/localsend-lite.service"
install -Dm644 packaging/systemd/localsend-lite.service "$unit"
sed -i 's|^ExecStart=.*|ExecStart=/usr/bin/send daemon|' "$unit"
