#!/usr/bin/env bash
# certbot deploy hook: copy the renewed cert and key for the Server and restart it.
# The Server reads the Operator cert only at startup; Agents reconnect with backoff.
set -euo pipefail

install -o valencermm -g valencermm -m 0600 "$RENEWED_LINEAGE/fullchain.pem" /etc/valencermm/operator.crt
install -o valencermm -g valencermm -m 0600 "$RENEWED_LINEAGE/privkey.pem" /etc/valencermm/operator.key
systemctl restart valencermm-server
