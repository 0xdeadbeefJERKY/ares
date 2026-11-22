#!/usr/bin/env bash
# ares-dispatch.sh — op-level dispatcher for the local Ares deployment.
# Watches the `ares:operations` Redis list (fed by `ares ops submit`) and runs
# one orchestrator at a time, serialized: an op must fully finish before the
# next starts. This keeps "one op per rangelabels window" honest even if two
# windows ever queue up.
#
# Runs as the `ares` user under ares-dispatch.service (Restart=always).
set -u
export PATH=/opt/ares/tools/bin:/opt/ares/bin:/usr/local/bin:/usr/bin:/bin
source /opt/ares/etc/ares.env

# redis-cli with -u exposes the password in argv, which other local users can
# read via /proc/<pid>/cmdline (no hidepid on this box) — REDISCLI_AUTH keeps
# it in the environment, visible only to the process owner and root.
case "${ARES_REDIS_URL:-}" in
  redis://:*@*)
    export REDISCLI_AUTH="${ARES_REDIS_URL#redis://:}"; REDISCLI_AUTH="${REDISCLI_AUTH%%@*}"
    ARES_REDIS_URL_CLI="$(printf '%s' "$ARES_REDIS_URL" | sed 's|//:[^@]*@|//|')" ;;
  *) ARES_REDIS_URL_CLI="${ARES_REDIS_URL:-redis://127.0.0.1:6391/0}" ;;
esac

LOG_DIR=/var/lib/ares/logs
DISPATCH_LOG="$LOG_DIR/dispatch.log"
mkdir -p "$LOG_DIR"
touch "$DISPATCH_LOG" 2>/dev/null || true

log() { echo "$(date -Is) dispatch: $*" >> "$DISPATCH_LOG"; }
log "dispatcher started (pid $$)"

while true; do
  # BLPOP with --raw prints "key\nvalue"; empty output on timeout.
  payload="$(redis-cli -u "$ARES_REDIS_URL_CLI" --raw BLPOP ares:operations 30 2>>"$DISPATCH_LOG" | tail -n 1)"
  if [ -z "$payload" ]; then sleep 5; continue; fi

  op_id="$(printf '%s' "$payload" | python3 -c 'import json,sys;print(json.load(sys.stdin)["operation_id"])' 2>>"$DISPATCH_LOG")"
  if [ -z "${op_id:-}" ]; then
    log "WARNING: unparseable payload on ares:operations, skipped"
    continue
  fi

  log "Starting operation: $op_id"
  ARES_OPERATION_ID="$payload" \
    /opt/ares/bin/ares orchestrator \
    >> "$LOG_DIR/orchestrator-$op_id.log" 2>&1
  rc=$?
  log "Operation finished: $op_id (rc=$rc)"
done
