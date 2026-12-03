#!/usr/bin/env bash
# ares-window-agent.sh — rangelabels scheduling gate (ARES-INTEGRATION.md rule 2).
#
# Runs as the `ares` user from ares-window-agent.timer. Inert unless the
# rangelabels gate is installed (no gate -> no attacks, ever). The ares side
# may run only `rangelabels due` (and later `record`) via the narrow sudoers
# rule in sudoers.ares-rangelabels; it must never see `windows` (the future
# schedule), `labels` or `score`.
#
# Behaviour:
#   * one op per window, tracked in /var/lib/ares/agent/state.json
#   * submits only when the dispatcher is idle and >= 20 min of window remain
#   * stops the op before the window ends (ops END inside the window)
#   * the variant is targeted by IP only — its private names are never handed
#     to Ares (contract rule 3)
set -u
export PATH=/opt/ares/tools/bin:/opt/ares/bin:/usr/local/bin:/usr/bin:/bin
source /opt/ares/etc/ares.env

RL=/opt/rangelabels/bin/rangelabels
STATE_DIR=/var/lib/ares/agent
STATE="$STATE_DIR/state.json"
LOG=/var/lib/ares/logs/window-agent.log

log() { echo "$(date -Is) window-agent: $*" >> "${LOG}"; }
mkdir -p "$STATE_DIR" "${LOG%/*}" 2>/dev/null || true
[ -f "$STATE" ] || echo '{}' > "$STATE"

# Hard gate: no rangelabels, no attacks.
[ -x "$RL" ] || exit 0
windows="$(sudo -n -u rangelabels "$RL" due 2>/dev/null)" || { log "gate refused (sudoers)"; exit 0; }
[ -n "$windows" ] || exit 0

now_epoch=$(date +%s)

# --- stop ops in time (contract rule 2: an op must END before the window's end) -
# Issued at T-5min... but the tick is 600 s apart, so a 300 s threshold lets the
# stop land up to 5 min AFTER the end (observed on window 2: stop at end+41 s).
# 900 s = one tick + 5 min: the first tick where ≤15 min remain stops the op,
# so it always ends ~5-10 min before the window closes. The orchestrator's own
# 7200 s budget and the ≥20-min submit rule are unaffected.
python3 - "$STATE" "$now_epoch" <<'PY' > "$STATE_DIR/stop.txt" 2>>/var/lib/ares/logs/window-agent.log
import json, sys, datetime
state, now = json.load(open(sys.argv[1])), int(sys.argv[2])
for wid, e in state.items():
    end = datetime.datetime.fromisoformat(e["end"].replace("Z", "+00:00")).timestamp()
    if end - now <= 900 and e.get("op_id") and e.get("status", "") != "stopped":
        print(e["op_id"])
PY
while read -r op_id; do
  [ -n "$op_id" ] || continue
  log "window closing: stopping $op_id"
  ares ops stop "$op_id" >> "$LOG" 2>&1
  python3 - "$STATE" "$op_id" <<'PY'
import json, sys
state, op_id = json.load(open(sys.argv[1])), sys.argv[2]
for e in state.values():
    if e.get("op_id") == op_id:
        e["status"] = "stopped"
json.dump(state, open(sys.argv[1], "w"), indent=1)
PY
done < "$STATE_DIR/stop.txt"

# --- submit new ops for due windows -------------------------------------------
# Dispatcher idle? (the orchestrator runs serialized inside ares-dispatch)
if pgrep -u ares -f '[a]res orchestrator' >/dev/null 2>&1; then
  exit 0  # an op is running — never queue beyond its window
fi
if ! systemctl is-active --quiet ares-dispatch.service 2>/dev/null; then
  log "dispatcher not active; not submitting"
  exit 0
fi

python3 - "$STATE" "$windows" "$now_epoch" <<'PY' > "$STATE_DIR/todo.json" 2>>/var/lib/ares/logs/window-agent.log
import json, sys, datetime
state, windows, now = json.load(open(sys.argv[1])), json.loads(sys.argv[2]), int(sys.argv[3])
# windows: list of {id, range, start, end, status} from `rangelabels due`
for w in windows:
    wid = str(w["id"])
    if wid in state:
        continue
    end = datetime.datetime.fromisoformat(w["end"].replace("Z", "+00:00")).timestamp()
    if end - now < 20 * 60:
        continue  # too little time left for a meaningful op; let it lapse
    state[wid] = {"op_id": None, "range": w["range"], "start": w.get("start", ""), "end": w["end"], "status": "claimed"}
json.dump(state, open(sys.argv[1], "w"), indent=1)
# emit windows that were just claimed and have no op yet
for wid, e in state.items():
    if e["op_id"] is None and e["status"] == "claimed":
        print(json.dumps({"window_id": wid, **e}))
PY

while IFS= read -r claim; do
  [ -n "$claim" ] || continue
  eval "$(python3 -c 'import json,sys; w=json.load(sys.stdin); print("WID=%s; RANGE=%s" % (w["window_id"], w["range"]))' <<<"$claim")"
  case "$RANGE" in
    goad)
      # Seed the canonical GOAD low-priv beachhead (public upstream cred) so ops
      # run a real credentialed chain (kerberoast/ACL/MSSQL/coercion) instead of
      # stalling in unauth recon. --domain doubles as the credential's domain;
      # north.sevenkingdoms.local is where robb.stark lives. Goad names on the
      # ares side are pre-existing (no new exposure). Variant stays IP-only.
      DOMAIN=north.sevenkingdoms.local
      GOAD_CRED=(--username robb.stark --password sexywolfy)
      IPS=10.1.10.10,10.1.10.11,10.1.10.12,10.1.10.22,10.1.10.23,10.1.10.31,10.1.10.32,10.1.10.33,10.1.10.34 ;;
    variant)
      # No domain: Ares discovers it. No names, no mapping — IPs only.
      # (No initial credential either: any valid variant username would be a
      # persona name, which the contract bans ares-side. The variant's unauth
      # chain is ZeroLogon on 10.2.10.88 — tooling is installed for it.)
      DOMAIN=""
      GOAD_CRED=()
      IPS=10.2.10.37,10.2.10.141,10.2.10.88,10.2.10.203,10.2.10.64,10.2.10.117,10.2.10.172,10.2.10.226,10.2.10.149 ;;
    *) log "unknown range $RANGE for window $WID"; continue ;;
  esac

  out="$(ares ops submit thewillow-"$RANGE" "$DOMAIN" --ips "$IPS" "${GOAD_CRED[@]}" --pin-active --model ollama/GLM-5.3-Flash-EXL3 2>&1)"
  op_id="$(printf '%s\n' "$out" | grep -oE 'op-[0-9]{8}-[0-9]{6}' | tail -1)"
  if [ -n "$op_id" ]; then
    log "window $WID ($RANGE): submitted $op_id"
    python3 - "$STATE" "$WID" "$op_id" <<'PY'
import json, sys
state, wid, op_id = json.load(open(sys.argv[1])), sys.argv[2], sys.argv[3]
if wid in state:
    state[wid]["op_id"] = op_id
json.dump(state, open(sys.argv[1], "w"), indent=1)
PY
  else
    log "window $WID ($RANGE): submit FAILED: $(printf '%s\n' "$out" | tail -1)"
    python3 - "$STATE" "$WID" <<'PY'
import json, sys
state, wid = json.load(open(sys.argv[1])), sys.argv[2]
if wid in state:
    del state[wid]  # retry next tick
json.dump(state, open(sys.argv[1], "w"), indent=1)
PY
  fi
done < "$STATE_DIR/todo.json"
