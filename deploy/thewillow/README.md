# Ares on thewillow — local deployment

Dreadnode [Ares](https://github.com/dreadnode/ares) installed alongside the two
DreadGOAD ranges (GOAD `10.1.10.0/24`, variant `10.2.10.0/24`, both inside the
Ludus VM at `192.168.122.10`), configured to the contract in
`~/src/range-stack/labels/ARES-INTEGRATION.md`.

## Install

```bash
sudo ~/src/ares/deploy/thewillow/ares-setup.sh
```

Idempotent. Ends with a range-reachability check (`10.1.10.10:445`, `10.2.10.37:445`).

The binary must be the **no-blue** build (contract: no blue-team code shipped):

```bash
cd ~/src/ares && cargo build --release --no-default-features
```

(Upstream's red paths reference one blue-only constant unguarded; this tree
carries a small `orchestrator::blue_compat` shim on branch `thewillow/no-blue`
so `--no-default-features` builds clean. All 4382 tests pass in both profiles.)

Prereq: the Ludus-side SNAT (already applied — see below).

## What runs where

| Piece | Location | Owner | Notes |
|---|---|---|---|
| `ares` binary | `/opt/ares/bin/ares` | root | prebuilt release, ares 0.2.0 |
| config | `/opt/ares/etc/ares.yaml` | root 0644 | all 8 roles → GLM-5.3-Flash |
| env (secrets) | `/opt/ares/etc/ares.env` | root:ares 0640 | Redis pw + NATS token |
| attack tooling | `/opt/ares/tools{,-pywhisker,-tk}`, `/opt/ares/{Responder,krbrelayx,targetedKerberoast}` | root | venvs on a self-contained CPython 3.13 (`/opt/ares/python`, via uv — the box's python 3.14 is too new); netexec+impacket from git, `impacket-X` aliases generated from impacket's RECORD; `tools/bin` is on ares' PATH |
| wordlists | `/usr/share/wordlists/{rockyou.txt,seclists}` | root | canonical paths the cracker expects |
| **data** (Redis, NATS JS, reports, logs, loot) | `/var/lib/ares` | **ares, 0700** | never readable by `detect` |
| Redis | `127.0.0.1:6391` (password) | ares | dedicated instance, Ares state |
| NATS | `127.0.0.1:4222` (token) | ares | JetStream broker |
| dispatcher | `ares-dispatch.service` | ares | BLPOP `ares:operations`, runs orchestrators serialized |
| window agent | `ares-window-agent.timer` (10 min) | ares | the rangelabels gate |

LLM: `http://100.75.244.57:8888/v1` (spark-f589 on the Tailnet), model
`GLM-5.3-Flash-EXL3`, wired through Ares' `ollama/` OpenAI-compatible provider
(`OLLAMA_BASE_URL`). No API key needed. Verified working incl. tool-calls.

## Network path (attacker traffic)

```
willow (src 192.168.122.1)
  → route 10.1/16 + 10.2/16 via 192.168.122.10        [ares-range-routes.service]
  → Ludus VM SNAT → src 192.0.2.250, vmbr1000         [ares-attack-net.service on ludus]
  → range routers (192.0.2.101 GOAD / .102 variant)   [router-allow-192.0.2.250.sh]
  → range hosts
```

* `192.0.2.250` is a secondary IP on the Ludus VM so it answers ARP for the
  SNAT source; the routers reply via their default gw (`192.0.2.254`) and the
  Ludus VM de-SNATs back to the willow.
* **The range routers reject everything inbound on the external interface
  except `192.0.2.254`** (Ludus's `LUDUS_DEFAULTS` chain). The script
  `router-allow-192.0.2.250.sh` inserts an ACCEPT for `.250` at the top of
  FORWARD on both routers (VMIDs 103/109 via `qm guest exec`), persists it to
  `/etc/iptables/rules.v4`, and installs an `ares-allow.service` boot unit —
  it has been applied; **a Ludus range redeploy flushes the FORWARD chain, so
  re-run it** (same as the contract's bginfo-off.ps1 note).
* The willow's routes define the attacker's entire reachable scope
  (10.1/16 + 10.2/16 only) — the contract's network rule is enforced by routing.
* `192.0.2.254` (Ludus) stays out of attack traffic, so the telemetry
  provenance tag for it never collides with attacks. The fixed attacker IP
  `192.0.2.250` is a documented evaluation limitation (contract §5).

## Operations

* **Automatic (intended path):** `rangelabels` plans sparse windows; the window
  agent (10-min timer) submits one op per due window — only when the dispatcher
  is idle and ≥20 min remain — and stops the op before the window ends. It is
  inert without the rangelabels gate — and the gate is live: **12 windows
  were planned on 2026-11-23** (30-day horizon; first opens 2026-11-27
  14:43 UTC on the variant). `rangelabels due` drives every submission.
* **Manual (inside a window only):**
  ```bash
  aresctl ops submit thewillow-goad sevenkingdoms.local \
    --ips 10.1.10.10,10.1.10.11,10.1.10.12,10.1.10.22,10.1.10.23,10.1.10.31,10.1.10.32 \
    --pin-active --model ollama/GLM-5.3-Flash-EXL3
  aresctl ops status --latest
  aresctl ops loot --latest --watch 10
  ```
  The variant is targeted by IP only (`10.2.10.37,.141,.88,.203,.64,.117,.172`)
  — Ares discovers its names; no mapping ever leaves the operator side.
* After each window each range is reverted to **its own baseline**, then
  powered on (`lu <range> power on -n all`; a `--noRAM` revert leaves every
  VM off, so never skip the power-on). All 11 VMs of the range are covered:
  **GOAD → `clean-baseline-20261203`**, **variant → `clean-baseline-20261205`**.
  Never `clean-baseline-20261203` on the **variant** (it was taken after
  window 2 with no revert in between, so it carries window 2's leftovers),
  never `post-ops-20261205` on either range (post-window evidence only), and
  never `20261201` (the six VMs added that day have no snapshot of that
  name), `20261125` (predates the persona realism changes), `20261123`
  (predates in-range time sync, so hosts boot +5h/+8h) or `20261120`
  (predates the router ACCEPT rule and telemetry v2)
  (operator, per contract §5).

## After each window

1. **Confirm the op stopped.** `tail /var/lib/ares/logs/window-agent.log`
   (the agent stops ops from T−15 min) and
   `tail /var/lib/ares/logs/dispatch.log` (`Operation finished … (rc=0)`).
   `Operation … is not running` at the stop means the op had already
   self-finalized at its budget — it ended before the window closed either
   way. The op id is in `/var/lib/ares/agent/state.json` under the window
   number.
2. **Generate the label JSON** for the operator — they review it, then record
   it with `--record`; nothing is recorded on this side:
   ```bash
   sudo sh -c '. /opt/ares/etc/ares.env
     export REDISCLI_AUTH="${ARES_REDIS_URL#redis://:}"; REDISCLI_AUTH="${REDISCLI_AUTH%%@*}"
     redis-cli --no-auth-warning --raw -p 6391 LRANGE "ares:op:<op-id>:timeline" 0 -1 > /tmp/opencode/<op-id>-timeline.jsonl'
   sudo python3 ~/src/range-stack/labels/ares_convert.py \
     /var/lib/ares/logs/orchestrator-<op-id>.log --window-id <n> \
     --timeline /tmp/opencode/<op-id>-timeline.jsonl > /tmp/opencode/labels-w<n>.jsonl
   ```
3. **Revert to the per-range baseline** (see Operations above) and
   `lu <range> power on -n all`.
4. **≈15 minutes later, confirm the hosts ship to Elastic with current
   timestamps:**
   ```bash
   K=$(sudo cat /var/lib/rangelabels/elastic.apikey)
   curl -sk -H "Authorization: ApiKey $K" -H "Content-Type: application/json" \
     https://127.0.0.1:9200/_query \
     -d '{"query":"FROM filebeat-* | WHERE @timestamp > NOW() - 15 minutes | STATS n = COUNT(*)"}'
   ```
   Both ranges should be reporting (9/9 Windows hosts each).

## Contract compliance map

| Rule | How it's met |
|---|---|
| dedicated ares user, no sudo/docker, 0700 home | `ares-setup.sh` §user; only group = its own |
| Ares Redis/PG/reports/loot/log private | all under `/var/lib/ares` (0700); Redis on 6391 behind a password; no Elastic anywhere |
| no blue team | `grafana.enabled: false`, no Loki/Grafana env, no blue agents deployed |
| attacks only in rangelabels windows | `ares-window-agent` (gate) + serialized dispatcher; agent inert without the gate |
| ares may run only `rangelabels due`/`record` | `sudoers.ares-rangelabels` (exact argv match) |
| variant privacy | IP-only targeting; no variant names/mapping in any ares config |
| GPU timing leak | none — GLM-5.3 is remote; thewillow GPUs untouched |

## Troubleshooting

```bash
systemctl status ares-redis ares-nats ares-dispatch ares-window-agent.timer
sudo tail -f /var/lib/ares/logs/dispatch.log /var/lib/ares/logs/window-agent.log
aresctl config show --models
# reachability from the willow (routes + SNAT):
nc -z 10.1.10.10 445 && nc -z 10.2.10.37 445
# on the Ludus VM: ip addr show vmbr1000 (192.0.2.250), iptables -t nat -S POSTROUTING
```

**Redis/NATS `AuthenticationFailed` on submit:** the running services hold the
credentials from their last start; if `ares.env` was regenerated since
(older installer runs rotated secrets on every run — fixed), restart the
trio so everything loads the current file:

```bash
systemctl restart ares-redis ares-nats ares-dispatch
```

**`nats: authorization violation` in the orchestrator log:** fixed in code
(`27fdd34`) — async-nats ignores credentials embedded in the URL, so the
token is now applied via `ConnectOptions`. If you see it again, the binary
on the box predates the fix; redeploy `target/release/ares`.

**Tuning — stale-task reaper vs GLM latency:** op 1 (2026-11-23) had 111 of
126 agent-loop tasks reaped mid-flight at ~330s: the orchestrator's
`ARES_STALE_TASK_TIMEOUT_SECS` (default 300s) is shorter than a typical
GLM loop (several multi-minute LLM calls on ~150k-token contexts). Set
`ARES_STALE_TASK_TIMEOUT_SECS=900` in `ares.env` (2026-11-24) and restart
`ares-dispatch`. Symptom if it regresses: `Removing stale task` warnings
at uniform ages ≈ the cap in `orchestrator-op-*.log`. Note the yaml
`timeouts.task_timeout` is unused by the orchestrator; the real knobs are
this env var (per-task stale cap) and `timeouts.operation_timeout` (whole-op
budget — op 1 ended at its 3600s cap, not at the window's T−5min).
