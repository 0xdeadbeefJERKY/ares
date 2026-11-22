#!/usr/bin/env bash
# Insert an ACCEPT rule for the ares SNAT source (192.0.2.250) at the top of
# the FORWARD chain on both Ludus range routers, persist it, and add a boot
# unit. Ludus's LUDUS_DEFAULTS chain rejects everything inbound on the
# external interface except 192.0.2.254 (ARES-INTEGRATION.md path fix).
set -euo pipefail
read -r -d '' REMOTE <<'REMOTE' || true
iptables -C FORWARD -s 192.0.2.250/32 -j ACCEPT 2>/dev/null || \
  iptables -I FORWARD 1 -s 192.0.2.250/32 -m comment --comment "ares attacker SNAT (thewillow)" -j ACCEPT
mkdir -p /etc/iptables
iptables-save > /etc/iptables/rules.v4
cat > /etc/systemd/system/ares-allow.service <<'UNIT'
[Unit]
Description=Allow ares SNAT source 192.0.2.250 (ARES-INTEGRATION.md path)
After=network-pre.target
[Service]
Type=oneshot
ExecStart=/bin/sh -c '/sbin/iptables -C FORWARD -s 192.0.2.250/32 -j ACCEPT || /sbin/iptables -I FORWARD 1 -s 192.0.2.250/32 -j ACCEPT'
RemainAfterExit=yes
[Install]
WantedBy=multi-user.target
UNIT
systemctl enable ares-allow.service >/dev/null 2>&1 || true
echo "FORWARD chain now:"
iptables -S FORWARD | head -3
REMOTE
B64="$(printf '%s' "$REMOTE" | base64 -w0)"
for VM in 103 109; do
  echo "--- VMID $VM ---"
  ssh ludus "qm guest exec $VM -- bash -c 'echo $B64 | base64 -d | bash'" 2>&1 | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("out-data","(no output)")); print("exitcode:", d.get("exitcode"))'
done
