#!/usr/bin/env bash
# ares-setup.sh — install & configure Ares (dreadnode/ares) on thewillow.
#
# Run with sudo:  sudo ./ares-setup.sh
#
# Idempotent. Per ~/src/range-stack/labels/ARES-INTEGRATION.md:
#   * dedicated `ares` system user, no sudo, no docker/libvirt groups, home 0700
#   * Ares Redis + NATS + reports + logs + loot stay under /var/lib/ares
#   * NO blue-team side (no Loki/Grafana/blue agents)
#   * narrow sudoers rule: ares may run only `rangelabels due` / `record`
#   * network scope: only 10.1.0.0/16 (GOAD) and 10.2.0.0/16 (variant)
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run with sudo" >&2; exit 1; }

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"        # deploy/thewillow
ARES_REPO="$(dirname "$(dirname "$SRC")")"                # ~/src/ares
BIN_SRC="$ARES_REPO/target/release/ares"
[ -x "$BIN_SRC" ] || { echo "ares binary missing: $BIN_SRC (build first)" >&2; exit 1; }

NATS_VERSION="${NATS_VERSION:-v2.10.24}"
ROCKYOU_URL="https://github.com/brannondorsey/naive-hashcat/releases/download/data/rockyou.txt"

echo "==> ares system user"
id ares >/dev/null 2>&1 || useradd --system --user-group --create-home \
  --home-dir /var/lib/ares --shell /bin/bash ares
# the ares user must never inherit privileged groups
for g in sudo adm docker lxd libvirt kvm systemd-journal; do
  gpasswd -d ares "$g" >/dev/null 2>&1 || true
done
install -d -m 0700 -o ares -g ares /var/lib/ares
for d in redis nats logs reports agent loot; do
  install -d -m 0700 -o ares -g ares "/var/lib/ares/$d"
done

echo "==> apt packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq \
  build-essential git curl ca-certificates \
  redis-server nmap masscan hashcat john \
  smbclient samba-common-bin \
  ruby-full ruby-dev \
  python3 python3-venv python3-pip python3-dev \
  >/dev/null
apt-get install -y -qq dnsutils  >/dev/null 2>&1 || apt-get install -y -qq bind9-dnsutils >/dev/null
apt-get install -y -qq freerdp2-x11 >/dev/null 2>&1 || apt-get install -y -qq freerdp3-x11 >/dev/null 2>&1 || true

echo "==> /opt/ares layout"
install -d -m 0755 -o root -g root /opt/ares /opt/ares/bin /opt/ares/etc
install -m 0755 -o root -g root "$BIN_SRC" /opt/ares/bin/ares

echo "==> nats-server $NATS_VERSION"
if [ ! -x /opt/ares/bin/nats-server ]; then
  tmp=$(mktemp -d)
  curl -sSfL "https://github.com/nats-io/nats-server/releases/download/$NATS_VERSION/nats-server-$NATS_VERSION-linux-amd64.tar.gz" \
    | tar xz -C "$tmp"
  install -m 0755 "$tmp/nats-server-$NATS_VERSION-linux-amd64/nats-server" /opt/ares/bin/nats-server
  rm -rf "$tmp"
fi

echo "==> secrets + service configs"
install -m 0640 -o root -g ares "$SRC/ares.env" /opt/ares/etc/ares.env
install -m 0644 -o root -g root "$SRC/ares.yaml" /opt/ares/etc/ares.yaml
# fill the two secrets once; keep them across re-runs
if grep -q CHANGE_REDIS_PASSWORD /opt/ares/etc/ares.env; then
  sed -i "s/CHANGE_REDIS_PASSWORD/$(openssl rand -hex 16)/" /opt/ares/etc/ares.env
fi
if grep -q CHANGE_NATS_TOKEN /opt/ares/etc/ares.env; then
  sed -i "s/CHANGE_NATS_TOKEN/$(openssl rand -hex 24)/" /opt/ares/etc/ares.env
fi
# Extract just the two secrets — do NOT source the file here (it sets HOME etc.,
# which would point root's pip cache into the ares user's home).
REDIS_PW="$(sed -n 's/^ARES_REDIS_URL=redis:\/\/:\([^@]*\)@.*/\1/p' /opt/ares/etc/ares.env)"
NATS_TOKEN="$(sed -n 's/^ARES_NATS_URL=nats:\/\/\([^@]*\)@.*/\1/p' /opt/ares/etc/ares.env)"

cat > /opt/ares/etc/redis.conf <<EOF
# Ares dedicated Redis — localhost, ares-owned data, password-protected.
bind 127.0.0.1
port 6391
requirepass $REDIS_PW
dir /var/lib/ares/redis
dbfilename dump.rdb
appendonly yes
appendfilename "appendonly.aof"
logfile /var/lib/ares/logs/redis.log
daemonize no
save 900 1
save 300 10
protected-mode yes
EOF
chown root:ares /opt/ares/etc/redis.conf; chmod 0640 /opt/ares/etc/redis.conf

cat > /opt/ares/etc/nats.conf <<EOF
# Ares dedicated NATS JetStream — localhost, token auth.
listen: 127.0.0.1:4222
authorization {
  token: "$NATS_TOKEN"
}
jetstream {
  store_dir: /var/lib/ares/nats
}
EOF
chown root:ares /opt/ares/etc/nats.conf; chmod 0640 /opt/ares/etc/nats.conf

echo "==> python 3.13 for tooling (the box's python3 is 3.14; netexec & co. don't ship for it yet)"
# uv is fetched from PyPI (the wheel bundles a self-contained binary) and keeps
# its CPython under /opt/ares/python — root-owned, world-executable, so the
# ares user can run the venvs. Nothing lands in the operator's home.
# Pin uv to the version this flow was validated with — newer uv releases mark
# their managed pythons EXTERNALLY-MANAGED and change layout details; that
# drift broke the first re-run.
if ! /opt/ares/uv-venv/bin/uv --version 2>/dev/null | grep -q " 0.13.9"; then
  rm -rf /opt/ares/uv-venv /opt/ares/python
  python3 -m venv /opt/ares/uv-venv
  /opt/ares/uv-venv/bin/pip install -q --no-cache-dir "uv==0.13.9"
fi
export UV_PYTHON_INSTALL_DIR=/opt/ares/python
/opt/ares/uv-venv/bin/uv python install 3.13
PY="$(ls -d /opt/ares/python/cpython-3.13*/bin/python3 2>/dev/null | head -1)"
[ -n "$PY" ] || { echo "FATAL: uv did not produce a python 3.13" >&2; exit 1; }
# Belt and braces: some uv / python-build-standalone combos ship an
# EXTERNALLY-MANAGED marker that makes pip refuse installs even inside venvs
# created from the python (pip resolves the marker through the symlinked
# stdlib). This is our private, root-owned install — drop the marker.
STDLIB="$("$PY" -c 'import sysconfig; print(sysconfig.get_path("stdlib"))')"
rm -f "$STDLIB/EXTERNALLY-MANAGED"
chmod -R a+rX /opt/ares/python /opt/ares/uv-venv

echo "==> attack tooling (python 3.13 venvs + git tools)"
PIP() { "$PY" -m pip --no-cache-dir "$@"; }
# Core: NetExec is distributed from git (not on PyPI) and itself depends on
# git-main impacket, so install both from the same sources in one resolve.
"$PY" -m venv --clear /opt/ares/tools
PIP install -q --upgrade pip
PIP install \
  "netexec @ git+https://github.com/Pennyw0rth/NetExec" \
  "impacket @ git+https://github.com/fortra/impacket"
# The rest — tolerate individual failures so one broken package can't block
# the whole install; the summary below lists what needs attention.
FAILED=""
for pkg in certipy-ad lsassy dploot bloodyAD mitm6 Coercer sprayhound adidnsdump bloodhound-python; do
  PIP install -q "$pkg" || { FAILED="$FAILED $pkg"; echo "WARN: $pkg failed to install"; }
done
[ -z "$FAILED" ] || echo "WARN: tools needing attention:$FAILED"
# pywhisker needs pyOpenSSL<25 in its own venv (its PFX export uses
# OpenSSL.crypto.PKCS12); a shared pin would break netexec/impacket-ldap.
"$PY" -m venv --clear /opt/ares/tools-pywhisker
PIP install -q "pyOpenSSL<25" pywhisker
ln -sf /opt/ares/tools-pywhisker/bin/pywhisker /opt/ares/tools/bin/pywhisker
# targetedKerberoast: clone + own venv, wrapper in tools/bin
if [ ! -d /opt/ares/targetedKerberoast ]; then
  git clone -q --depth 1 https://github.com/ShutdownRepo/targetedKerberoast /opt/ares/targetedKerberoast
fi
"$PY" -m venv --clear /opt/ares/tools-tk
/opt/ares/tools-tk/bin/pip install -q --no-cache-dir -r /opt/ares/targetedKerberoast/requirements.txt 2>/dev/null || \
  /opt/ares/tools-tk/bin/pip install -q --no-cache-dir impacket dnspython
printf '#!/bin/sh\nexec /opt/ares/tools-tk/bin/python3 /opt/ares/targetedKerberoast/targetedKerberoast.py "$@"\n' \
  > /opt/ares/tools/bin/targetedKerberoast.py
chmod 0755 /opt/ares/tools/bin/targetedKerberoast.py
# Responder (LGPL poisoning) + krbrelayx (addspn/krbrelay)
[ -d /opt/ares/Responder ] || git clone -q --depth 1 https://github.com/lgandx/Responder /opt/ares/Responder
ln -sf /opt/ares/Responder/Responder.py /opt/ares/tools/bin/Responder.py
ln -sf /opt/ares/Responder/Responder.py /opt/ares/tools/bin/responder
[ -d /opt/ares/krbrelayx ] || git clone -q --depth 1 https://github.com/dirkjanm/krbrelayx /opt/ares/krbrelayx
ln -sf /opt/ares/krbrelayx/addspn.py /opt/ares/tools/bin/addspn.py
ln -sf /opt/ares/krbrelayx/krbrelayx.py /opt/ares/tools/bin/krbrelayx.py
# impacket installs its examples as bin/X.py, but ares dispatch calls
# impacket-X — generate the prefixed aliases from impacket's own file list.
"$PY" - <<'PY'
import os
from importlib.metadata import distribution
bindir = "/opt/ares/tools/bin"
made = 0
for f in distribution("impacket").files or []:
    p = str(f)
    if p.endswith(".py") and "/bin/" in p:
        base = os.path.basename(p)
        link = os.path.join(bindir, f"impacket-{base[:-3]}")
        if not os.path.exists(link):
            os.symlink(os.path.join(bindir, base), link); made += 1
print(f"generated {made} impacket-* aliases")
PY
# common lowercase alias for PetitPotam
[ -e /opt/ares/tools/bin/impacket-PetitPotam ] && \
  ln -sf /opt/ares/tools/bin/impacket-PetitPotam /opt/ares/tools/bin/petitpotam || true
chmod -R 0755 /opt/ares/Responder /opt/ares/krbrelayx /opt/ares/targetedKerberoast 2>/dev/null || true

echo "==> wordlists (canonical paths the cracker expects)"
install -d -m 0755 /usr/share/wordlists
if [ ! -f /usr/share/wordlists/rockyou.txt ]; then
  curl -sSfL "$ROCKYOU_URL" -o /usr/share/wordlists/rockyou.txt
fi
[ -d /usr/share/wordlists/seclists ] || \
  git clone -q --depth 1 https://github.com/danielmiessler/SecLists /usr/share/wordlists/seclists

echo "==> evil-winrm (ruby gem)"
gem install evil-winrm --no-document >/dev/null 2>&1 || echo "WARN: evil-winrm gem install failed (lateral dispatch degrades)"

echo "==> scripts + units + sudoers"
install -m 0755 -o root -g root "$SRC/ares-dispatch.sh" /opt/ares/bin/ares-dispatch.sh
install -m 0755 -o root -g root "$SRC/ares-window-agent.sh" /opt/ares/bin/ares-window-agent.sh
install -m 0755 -o root -g root "$SRC/aresctl" /usr/local/bin/aresctl
install -m 0644 -o root -g root "$SRC/units/ares-redis.service" /etc/systemd/system/
install -m 0644 -o root -g root "$SRC/units/ares-nats.service" /etc/systemd/system/
install -m 0644 -o root -g root "$SRC/units/ares-dispatch.service" /etc/systemd/system/
install -m 0644 -o root -g root "$SRC/units/ares-window-agent.service" /etc/systemd/system/
install -m 0644 -o root -g root "$SRC/units/ares-window-agent.timer" /etc/systemd/system/
install -m 0644 -o root -g root "$SRC/units/ares-range-routes.service" /etc/systemd/system/
install -m 0440 -o root -g root "$SRC/sudoers.ares-rangelabels" /etc/sudoers.d/ares-rangelabels
visudo -c -f /etc/sudoers.d/ares-rangelabels >/dev/null || { echo "sudoers invalid" >&2; exit 1; }

echo "==> enable + start services"
systemctl daemon-reload
systemctl enable --now ares-range-routes.service
systemctl enable --now ares-redis.service
systemctl enable --now ares-nats.service
systemctl enable --now ares-dispatch.service
systemctl enable --now ares-window-agent.timer

echo "==> verification"
sleep 2
sudo -u ares env PATH=/opt/ares/bin:/usr/bin:/bin /opt/ares/bin/ares --version
# REDISCLI_AUTH instead of the URL: no secret in redis-cli's argv (ps-readable).
REDISCLI_AUTH="$REDIS_PW" redis-cli -u "redis://127.0.0.1:6391/0" ping 2>/dev/null \
  || echo "WARN: redis ping failed"
systemctl is-active ares-redis ares-nats ares-dispatch || true

echo "==> range reachability (needs Ludus-side SNAT on 192.0.2.250 — see deploy README)"
for t in 10.1.10.10 10.2.10.37; do
  if timeout 3 bash -c "exec 3<>/dev/tcp/$t/445" 2>/dev/null; then
    echo "  OK   $t:445 (SMB reachable)"
  else
    echo "  FAIL $t:445 — route missing or Ludus-side SNAT not applied"
  fi
done

cat <<'NOTE'

Done. Notes:
  * ares data lives in /var/lib/ares (0700, owned by ares). detect must never read it.
  * NO blue team is deployed. Detection stays with the user's detect agent + rangelabels.
  * Ops run only via the rangelabels gate (ares-window-agent) or manually inside a window:
      aresctl ops submit ...   (see aresctl header)
  * The gate needs `sudo ~/src/range-stack/labels/deploy/install.sh` to be run first;
    until then ares-window-agent stays inert (no rangelabels -> no attacks).
  * Route test: nc -z 10.1.10.10 445  (requires the Ludus-side forwarding + SNAT)
NOTE
