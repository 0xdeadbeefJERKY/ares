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
install -m 0640 -o root -g ares "$SRC/ares.yaml" /opt/ares/etc/ares.yaml
# Secrets are generated ONCE and kept. Re-installing the ares.env template on
# every run rotates the Redis password / NATS token; running services (which
# hold env from their last start) keep the old values and everything that
# reads the new file fails to authenticate — exactly the failure the first
# real op hit on 2026-11-23. Re-install the template only on first install
# or while placeholders are still unfilled. After any manual rotation:
# restart ares-redis ares-nats ares-dispatch.
if [ ! -f /opt/ares/etc/ares.env ] || grep -qE "CHANGE_REDIS_PASSWORD|CHANGE_NATS_TOKEN" /opt/ares/etc/ares.env; then
  install -m 0640 -o root -g ares "$SRC/ares.env" /opt/ares/etc/ares.env
  sed -i "s/CHANGE_REDIS_PASSWORD/$(openssl rand -hex 16)/" /opt/ares/etc/ares.env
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
export PIP_ROOT_USER_ACTION=ignore PIP_DISABLE_PIP_VERSION_CHECK=1
# venv-scoped pip: venvpip <venv-dir> <pip args...>. Always target the venv's
# own interpreter — an earlier bug pointed at the base python and polluted it.
venvpip() { "$1/bin/python3" -m pip --no-cache-dir "${@:2}"; }

# If a previous (buggy) run polluted the base python, start clean.
if "$PY" -c "import impacket" >/dev/null 2>&1; then
  echo "    base python carries leftover packages from an older run; reinstalling it"
  rm -rf /opt/ares/python
  /opt/ares/uv-venv/bin/uv python install 3.13
  PY="$(ls -d /opt/ares/python/cpython-3.13*/bin/python3 2>/dev/null | head -1)"
fi

# Shared venv: NetExec is git-only (not on PyPI) and itself depends on
# git-main impacket. Everything after it installs in ONE resolve so pip keeps
# the pins mutually consistent (certipy-ad forces cryptography~=42.0.8 and
# impacket~=0.13.0 — the same set netexec's certipy-nxc wants). bloodyAD
# (cryptography==44.0.2) and Coercer (impacket<0.11) are mutually exclusive
# with that set and get their own venvs below.
"$PY" -m venv --clear /opt/ares/tools
venvpip /opt/ares/tools install -q --upgrade pip
venvpip /opt/ares/tools install \
  "netexec @ git+https://github.com/Pennyw0rth/NetExec" \
  "impacket @ git+https://github.com/fortra/impacket"
SHARED_SET="certipy-ad lsassy dploot mitm6 sprayhound adidnsdump bloodhound-python"
if ! venvpip /opt/ares/tools install $SHARED_SET; then
  echo "WARN: shared resolve failed; falling back to per-package installs"
  for pkg in $SHARED_SET; do
    venvpip /opt/ares/tools install -q "$pkg" || echo "WARN: $pkg failed to install"
  done
fi
venvpip /opt/ares/tools check || echo "WARN: shared venv has dependency conflicts (see above)"

# bloodyAD: cryptography==44.0.2 (exact pin) — exclusive with certipy's ~=42.0.8
"$PY" -m venv --clear /opt/ares/tools-bloodyad
venvpip /opt/ares/tools-bloodyad install -q bloodyAD
printf '#!/bin/sh\nexec /opt/ares/tools-bloodyad/bin/bloodyAD "$@"\n' > /opt/ares/tools/bin/bloodyAD

# Coercer: impacket<0.11 — exclusive with the shared 0.13.x. Entry point is
# `coercer`; keep a Coercer.py alias too.
"$PY" -m venv --clear /opt/ares/tools-coercer
venvpip /opt/ares/tools-coercer install -q Coercer
for n in coercer Coercer.py; do
  printf '#!/bin/sh\nexec /opt/ares/tools-coercer/bin/coercer "$@"\n' > "/opt/ares/tools/bin/$n"
done
chmod 0755 /opt/ares/tools/bin/bloodyAD /opt/ares/tools/bin/coercer /opt/ares/tools/bin/Coercer.py

# pywhisker needs pyOpenSSL<25 in its own venv (its PFX export uses
# OpenSSL.crypto.PKCS12); a shared pin would break netexec/impacket-ldap.
"$PY" -m venv --clear /opt/ares/tools-pywhisker
venvpip /opt/ares/tools-pywhisker install -q "pyOpenSSL<25" pywhisker
ln -sf /opt/ares/tools-pywhisker/bin/pywhisker /opt/ares/tools/bin/pywhisker

# targetedKerberoast: clone + own venv (its requirements pin old impacket);
# dispatch calls targetedkerberoast.py — provide both spellings.
if [ ! -d /opt/ares/targetedKerberoast ]; then
  git clone -q --depth 1 https://github.com/ShutdownRepo/targetedKerberoast /opt/ares/targetedKerberoast
fi
"$PY" -m venv --clear /opt/ares/tools-tk
venvpip /opt/ares/tools-tk install -q -r /opt/ares/targetedKerberoast/requirements.txt 2>/dev/null ||
  venvpip /opt/ares/tools-tk install -q impacket dnspython
for n in targetedKerberoast.py targetedkerberoast.py; do
  printf '#!/bin/sh\nexec /opt/ares/tools-tk/bin/python3 /opt/ares/targetedKerberoast/targetedKerberoast.py "$@"\n' \
    > "/opt/ares/tools/bin/$n"
done

# Responder + krbrelayx: git clones, run with the shared venv python (they
# import impacket). Dispatch calls responder[.py] / addspn[.py] / krbrelayx.
[ -d /opt/ares/Responder ] || git clone -q --depth 1 https://github.com/lgandx/Responder /opt/ares/Responder
[ -d /opt/ares/krbrelayx ] || git clone -q --depth 1 https://github.com/dirkjanm/krbrelayx /opt/ares/krbrelayx
for n in responder responder.py Responder.py; do
  printf '#!/bin/sh\nexec /opt/ares/tools/bin/python3 /opt/ares/Responder/Responder.py "$@"\n' > "/opt/ares/tools/bin/$n"
done
for n in addspn addspn.py; do
  printf '#!/bin/sh\nexec /opt/ares/tools/bin/python3 /opt/ares/krbrelayx/addspn.py "$@"\n' > "/opt/ares/tools/bin/$n"
done
for n in krbrelayx krbrelayx.py; do
  printf '#!/bin/sh\nexec /opt/ares/tools/bin/python3 /opt/ares/krbrelayx/krbrelayx.py "$@"\n' > "/opt/ares/tools/bin/$n"
done
chmod 0755 /opt/ares/tools/bin/responder /opt/ares/tools/bin/responder.py \
  /opt/ares/tools/bin/Responder.py /opt/ares/tools/bin/addspn /opt/ares/tools/bin/addspn.py \
  /opt/ares/tools/bin/krbrelayx /opt/ares/tools/bin/krbrelayx.py \
  /opt/ares/tools/bin/targetedKerberoast.py /opt/ares/tools/bin/targetedkerberoast.py

# Single-file exploits the first real op flagged as missing (2026-11-23):
# DFSCoerce (Wh04m1001) and the ZeroLogon tester (dirkjanm). Fetched once and
# kept — like the secrets above, re-running the installer must not remove
# tools the agent already expects to find.
for spec in "dfscoerce|https://raw.githubusercontent.com/Wh04m1001/DFSCoerce/main/dfscoerce.py" \
            "zerologon_tester|https://raw.githubusercontent.com/dirkjanm/CVE-2020-1472/master/cve-2020-1472-exploit.py"; do
  n="${spec%%|*}"; u="${spec#*|}"
  if [ ! -f "/opt/ares/tools/bin/$n" ]; then
    curl -fsSL -o "/opt/ares/tools/bin/$n" "$u" &&
      sed -i "1s|^.*|#!/opt/ares/tools/bin/python3|" "/opt/ares/tools/bin/$n" &&
      chmod 0755 "/opt/ares/tools/bin/$n"
  fi
done

# impacket installs its examples as bin/X.py, but ares dispatch calls both
# impacket-X and bare X (secretsdump, ntlmrelayx, ...) — generate both alias
# forms from impacket's own file list. smbclient stays samba's.
# NOTE: run with the shared venv's python — the metadata lives there.
/opt/ares/tools/bin/python3 - <<'PY'
import os
from importlib.metadata import distribution
bindir = "/opt/ares/tools/bin"
DENY = {"smbclient"}
made = 0
def link(target, name):
    global made
    if name in DENY:
        return
    path = os.path.join(bindir, name)
    if not os.path.exists(path):
        os.symlink(target, path); made += 1
for f in distribution("impacket").files or []:
    p = str(f)
    if p.endswith(".py") and "/bin/" in p:
        base = os.path.basename(p)
        target = os.path.join(bindir, base)
        link(target, f"impacket-{base[:-3]}")
        link(target, base[:-3])
print(f"generated {made} impacket aliases")
PY
[ -e /opt/ares/tools/bin/PetitPotam.py ] && \
  ln -sf PetitPotam.py /opt/ares/tools/bin/petitpotam || true
chmod -R a+rX /opt/ares/tools /opt/ares/tools-bloodyad /opt/ares/tools-coercer /opt/ares/tools-pywhisker /opt/ares/tools-tk
chmod -R u+rwX /opt/ares/tools /opt/ares/tools-bloodyad /opt/ares/tools-coercer /opt/ares/tools-pywhisker /opt/ares/tools-tk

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
