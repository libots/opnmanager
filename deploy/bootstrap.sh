#!/usr/bin/env bash
# Installs OPNmanager on a Debian 13 / Ubuntu 24.04 machine or Proxmox LXC (docs/deployment.md).
#
#   sudo OPNMANAGER_HOST=opnmanager.example.lan deploy/bootstrap.sh system
#       packages, the opnmanager user, /srv/opnmanager, the settings file, systemd units, the sudoers rule and,
#       if asked for, Caddy.
#   sudo deploy/bootstrap.sh deploy
#       installs the newest version of the branch as the first release, starts the web server and job worker, turns
#       on updates from the Updates page, and prints the first administrator's one-time password.
#
# Options (remembered in /srv/opnmanager/bootstrap.conf, so running it again keeps them):
#   OPNMANAGER_HOST=opnmanager.example.lan   the name people open (default: this machine's name)
#   OPNMANAGER_PROXY=external | caddy | none
#       external (default): your own HTTPS reverse proxy (Nginx Proxy Manager, Traefik, Caddy elsewhere) points at
#                 port 8000 here.
#       caddy:    install Caddy on this machine for HTTPS; Gunicorn listens on 127.0.0.1 only.
#       none:     plain http://<address>:8000, for trying it on a trusted network only.
#   OPNMANAGER_SELF_UPDATE=0                 leave the Updates page read-only (default 1)
#   OPNMANAGER_UPDATE_REPO=https://github.com/libots/opnmanager.git   OPNMANAGER_UPDATE_BRANCH=main
#       a git@github.com:... URL gets a read-only deploy key, printed at the end (for a private fork).
#
# Run it from a checkout of the repository. Both steps can run again: they keep what exists (settings, keys, the
# database) and add what's missing.
set -euo pipefail

ROOT=/srv/opnmanager
OWNER=opnmanager
HERE="$(cd "$(dirname "$0")" && pwd)"
# Commands run as the opnmanager user inherit the working directory; a checkout under /root isn't readable to it.
cd /

CONF="$ROOT/bootstrap.conf"
OPTIONS="OPNMANAGER_HOST OPNMANAGER_PROXY OPNMANAGER_SELF_UPDATE OPNMANAGER_UPDATE_REPO OPNMANAGER_UPDATE_BRANCH"
if [ -f "$CONF" ]; then
  while IFS='=' read -r k v; do
    case " $OPTIONS " in *" $k "*) [ -n "${!k:-}" ] || export "$k=$v";; esac
  done < "$CONF"
fi
HOST="${OPNMANAGER_HOST:-$(hostname -f 2>/dev/null || hostname)}"
PROXY="${OPNMANAGER_PROXY:-external}"
SELF_UPDATE="${OPNMANAGER_SELF_UPDATE:-1}"
REPO_URL="${OPNMANAGER_UPDATE_REPO:-https://github.com/libots/opnmanager.git}"
BRANCH="${OPNMANAGER_UPDATE_BRANCH:-main}"
case "$PROXY" in external|caddy|none) ;; *) echo "OPNMANAGER_PROXY is external, caddy or none, not $PROXY" >&2; exit 2;; esac

say() { printf '\n\033[1m== %s\033[0m\n' "$*"; }
as_owner() { sudo -u "$OWNER" -H "$@"; }
manage() { as_owner bash -c "set -a; . '$ROOT/env'; set +a; cd '$ROOT/current' && .venv/bin/python manage.py $*"; }
[ "$(id -u)" = 0 ] || { echo "Run as root (sudo)." >&2; exit 1; }

system() {
  say "Packages"
  apt-get update -q
  apt-get install -y -q python3 python3-venv git openssh-client sudo curl ca-certificates sqlite3
  python3 -c 'import sys; sys.exit(sys.version_info < (3, 12))' ||
    { echo "OPNmanager needs Python 3.12 or newer: use a Debian 13 or Ubuntu 24.04 template." >&2; exit 1; }

  say "The $OWNER user and $ROOT"
  id "$OWNER" >/dev/null 2>&1 || useradd --system --home-dir "$ROOT" --shell /bin/bash "$OWNER"
  install -d -o "$OWNER" -g "$OWNER" -m 750 "$ROOT" "$ROOT/releases" "$ROOT/backups" "$ROOT/update"
  install -d -o "$OWNER" -g "$OWNER" -m 700 "$ROOT/data" "$ROOT/.ssh"
  for k in $OPTIONS; do if [ -n "${!k:-}" ]; then echo "$k=${!k}"; fi; done > "$CONF"

  if [[ "$REPO_URL" == git@* ]]; then
    say "GitHub deploy key"
    [ -f "$ROOT/.ssh/deploy_key" ] || as_owner ssh-keygen -q -t ed25519 -N "" -C "opnmanager@$HOST" -f "$ROOT/.ssh/deploy_key"
  fi

  if [ ! -f "$ROOT/env" ]; then
    say "Settings ($ROOT/env)"
    local hosts="$HOST" bind=0.0.0.0:8000 https=1 proxy=1 ip
    [ "$PROXY" = caddy ] && bind=127.0.0.1:8000
    if [ "$PROXY" = none ]; then
      https=0 proxy=0
      for ip in $(hostname -I 2>/dev/null); do hosts="$hosts,$ip"; done
    fi
    {
      echo "# OPNmanager settings (docs/deployment.md, docs/auth-and-secrets.md). Restart after changes:"
      echo "#   systemctl restart opnmanager opnmanager-worker"
      echo "DJANGO_SECRET_KEY=$(python3 -c 'import secrets; print(secrets.token_urlsafe(50))')"
      echo "DJANGO_ALLOWED_HOSTS=$hosts"
      echo "OPNMANAGER_DATA_DIR=$ROOT/data"
      if [ "$https" = 1 ]; then
        echo "# Behind an HTTPS reverse proxy that sets X-Forwarded-Proto and strips it from clients. Allow only the proxy"
        echo "# to reach port 8000."
        echo "DJANGO_CSRF_TRUSTED_ORIGINS=https://$HOST"
      else
        echo "# Plain HTTP for trying it on a trusted network. For keeping it, use an HTTPS reverse proxy and set"
        echo "# OPNMANAGER_HTTPS=1, DJANGO_TRUST_PROXY=1 and DJANGO_CSRF_TRUSTED_ORIGINS=https://<name>."
      fi
      echo "OPNMANAGER_HTTPS=$https"
      echo "DJANGO_TRUST_PROXY=$proxy"
      echo "# Updates from the Updates page (deploy/update.sh)."
      echo "OPNMANAGER_SELF_UPDATE=$SELF_UPDATE"
      echo "OPNMANAGER_UPDATE_DIR=$ROOT/update"
      echo "OPNMANAGER_UPDATE_REPO=$REPO_URL"
      echo "OPNMANAGER_UPDATE_BRANCH=$BRANCH"
      echo "BIND=$bind"
      echo "PORT=8000"
    } > "$ROOT/env"
    chown "$OWNER:$OWNER" "$ROOT/env"
    chmod 600 "$ROOT/env"
  else
    echo "$ROOT/env exists: kept as it is"
  fi

  say "systemd units and sudoers"
  install -m 644 "$HERE"/systemd/* /etc/systemd/system/
  install -m 440 "$HERE/sudoers" /etc/sudoers.d/opnmanager.new
  visudo -cf /etc/sudoers.d/opnmanager.new && mv /etc/sudoers.d/opnmanager.new /etc/sudoers.d/opnmanager
  systemctl daemon-reload

  if [ "$PROXY" = caddy ]; then
    say "Caddy"
    apt-get install -y -q -o Dpkg::Options::=--force-confold caddy
    local tls=""
    # A name without a dot, or ending in .lan/.local/.home.arpa/.internal, can't get a public certificate.
    case "$HOST" in *.*) ;; *) tls="tls internal";; esac
    case "$HOST" in *.lan|*.local|*.home.arpa|*.internal) tls="tls internal";; esac
    sed -e "s|{\$OPNMANAGER_HOST}|$HOST|g" -e "s|{\$OPNMANAGER_TLS}|$tls|g" "$HERE/Caddyfile" > /etc/caddy/Caddyfile.new
    caddy validate --adapter caddyfile --config /etc/caddy/Caddyfile.new
    if [ -f /etc/caddy/Caddyfile ]; then cp /etc/caddy/Caddyfile "/etc/caddy/Caddyfile.$(date +%Y%m%d-%H%M%S)"; fi
    mv /etc/caddy/Caddyfile.new /etc/caddy/Caddyfile
    systemctl restart caddy
  fi

  say "Next"
  if [ -f "$ROOT/.ssh/deploy_key.pub" ]; then
    cat <<NEXT
1. Add this key to the repository on GitHub (Settings → Deploy keys → Add deploy key), read-only:

   $(cat "$ROOT/.ssh/deploy_key.pub")

NEXT
  fi
  cat <<NEXT
Look over $ROOT/env (host names, HTTPS), then run:

   sudo $HERE/bootstrap.sh deploy
NEXT
}

deploy() {
  [ -f "$ROOT/env" ] || { echo "Run '$0 system' first." >&2; exit 1; }
  say "Installing the newest $BRANCH"
  # update.sh from this checkout, copied where the opnmanager user can read it; later updates use the installed one.
  install -o "$OWNER" -g "$OWNER" -m 750 "$HERE/update.sh" "$ROOT/.bootstrap-update.sh"
  if [ ! -L "$ROOT/current" ]; then
    as_owner env OPNMANAGER_ROOT="$ROOT" "$ROOT/.bootstrap-update.sh" apply "$BRANCH"
  else
    echo "Already installed ($(readlink "$ROOT/current")); update from the Updates page or with update.sh apply."
  fi
  rm -f "$ROOT/.bootstrap-update.sh"
  systemctl enable --now opnmanager.service opnmanager-worker.service opnmanager-update.path \
    opnmanager-update-check.timer

  say "The first administrator"
  # Creates "admin" with a one-time password only when no active administrator exists; never resets an account.
  manage bootstrap_admin
  as_owner env OPNMANAGER_ROOT="$ROOT" "$ROOT/current/deploy/update.sh" check >/dev/null || true

  say "Done"
  case "$PROXY" in
    caddy) echo "Open https://$HOST/";;
    external) echo "Point your HTTPS reverse proxy at this machine, port 8000, then open https://$HOST/";;
    none) echo "Open http://$(hostname -I 2>/dev/null | awk '{print $1}'):8000/ (plain HTTP: trusted network only)";;
  esac
}

case "${1:-}" in
  system) system;;
  deploy) deploy;;
  *) echo "Usage: sudo OPNMANAGER_HOST=opnmanager.example.lan $0 system|deploy" >&2; exit 2;;
esac
