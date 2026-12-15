#!/usr/bin/env bash
# Installs OPNmanager releases from GitHub into /srv/opnmanager and switches between them (docs/deployment.md).
# Runs as the opnmanager user. The Updates page asks for work through $ROOT/update/request.json, which
# opnmanager-update.path turns into "update.sh run-request"; administrators can also run it by hand:
#
#   sudo -u opnmanager /srv/opnmanager/current/deploy/update.sh check            # what's new on the branch
#   sudo -u opnmanager /srv/opnmanager/current/deploy/update.sh apply [REF]      # install REF (default: branch tip)
#   sudo -u opnmanager /srv/opnmanager/current/deploy/update.sh rollback         # back to the previous release
#
# Layout: releases/<time>-<sha>/ (code and its own .venv), current and previous (links to releases), data/ (database,
# keys, OIDC settings), backups/ (database before each update), repo.git (a mirror of the repository), update/
# (request, status.json, log), env (settings). An update: fetch, unpack the commit into a new release, install its
# pinned requirements, collect static files, stop the job worker (it finishes the device job it is running first),
# back up the database, migrate, switch "current", restart the web server and worker, check /healthz. If migrating,
# restarting or the health check fails, it switches back and restores the backup itself.
set -euo pipefail

ROOT="${OPNMANAGER_ROOT:-/srv/opnmanager}"
# shellcheck source=/dev/null
if [ -f "$ROOT/env" ]; then set -a; . "$ROOT/env"; set +a; fi
UPDATES="$ROOT/update"
STATUS="$UPDATES/status.json"
LOG="$UPDATES/log"
REPO="$ROOT/repo.git"
REPO_URL="${OPNMANAGER_UPDATE_REPO:-https://github.com/libots/opnmanager.git}"
BRANCH="${OPNMANAGER_UPDATE_BRANCH:-main}"
KEEP_RELEASES="${OPNMANAGER_UPDATE_KEEP_RELEASES:-3}"
KEEP_BACKUPS="${OPNMANAGER_UPDATE_KEEP_BACKUPS:-10}"
DATA_DIR="${OPNMANAGER_DATA_DIR:-$ROOT/data}"
DATABASE="$DATA_DIR/db.sqlite3"
# How services are stopped and restarted: deploy/sudoers allows exactly these three commands.
WORKER_STOP="${OPNMANAGER_WORKER_STOP_CMD:-sudo -n /usr/bin/systemctl stop opnmanager-worker.service}"
WORKER_START="${OPNMANAGER_WORKER_START_CMD:-sudo -n /usr/bin/systemctl start opnmanager-worker.service}"
RESTART="${OPNMANAGER_RESTART_CMD:-sudo -n /usr/bin/systemctl restart opnmanager.service opnmanager-worker.service}"
WORKER_CHECK="${OPNMANAGER_WORKER_CHECK_CMD:-systemctl is-active --quiet opnmanager-worker.service}"
# "localhost" is always an allowed host and /healthz is exempt from the HTTPS redirect (config/settings.py).
HEALTH_URL="${OPNMANAGER_HEALTH_URL:-http://localhost:${PORT:-8000}/healthz}"
umask 027

if [ -f "$ROOT/.ssh/deploy_key" ]; then
  export GIT_SSH_COMMAND="ssh -i $ROOT/.ssh/deploy_key -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=$ROOT/.ssh/known_hosts"
fi
git_() { git --git-dir="$REPO" "$@"; }
now() { date -u +%Y-%m-%dT%H:%M:%SZ; }
log() { printf '%s %s\n' "$(date +%H:%M:%S)" "$*"; }

# Merge key=value pairs into status.json (values are strings; "json:..." values are parsed). Written atomically so the
# Updates page never reads half a file.
status() {
  mkdir -p "$UPDATES"
  python3 - "$STATUS" "$@" <<'PY'
import json, os, sys
path, pairs = sys.argv[1], sys.argv[2:]
try:
    data = json.load(open(path))
except (OSError, ValueError):
    data = {}
for p in pairs:
    k, _, v = p.partition("=")
    data[k] = json.loads(v[5:]) if v.startswith("json:") else v
tmp = path + ".tmp"
with open(tmp, "w") as f:
    json.dump(data, f)
os.replace(tmp, path)
PY
}

release_sha() {  # the commit a release folder holds
  python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("sha",""))' "$1/REVISION.json" 2>/dev/null || true
}

can_rollback() { [ -L "$ROOT/previous" ] && [ -d "$ROOT/previous/" ] && echo true || echo false; }

fetch() {
  if [ ! -d "$REPO" ]; then
    log "Cloning $REPO_URL"
    git clone --quiet --mirror "$REPO_URL" "$REPO"
  else
    git_ remote set-url origin "$REPO_URL"
    git_ fetch --quiet --prune origin
  fi
}

resolve() {  # a branch, tag or commit → full commit sha
  local ref="$1"
  git_ rev-parse --verify --quiet "refs/heads/$ref^{commit}" ||
    git_ rev-parse --verify --quiet "refs/tags/$ref^{commit}" ||
    git_ rev-parse --verify --quiet "$ref^{commit}" ||
    { echo "Unknown version: $ref" >&2; return 1; }
}

commits_json() {  # git log lines (sha, date, subject) → JSON list
  git_ log --format='%H%x09%cI%x09%s' "$@" | python3 -c '
import json, sys
print(json.dumps([dict(zip(("sha", "date", "subject"), l.rstrip("\n").split("\t", 2))) for l in sys.stdin if l.strip()]))'
}

check() {
  status state=checking message="Checking for updates" checked_at="$(now)"
  fetch
  local tip cur commits
  tip="$(resolve "$BRANCH")"
  cur="$( [ -L "$ROOT/current" ] && release_sha "$ROOT/current" || true)"
  # Up to 50 commits between what runs and the branch tip: what the update brings. Unknown "cur" (a hand-made
  # release): just the tip.
  if [ -n "$cur" ] && git_ cat-file -e "$cur^{commit}" 2>/dev/null; then
    commits="$(commits_json --max-count=50 "$cur..$tip")"
  else
    commits="$(commits_json -1 "$tip")"
  fi
  status state=idle message="" branch="$BRANCH" latest="$tip" current="$cur" "commits=json:$commits" \
    checked_at="$(now)" "can_rollback=json:$(can_rollback)"
  if [ "$cur" = "$tip" ]; then log "Up to date ($BRANCH at ${tip:0:7})"; else log "Update available: ${tip:0:7} on $BRANCH"; fi
}

# SQLite's online backup API: consistent even while the web server has the database open. backup FROM TO.
sqlite_copy() {
  python3 - "$1" "$2" <<'PY'
import os, sqlite3, sys
src, dst = sys.argv[1], sys.argv[2]
if not os.path.exists(src):
    sys.exit("Database not found: " + src)
os.makedirs(os.path.dirname(dst), exist_ok=True)
old = os.umask(0o077)
try:
    a, b = sqlite3.connect(src, timeout=30), sqlite3.connect(dst, timeout=30)
    with b:
        a.backup(b)
    a.close()
    b.close()
finally:
    os.umask(old)
PY
}
backup_db() { sqlite_copy "$DATABASE" "$1"; }
restore_db() { sqlite_copy "$1" "$DATABASE"; }

stop_worker() {
  # The worker finishes the device job it is running before it exits (run_jobs handles SIGTERM), so a deploy is
  # never cut off halfway; queued jobs wait and run on the new version. run() starts it again if anything fails.
  log "Stopping the job worker (it finishes its current device job first)"
  touch "$UPDATES/.worker-stopped"
  $WORKER_STOP 9>&-
  # Then the exclusive side of the maintenance lock (fleet/locks.py), held until this run ends: a restore from
  # Settings › Backup & Restore can't replace the database while this backs it up, migrates or restores it, and
  # waits here if one is in progress.
  log "Waiting for any restore in progress"
  exec 8>>"$DATA_DIR/.maintenance.lock"
  flock -w 600 8 || { echo "A restore is still running after 10 minutes; nothing was changed." >&2; return 1; }
}

restart_and_check() {
  log "Restarting the web server and job worker"
  $RESTART 9>&- 8>&-  # the lock stays with this script, not with whatever the restart starts
  rm -f "$UPDATES/.worker-stopped"
  for _ in $(seq 1 30); do
    sleep 2
    if python3 -c 'import sys, urllib.request; sys.exit(0 if urllib.request.urlopen(sys.argv[1], timeout=5).status == 200 else 1)' "$HEALTH_URL" 2>/dev/null; then
      if $WORKER_CHECK; then
        log "Healthy"
        return 0
      fi
    fi
  done
  log "No answer from $HEALTH_URL, or the job worker isn't running"
  return 1
}

# Where a link points, or nothing when it doesn't exist (readlink -f alone would print the missing path itself).
target() { if [ -L "$1" ]; then readlink -f "$1"; fi; }

relink() { ln -sfn "$2" "$ROOT/$1.tmp" && mv -T "$ROOT/$1.tmp" "$ROOT/$1"; }

switch_to() {  # make $1 current, the old current previous
  local new="$1" old
  old="$(target "$ROOT/current")"
  relink current "$new"
  if [ -n "$old" ] && [ "$old" != "$new" ]; then relink previous "$old"; fi
}

manage() { (cd "$1" && "$1/.venv/bin/python" manage.py "${@:2}"); }

apply() {
  local ref="${1:-$BRANCH}" sha cur new stamp backup migrated=false old oldprev
  status state=running message="Downloading" started_at="$(now)" finished_at="" target="$ref" error=""
  fetch
  sha="$(resolve "$ref")"
  cur="$( [ -L "$ROOT/current" ] && release_sha "$ROOT/current" || true)"
  if [ "$sha" = "$cur" ] && [ "${FORCE:-0}" != 1 ]; then
    log "Already running ${sha:0:7}"
    status state=idle message="Already up to date" finished_at="$(now)"
    return 0
  fi
  stamp="$(date +%Y%m%d-%H%M%S)"
  new="$ROOT/releases/$stamp-${sha:0:7}"
  log "Installing ${sha:0:7} into $new"
  mkdir -p "$new"
  git_ archive "$sha" | tar -x -C "$new"
  python3 -c 'import json, sys; json.dump({"sha": sys.argv[1], "ref": sys.argv[2], "built_at": sys.argv[3]}, open(sys.argv[4], "w"))' \
    "$sha" "$ref" "$(now)" "$new/REVISION.json"

  status message="Installing requirements"
  python3 -m venv "$new/.venv"
  "$new/.venv/bin/pip" install --quiet --disable-pip-version-check -r "$new/requirements.txt"
  status message="Preparing"
  manage "$new" collectstatic --noinput -v0
  manage "$new" check >/dev/null

  status message="Waiting for the job worker to finish its current device job"
  stop_worker

  status message="Backing up the database"
  backup="$ROOT/backups/$stamp-before-${sha:0:7}.sqlite3"
  if [ -f "$DATABASE" ]; then
    backup_db "$backup"
    log "Database backed up to $backup"
  else
    backup=""  # first install: nothing to back up
  fi

  if ! manage "$new" migrate --check >/dev/null 2>&1; then
    migrated=true
    status message="Updating the database"
    log "Migrating"
    if ! manage "$new" migrate --noinput -v1; then
      log "Migration failed: restoring the database"
      if [ -n "$backup" ]; then restore_db "$backup" || log "RESTORE FAILED: restore $backup by hand"; fi
      rm -rf "$new"
      status state=failed message="The database update failed; nothing changed" error="migrate" finished_at="$(now)"
      return 1
    fi
  fi
  python3 -c 'import json, sys; json.dump({"backup": sys.argv[1], "migrated": sys.argv[2] == "true", "from": sys.argv[3]}, open(sys.argv[4], "w"))' \
    "$backup" "$migrated" "$(target "$ROOT/current")" "$new/.deploy.json"

  status message="Switching over"
  old="$(target "$ROOT/current")"
  oldprev="$(target "$ROOT/previous")"
  switch_to "$new"
  if ! restart_and_check; then
    if [ -n "$old" ]; then
      log "The new version didn't start: going back to $(basename "$old")"
      $WORKER_STOP 9>&- 8>&- || true
      if [ "$migrated" = true ] && [ -n "$backup" ]; then restore_db "$backup" || log "RESTORE FAILED: restore $backup by hand"; fi
      relink current "$old"
      # Previous stays what it was before this attempt; the failed release goes.
      if [ -n "$oldprev" ]; then relink previous "$oldprev"; else rm -f "$ROOT/previous"; fi
      restart_and_check || log "The previous version didn't come back either: see journalctl -u opnmanager -u opnmanager-worker"
      rm -rf "$new"
    fi
    status state=failed message="The new version didn't start; went back to the one before" error="health" \
      finished_at="$(now)" "can_rollback=json:$(can_rollback)"
    return 1
  fi
  prune
  status state=idle message="Updated to ${sha:0:7}" current="$sha" finished_at="$(now)" \
    "can_rollback=json:$(can_rollback)"
  log "Done: running ${sha:0:7}"
}

rollback() {
  [ -L "$ROOT/previous" ] || { log "No previous release"; status state=failed message="There's no earlier version" error="rollback"; return 1; }
  local cur prev info backup migrated
  cur="$(readlink -f "$ROOT/current")"
  prev="$(readlink -f "$ROOT/previous")"
  status state=running message="Going back to the previous version" started_at="$(now)" finished_at="" error=""
  info="$cur/.deploy.json"
  backup="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["backup"])' "$info" 2>/dev/null || true)"
  migrated="$(python3 -c 'import json,sys; print(str(json.load(open(sys.argv[1]))["migrated"]).lower())' "$info" 2>/dev/null || echo false)"
  stop_worker
  if [ "$migrated" = true ] && [ -n "$backup" ]; then
    # The newer code changed the database: the older code needs it as it was. Changes since the update are lost
    # (the Updates page says so before asking).
    log "Restoring the database from $backup"
    restore_db "$backup"
  fi
  switch_to "$prev"
  rm -f "$ROOT/previous"  # one step back only: the release we left isn't a target any more
  restart_and_check || { status state=failed message="The previous version didn't start" error="health" finished_at="$(now)"; return 1; }
  status state=idle message="Went back to $(basename "$prev")" current="$(release_sha "$prev")" finished_at="$(now)" \
    "can_rollback=json:false"
  log "Done: running $(basename "$prev")"
}

prune() {  # old releases (never current or previous) and old backups
  local keep_cur keep_prev
  keep_cur="$(target "$ROOT/current")"
  keep_prev="$(target "$ROOT/previous")"
  find "$ROOT/releases" -mindepth 1 -maxdepth 1 -type d | sort -r | tail -n +"$((KEEP_RELEASES + 1))" | while read -r d; do
    [ "$d" = "$keep_cur" ] || [ "$d" = "$keep_prev" ] || { log "Removing old release $(basename "$d")"; rm -rf "$d"; }
  done
  find "$ROOT/backups" -mindepth 1 -maxdepth 1 -type f -name '*-before-*' | sort -r | tail -n +"$((KEEP_BACKUPS + 1))" | xargs -r rm -f
}

run_request() {  # what the Updates page asked for (fleet/updates.py writes it; opnmanager-update.path starts us)
  local req="$UPDATES/request.json" action sha
  [ -f "$req" ] || exit 0
  if [ "${OPNMANAGER_SELF_UPDATE:-0}" != 1 ]; then rm -f "$req"; echo "Self-update is off (OPNMANAGER_SELF_UPDATE)." >&2; exit 1; fi
  action="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("action",""))' "$req" 2>/dev/null || true)"
  sha="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("sha",""))' "$req" 2>/dev/null || true)"
  rm -f "$req"  # first, so the path unit doesn't start us again for the same request
  case "$action" in
    check) run check;;
    apply) [[ "$sha" =~ ^[0-9a-f]{7,40}$ ]] || { echo "Bad version in the request" >&2; exit 1; }; run apply "$sha";;
    rollback) run rollback;;
    *) echo "Unknown request: $action" >&2; exit 1;;
  esac
}

run() {  # one action at a time, logged for the Updates page
  mkdir -p "$UPDATES" "$ROOT/releases" "$ROOT/backups"
  exec 9>"$UPDATES/lock"
  flock -n 9 || { echo "Another update is running." >&2; exit 1; }
  : > "$LOG"
  set +e
  ( set -e; "$@" ) 2>&1 | tee -a "$LOG"
  local rc="${PIPESTATUS[0]}"
  set -e
  if [ -f "$UPDATES/.worker-stopped" ]; then
    # Stopped by this run and not restarted (an error before the switch): device jobs must keep running.
    log "Starting the job worker again" | tee -a "$LOG"
    $WORKER_START 9>&- 8>&- 2>&1 | tee -a "$LOG" || true
    rm -f "$UPDATES/.worker-stopped"
  fi
  if [ "$rc" != 0 ] && python3 -c 'import json,sys; sys.exit(0 if json.load(open(sys.argv[1])).get("state") in ("running","checking") else 1)' "$STATUS" 2>/dev/null; then
    status state=failed message="Stopped with an error: see the log" error="$1" finished_at="$(now)"
  fi
  return "$rc"
}

case "${1:-}" in
  check) run check;;
  apply) run apply "${2:-$BRANCH}";;
  rollback) run rollback;;
  run-request) run_request;;
  *) echo "Usage: $0 check | apply [REF] | rollback | run-request" >&2; exit 2;;
esac
