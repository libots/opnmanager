# Running and deploying OPNmanager

How the app is installed, what processes it needs, where its state lives and how it updates itself. The operator
walkthrough is in the root [README.md](../README.md) ("Install on a Proxmox LXC"); this page explains what the scripts
and units do and what to keep in mind when changing them.

Ways to run it, all with the same settings ([auth-and-secrets.md](auth-and-secrets.md#environment-read-in-configsettingspy-no-dotenv-loading)):

- **Proxmox LXC or any Debian 13 / Ubuntu 24.04 machine** with `deploy/bootstrap.sh`: release folders, systemd units
  for the web server and job worker, and updates from **Settings › Updates** with backup and automatic rollback. The
  primary setup.
- **A git checkout** with `scripts/setup-local.sh` / `scripts/run-local.sh`: development and trying it out; updates
  with `git pull`.
- **Docker**: not built yet; see "Containers (later)" for what is already in place.

## Processes

| Process | LXC unit | Local scripts | Does |
|---|---|---|---|
| Web | `opnmanager.service` | `run-local.sh` → Gunicorn | Gunicorn `config.wsgi`, 1 worker × 2 threads, `--timeout 60`: pages, plans, pulls, inventory refreshes, firmware requests; *enqueues* device writes |
| Job worker | `opnmanager-worker.service` | `run-local.sh` (background, stopped by its `trap`) | `manage.py run_jobs`: rule deploys, definition syncs, VIP apply/delete, DHCP reservation syncs, interface-address pushes ([device-writes.md](device-writes.md)) |
| Updater | `opnmanager-update.path` → `.service` | none | `deploy/update.sh run-request`: what the Updates page asked for |
| Update check | `opnmanager-update-check.timer` (daily) | none | `deploy/update.sh check`: fetches and records whether a newer version exists; never installs |
| Dev server | | `DJANGO_DEBUG=1 manage.py runserver` | Development only; start `run_jobs` in a second terminal or deploys stay queued |

Exactly one `run_jobs` per data directory: on start it marks every `running` job `interrupted`
(`jobs.recover_interrupted`), so a second worker would interrupt the first one's job. `claim_next` itself is safe with
several workers. `run_jobs --once` drains the queue and exits. On SIGTERM it finishes the job it is running, then exits;
that is why `opnmanager-worker.service` has `TimeoutStopSec=15min` and why the updater stops it before migrating.

No Celery/Redis, no Node build, no external database. Static files are collected into each release (`staticfiles/`,
or `OPNMANAGER_STATIC_ROOT`) and served by WhiteNoise. `GET /healthz` answers `ok` once the app and database work,
without signing in; it is exempt from the HTTPS redirect and `localhost` is always an allowed host, so the updater can
call it on the machine itself.

## LXC / Debian or Ubuntu (`deploy/bootstrap.sh`)

```
sudo OPNMANAGER_HOST=opnmanager.example.lan deploy/bootstrap.sh system   # packages, user, settings, units, sudoers
sudo deploy/bootstrap.sh deploy                                           # first release, start, first administrator
```

Options for `system` (remembered in `/srv/opnmanager/bootstrap.conf`): `OPNMANAGER_PROXY=external|caddy|none`
(default `external`: your own HTTPS reverse proxy points at port 8000; `caddy` installs Caddy here and binds Gunicorn
to 127.0.0.1; `none` is plain HTTP for a trusted network), `OPNMANAGER_SELF_UPDATE=0` to leave the Updates page
read-only, `OPNMANAGER_UPDATE_REPO` / `OPNMANAGER_UPDATE_BRANCH` for a fork or another branch (a `git@` URL gets a
read-only deploy key, printed at the end). Both steps are safe to repeat: an existing `env`, keys and database are
kept.

```
/srv/opnmanager/
  env                     settings (mode 600): DJANGO_SECRET_KEY, hosts, HTTPS, update settings, BIND, PORT
  data/                   OPNMANAGER_DATA_DIR: db.sqlite3, .credentials-key, .oidc-settings.json, lock files
  releases/<time>-<sha>/  one folder per installed version, each with its own .venv, staticfiles/ and REVISION.json
  current, previous       links to the running release and the one before it
  backups/                the database before each update (newest OPNMANAGER_UPDATE_KEEP_BACKUPS, default 10)
  repo.git                a mirror of the repository
  update/                 request.json, status.json, log: how the Updates page and update.sh talk
```

Units are in `deploy/systemd/`; `deploy/sudoers` lets the `opnmanager` user run exactly three commands as root:
restart both services, stop the worker, start the worker. Every unit reads `/srv/opnmanager/env`, runs from
`/srv/opnmanager/current` and has `UMask=0077`, so files the app creates in `data/` stay private. The web unit `Wants`
the worker, so starting one starts both.

Production mode applies (`DJANGO_SECRET_KEY` set): HTTPS redirects and secure cookies are on unless the env says
`OPNMANAGER_HTTPS=0` (what `OPNMANAGER_PROXY=none` writes). Behind a proxy the env also sets `DJANGO_TRUST_PROXY=1` and
`DJANGO_CSRF_TRUSTED_ORIGINS=https://<host>`; only the proxy may reach port 8000, because a client that reaches it
directly can claim `X-Forwarded-Proto: https`.

## Updates (`deploy/update.sh`, Settings › Updates)

The web app never downloads code or restarts itself. A superuser's click on **Settings › Updates** writes
`update/request.json` (`fleet/updates.request`, audited as `manager.update.<action>`); `opnmanager-update.path` sees
it and runs `update.sh run-request` as the `opnmanager` user, which reports progress in `update/status.json` and
`update/log`. The page polls `settings/updates/status/` (`static/updates.js`) and reloads when the task ends. By hand:

```bash
sudo -u opnmanager /srv/opnmanager/current/deploy/update.sh check        # what's new on the branch
sudo -u opnmanager /srv/opnmanager/current/deploy/update.sh apply [REF]  # install the branch tip, or a tag / commit
sudo -u opnmanager /srv/opnmanager/current/deploy/update.sh rollback     # back to the previous release
```

An update (`update.sh apply`):

1. Fetches the repository and unpacks the commit into a new `releases/` folder (`git archive`), writing `REVISION.json`.
2. Creates its `.venv`, installs the pinned `requirements.txt`, collects static files, runs `manage.py check`. Nothing
   running has changed yet; a failure here just leaves an unused folder behind.
3. Stops the job worker. It finishes the device job it is running first, so a deploy is never cut off; queued jobs
   stay queued and run on the new version. (A queued job whose plan the new version computes differently fails its
   approval check and asks for a new review, as for any stale plan.) It then takes the exclusive side of the
   maintenance lock (`DATA_DIR/.maintenance.lock`, `fleet/locks.py`) for the rest of the run, waiting up to 10 minutes
   for a restore from Settings › Backup & Restore to finish; a restore started during the update is refused.
4. Backs up `data/db.sqlite3` with SQLite's online backup API into `backups/`.
5. Migrates if anything is pending (`migrate --check`). A failed migration restores the backup, removes the new
   release and starts the worker again; nothing switched.
6. Points `current` at the new release (the old one becomes `previous`), restarts the web server and worker, and waits
   up to a minute for `/healthz` and an active worker. If either fails, it switches back, restores the backup if it
   migrated, and restarts the old release.
7. Removes releases beyond the newest `OPNMANAGER_UPDATE_KEEP_RELEASES` (default 3; never current or previous) and
   old backups.

**Rollback** stops the worker, takes the maintenance lock, restores the backup taken just before the last update if that update migrated, switches
to `previous` and restarts. Changes made since that update are lost (the page says so). It goes back one step only.

Every request carries a full commit id, so the page installs exactly what it showed. Only one update runs at a time
(`flock`). With `OPNMANAGER_SELF_UPDATE` off, the page shows the version only and `run-request` refuses. The `env` file
and `data/` are never touched by an update, and `update.sh` itself runs from the release that was current when it
started.

Migrations must stay additive and safe on existing data (`fleet/test_features.py::MigrationUpgradeTests`): the old
release keeps serving pages against the migrated database for the few seconds before the restart.

### Trying update.sh without systemd

Point `OPNMANAGER_ROOT` at a scratch folder with an `env` file (as bootstrap writes it, with `BIND`/`PORT` on a free
port and `OPNMANAGER_DATA_DIR` inside the folder), set `OPNMANAGER_UPDATE_REPO` to a local clone and
`OPNMANAGER_RESTART_CMD`, `OPNMANAGER_WORKER_STOP_CMD`, `OPNMANAGER_WORKER_START_CMD` and `OPNMANAGER_WORKER_CHECK_CMD`
to small scripts that (re)start Gunicorn and `run_jobs` from `current` and track their PIDs. Then run `update.sh apply`,
commit a migration or a broken `/healthz` to the clone, and `apply` / `rollback` again. That is how the install,
migrate, rollback, failed-health and failed-migration paths were tried.

## Local scripts (git checkout)

- `scripts/setup-local.sh`: creates `.venv`, installs `requirements.txt`, `migrate`, `collectstatic`,
  `bootstrap_admin` (creates `admin` with a one-time random password only if no active superuser exists). Runs with
  `OPNMANAGER_LOCAL=1`, `DJANGO_DEBUG=0`, `umask 077`. Safe to repeat.
- `scripts/run-local.sh`: same environment; re-runs `migrate`, `collectstatic`, `bootstrap_admin`, then starts the
  worker and Gunicorn on `OPNMANAGER_BIND` (default `127.0.0.1:8000`).

Upgrades are `git pull --ff-only` + both scripts. The Updates page shows "turned off" here.

## Modes

| Mode | Set | Signing key | HTTPS defaults |
|---|---|---|---|
| Development | `DJANGO_DEBUG=1` | generated `DATA_DIR/.local-secret` | off |
| Local server | `OPNMANAGER_LOCAL=1` (the scripts) | generated `DATA_DIR/.local-secret` | off unless `OPNMANAGER_HTTPS=1` |
| Production | `DJANGO_SECRET_KEY` + explicit `DJANGO_ALLOWED_HOSTS` (the LXC `env`) | from env | on |

Without one of the three, settings raise `ImproperlyConfigured`, so every `manage.py` command fails. Run management
commands on the LXC with the env loaded:
`sudo -u opnmanager bash -c 'set -a; . /srv/opnmanager/env; set +a; cd /srv/opnmanager/current && .venv/bin/python manage.py <command>'`.

## State (`DATA_DIR`)

`OPNMANAGER_DATA_DIR`, default the repo root (`/srv/opnmanager/data` on the LXC). Holds `db.sqlite3`, `.local-secret`
(local/debug modes only), `.credentials-key`, `.oidc-settings.json` and the `.device-write-<pk>.lock` files. Back up
the database **and** the credential key together: the key decrypts stored API credentials and the OIDC client secret.
On the LXC a Proxmox backup of the container covers everything, including `env`; the updater's own backups in
`backups/` are for rolling back an update and live on the same disk. Changing `OPNMANAGER_DATA_DIR` selects a
different database; it moves nothing.

Backup and restore of the database from the app or `manage.py backup` / `restore`: `fleet/backup.py` (module
docstring has the format and the restore sequence). A restore writes the previous database to `DATA_DIR/backups/`
and takes `DATA_DIR/.maintenance.lock` exclusively; `run_jobs` holds it shared while it claims and runs a job
(`locks.worker_slot`), so a restore never overlaps a device write. Restoring an older backup runs `manage.py
migrate` in a subprocess with `OPNMANAGER_DATA_DIR` pointed at a temporary copy, because the data migrations don't
pass a database alias.

SQLite fits the single-host design: the write lock is an `flock` on a local file, so several hosts or replicas would
need a shared database *and* a different lock ([decisions.md](decisions.md) #11, #12).

## Containers (later)

Not built yet, but nothing stands in the way: everything the app writes is in `DATA_DIR` (a `/data` volume), settings
come from the environment, and static files are collected at build time. A container setup would run the same image
twice (Gunicorn, and `manage.py run_jobs` as the single worker) against the same volume, migrate on start, set
`OPNMANAGER_IN_CONTAINER=1` (the Updates page then explains that updates come from pulling a new image instead of
offering to install) and write `REVISION.json` at build time so the page shows the version. Updating a container in
place from the app is deliberately not supported ([decisions.md](decisions.md) #22).

## Pitfalls

- Every device write (deploys, syncs, VIP, DHCP and interface-address changes) only queues a job; if the worker isn't
  running, the job page shows the job as stalled after 15 s.
- Gunicorn's 60 s timeout is why writes run in the worker; don't move a device write back into a request.
- `DJANGO_TRUST_PROXY=1` trusts `X-Forwarded-Proto`; only set it behind a proxy that strips client-supplied headers.
- OIDC settings are read at startup; restart after changing them in the UI (`systemctl restart opnmanager`).
- `update.sh` and `fleet/updates.py` share the `update/` file format (`request.json`, `status.json`); change both
  together. The sudoers rule must match `update.sh`'s `OPNMANAGER_*_CMD` defaults word for word.
- Keep `/healthz` cheap, unauthenticated and free of details: the updater decides rollback on it.
