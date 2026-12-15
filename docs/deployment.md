# Running and deploying OPNmanager

How the app is started, what processes it needs, and where its state lives. Operator-facing steps (first sign-in,
LAN listening, upgrades, troubleshooting pulls) are in the root [README.md](../README.md); this page explains what the
scripts do and what to keep in mind when changing them.

## Processes

| Process | Started by | Does |
|---|---|---|
| Web | `scripts/run-local.sh` → Gunicorn `config.wsgi`, 1 worker × 2 threads, `--timeout 60` | Pages, plans, pulls, inventory refreshes, firmware requests; *enqueues* device writes |
| Job worker | `scripts/run-local.sh` → `manage.py run_jobs` (background, stopped by the script's `trap`) | Runs `DeviceJob`s one at a time: rule deploys, definition syncs, VIP apply/delete, DHCP reservation syncs, interface-address pushes ([device-writes.md](device-writes.md)) |
| Dev server | `DJANGO_DEBUG=1 manage.py runserver` | Development only; start `run_jobs` in a second terminal or deploys stay queued |

Exactly one `run_jobs` per data directory: on start it marks every `running` job `interrupted`
(`jobs.recover_interrupted`), so a second worker would interrupt the first one's job. `claim_next` itself is safe with
several workers. `run_jobs --once` drains the queue and exits.

No Celery/Redis, no Node build, no external database. Static files are collected to `staticfiles/` (or
`OPNMANAGER_STATIC_ROOT`) and served by WhiteNoise.

## Scripts

- `scripts/setup-local.sh`: creates `.venv`, installs `requirements.txt`, `migrate`, `collectstatic`,
  `bootstrap_admin` (creates `admin` with a one-time random password only if no active superuser exists). Runs with
  `OPNMANAGER_LOCAL=1`, `DJANGO_DEBUG=0`, `umask 077`. Safe to repeat.
- `scripts/run-local.sh`: same environment; re-runs `migrate`, `collectstatic`, `bootstrap_admin`, then starts the
  worker and Gunicorn on `OPNMANAGER_BIND` (default `127.0.0.1:8000`).

Upgrades are `git pull --ff-only` + both scripts; migrations must therefore be additive and safe on existing data
(`fleet/test_features.py::MigrationUpgradeTests`).

## Modes

| Mode | Set | Signing key | HTTPS defaults |
|---|---|---|---|
| Development | `DJANGO_DEBUG=1` | generated `DATA_DIR/.local-secret` | off |
| Local server | `OPNMANAGER_LOCAL=1` (the scripts) | generated `DATA_DIR/.local-secret` | off unless `OPNMANAGER_HTTPS=1` |
| Production | `DJANGO_SECRET_KEY` + explicit `DJANGO_ALLOWED_HOSTS` | from env | on |

Without one of the three, settings raise `ImproperlyConfigured`, so every `manage.py` command fails. All variables:
[auth-and-secrets.md](auth-and-secrets.md#environment-read-in-configsettingspy-no-dotenv-loading).

## State (`DATA_DIR`)

`OPNMANAGER_DATA_DIR`, default the repo root. Holds `db.sqlite3`, `.local-secret`, `.credentials-key`,
`.oidc-settings.json` and the `.device-write-<pk>.lock` files. Back up the database **and** both keys together: the
credential key decrypts stored API credentials and the OIDC client secret. Changing `OPNMANAGER_DATA_DIR` selects a
different database; it moves nothing.

Backup and restore of the database from the app or `manage.py backup` / `restore`: `fleet/backup.py` (module
docstring has the format and the restore sequence). A restore writes the previous database to `DATA_DIR/backups/`
and takes `DATA_DIR/.maintenance.lock` exclusively; `run_jobs` holds it shared while it claims and runs a job
(`locks.worker_slot`), so a restore never overlaps a device write. Restoring an older backup runs `manage.py
migrate` in a subprocess with `OPNMANAGER_DATA_DIR` pointed at a temporary copy, because the data migrations don't
pass a database alias.

SQLite fits the single-host design: the write lock is an `flock` on a local file, so several hosts or replicas would
need a shared database *and* a different lock ([decisions.md](decisions.md) #11, #12).

## Not included yet

No container image, reverse-proxy config, rate limiting, scheduled pulls or HA. The README's "Checks and deployment
notes" lists what production still needs.

## Pitfalls

- Every device write (deploys, syncs, VIP, DHCP and interface-address changes) only queues a job; if the worker isn't running, the job page shows the job
  as stalled after 15 s.
- Gunicorn's 60 s timeout is why writes run in the worker; don't move a device write back into a request.
- `DJANGO_TRUST_PROXY=1` trusts `X-Forwarded-Proto`; only set it behind a proxy that strips client-supplied headers.
- OIDC settings are read at startup; restart after changing them in the UI.
