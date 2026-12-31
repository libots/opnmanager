# OPNmanager

Central policy manager for a fleet of OPNsense firewalls: Django 5.2 (one app, `fleet/`), server-rendered templates
with small vanilla-JS files (no build step), SQLite, and a DB-backed job worker. It holds the intended firewall policy,
diffs it against pulled device snapshots, and pushes reviewed changes through the OPNsense MVC API. It also plans
per-site addressing (IPAM, DHCP scopes, reservations). Python 3.12.
Operator manual (features, setup, required OPNsense API privileges): `README.md`. Developer docs: `docs/`.

## Start every task here (avoid full-repo exploration)

1. Open `docs/README.md` and read only the doc(s) for your area. `docs/architecture.md` maps every flow to
   its entry function.
2. Jump straight to the named module/function; grep instead of reading large files whole (`test_ipam.py` ~1.2k lines,
   `models.py` ~1.3k, `ipam.py` ~950, `ipam_views.py` and `forms.py` ~900 each, `test_deployment.py` ~770,
   `admin.py` and `views.py` ~710 each, `opn-select.js` ~630).
3. Path-specific rules in `.claude/rules/` load automatically when you touch planning, device writes, the OPNsense
   client, import/mappings, addressing, UI, models, settings/auth or tests.
4. Verify against the code before relying on a doc for a risky change; fix the doc if it's wrong.

## Layout

```
config/            settings (env-driven, see docs/auth-and-secrets.md), urls.py (every route), wsgi
fleet/             the only app
  models.py        all models                                       → docs/data-model.md
  reconcile.py     planner: Policy cache, plan_for(), canonical()   → docs/planning.md
  rule_identity.py dependencies.py alias_patterns.py snapshot_compare.py  (pure planning helpers)
  deployment.py    rule + combined plans, savepoint/rollback execution → docs/device-writes.md
  definition_sync.py alias_sync.py   alias/group/category syncs; alias_sync.digest() hashes every plan
  jobs.py locks.py DeviceJob queue for the run_jobs worker; per-firewall flock
  opnsense.py      OPNsenseClient: the only HTTP client to devices  → docs/opnsense-client.md
  import_rules.py mappings.py interface_views.py  rule adoption, logical-interface mappings → docs/import-and-mappings.md
  system_management.py management_views.py  inventory, firmware, VIPs, DNS → docs/system-management.md
  ipam.py ipam_checks.py  address templates, DHCP scope rendering (pure), overlap warnings → docs/ipam.md
  dhcp.py interface_push.py ipam_views.py  reservations/leases (Dnsmasq/Kea), interface-address push, Addressing pages
  caddy.py caddy_values.py caddy_views.py  Caddy reverse proxy (os-caddy) domains, handlers, access lists → docs/caddy.md
  views.py admin.py forms.py rule_filters.py  pages, Django-admin editors (OpnDialogAdmin), rule dialog/grid → docs/ui.md
  auth.py credentials.py oidc_storage.py accounts.py middleware.py  login, OIDC, secrets → docs/auth-and-secrets.md
  backup.py        whole-database backup/restore (zip, passphrase-sealed credentials) → docs/deployment.md
  management/commands/  run_jobs, bootstrap_admin, plan, sync_aliases, seed_demo, backup, restore
  test_*.py tests.py    Django TestCase suite; testing.py = runner + make_rule() → docs/testing.md
templates/ static/ shell, fleet pages, admin overrides; app.css, opn-dialog.js, rules.js, opn-select.js, ipam.js, icons/
scripts/           setup-local.sh, run-local.sh (migrate, worker, Gunicorn)  → docs/deployment.md
deploy/            LXC install: bootstrap.sh, update.sh (self-update, rollback), systemd/, sudoers, Caddyfile
                   (fleet/updates.py + update_views.py = Settings › Updates page and /healthz)
examples/          snapshot.json: the normalized snapshot import format
```

## Commands

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt ruff==0.17.6   # first time
export DJANGO_DEBUG=1                                        # required locally (or OPNMANAGER_LOCAL=1), else no start
.venv/bin/python manage.py migrate && .venv/bin/python manage.py seed_demo && .venv/bin/python manage.py runserver
.venv/bin/python manage.py run_jobs                          # job worker: every device write (deploys, syncs, VIPs, DHCP, Caddy)
.venv/bin/python manage.py test fleet.test_<area>            # while iterating
.venv/bin/python manage.py test                              # full suite before pushing (~40 s)
.venv/bin/ruff format --check . && .venv/bin/ruff check .   # style + lint (pyproject.toml); ruff format . to fix
.venv/bin/python manage.py makemigrations --check --dry-run
```

CI (`.github/workflows/test.yml`, Python 3.12): ruff format check, ruff lint, shellcheck (`deploy/`, `scripts/`), tests,
missing-migration check.
Dependencies are pinned in `requirements.txt`; vendored assets are listed in `THIRD_PARTY.md`.

## Conventions

- No device write without: reviewed `approval_sha256` match → `device_write_lock` → preflight re-read showing no
  change → write → readback verify → new `Snapshot` + `AuditEvent`s. Never auto-retry writes, never delete device
  objects that weren't explicitly selected, never disable TLS verification.
- Planning is pure and deterministic (plan dicts are hashed). Errors empty `operations`; non-blocking notes go in
  `warnings`.
- Missing interfaces, groups or addresses narrow or skip a rule on that firewall, never widen it.
- Imports are lossless and all-or-nothing: a setting the manager can't represent refuses the rule.
- Device identity is the `[om:<12 hex>]` description suffix (rules: `Rule.id`; aliases/groups: `uid`).
- Never put secrets or raw device responses in messages, plans or audit details.
- Views: `login_required` + `permission_required(..., raise_exception=True)`; POST for changes.
- Keep the UI faithful to OPNsense (labels, field order, behavior, dialog layout). Edit in a dialog over the page and
  refresh in place (`admin.OpnDialogAdmin`, `static/opn-dialog.js`; see `docs/ui.md`). Vanilla JS, no new
  dependencies without a strong reason.
- User-facing messages are complete, actionable sentences that say what was (not) changed.
- Model changes need a migration (CI checks). Ruff: line length 120, double quotes, rules E/F/W/I/B/UP.
- Tests never contact a device: mock `OPNsenseClient` with `unittest.mock.Mock`, bind rules with
  `fleet.testing.make_rule`.
- Commits: short imperative subject describing the user-visible change; tests in the same commit.
- When behavior described in `README.md` (operator manual) or `docs/` / `.claude/rules/` (developer) changes, update
  it in the same commit.

## Things that bite

See `docs/pitfalls.md`. Top ones: any change to a plan dict's contents or order changes `approval_sha256` and
invalidates pending reviews (keep plans sorted and timestamp-free); public `execute_*` take the write lock and inner
`_execute_*` don't, so never nest them (flock blocks the same process); deploys only queue a job, so nothing happens
without `run_jobs`; use one shared `Policy()` per request (a test caps the query count); every snapshot value is a
string; firewalls have a user-chosen order (`Firewall.position`), so never `order_by("name")` them.
