# Architecture

OPNmanager is a single Django project that keeps the **intended** firewall policy for a fleet
of OPNsense devices, compares it to **observed** device snapshots, and writes reviewed changes
to one device at a time through the OPNsense MVC API.

## Core idea: desired state vs observed state

```
 Manager DB (desired)            Device (observed)
 Rule, Alias, InterfaceGroup,    Snapshot.data  <── OPNsenseClient.snapshot() (pull)
 Category, LogicalInterface,                    <── uploaded JSON (import)
 InterfaceMapping, scopes
          │                             │
          └──────► reconcile.plan_for(firewall) ◄┘   pure, read-only
                         │
          items (statuses) + operations (payloads)
                         │
     review page shows plan + approval_sha256 (digest of the plan dict)
                         │
     POST enqueues DeviceJob ──► run_jobs worker ──► execute_* under device_write_lock
                         │
     re-plan & compare digest ─ preflight re-read & semantic compare ─ write ─ apply
                         │
     read back & verify ─ store new Snapshot ─ AuditEvent
```

Nothing writes a device without (1) a human-reviewed plan digest, (2) a fresh device re-read
showing nothing changed since the snapshot, (3) the per-firewall write lock, and
(4) a readback check afterwards. See [device-writes.md](device-writes.md).

## Layers and where things live

| Layer | Files | Rule of thumb |
|---|---|---|
| Settings/URLs | `config/settings.py`, `config/urls.py` | All config from env vars ([auth-and-secrets.md](auth-and-secrets.md)); every route is in `urls.py`. |
| Views | `views.py`, `management_views.py`, `interface_views.py`, `ipam_views.py`, `caddy_views.py` | Read, plan, review, enqueue. Never write a device inside a request (except firmware requests, which only queue a firewall task). See [ui.md](ui.md). |
| Editors | `admin.py`, `forms.py`, `choices.py`, `rule_filters.py`, `templatetags/icons.py` | CRUD lives in a restyled Django admin, opened as dialogs over the page (`OpnDialogAdmin`); `RuleAdmin` hosts the rule dialog and bulk edit. |
| Planning (pure) | `reconcile.py`, `rule_identity.py`, `dependencies.py`, `alias_patterns.py`, `snapshot_compare.py`, `sorting.py` | No device calls, no DB writes, deterministic output. See [planning.md](planning.md). |
| Addressing | `ipam.py` (pure), `ipam_checks.py` | Address templates, DNS options, DHCP scope rendering (preview only), overlap warnings. See [ipam.md](ipam.md). |
| Device writes | `deployment.py`, `definition_sync.py`, `alias_sync.py`, `system_management.py` (VIPs), `dhcp.py` (reservations), `interface_push.py`, `caddy.py`, `jobs.py`, `locks.py` | Digest → lock → preflight → write → readback → snapshot + audit. See [device-writes.md](device-writes.md). |
| Device HTTP | `opnsense.py`, `opnsense_errors.py` | The only code that talks to firewalls. See [opnsense-client.md](opnsense-client.md). |
| Import/mappings | `import_rules.py`, `mappings.py` | Lossless, all-or-nothing adoption; explicit mappings. See [import-and-mappings.md](import-and-mappings.md). |
| Auth/secrets | `auth.py`, `accounts.py`, `middleware.py`, `oidc_storage.py`, `credentials.py`, `context.py` | See [auth-and-secrets.md](auth-and-secrets.md). |
| Models | `models.py`, `retention.py` (snapshot pruning via a `post_save` signal wired in `apps.py`) | See [data-model.md](data-model.md). |
| Commands | `management/commands/`: `run_jobs`, `bootstrap_admin`, `plan`, `sync_aliases`, `seed_demo` | |
| Frontend | `templates/` (`base.html`, `sidebar.html`, `shell_head.html`, `fleet/*`, `admin/*`), `static/` | Vanilla JS, no build. See [ui.md](ui.md). |
| Tests | `test_*.py`, `tests.py`; `testing.py` (runner + `make_rule`, not a test module) | See [testing.md](testing.md). |

## Where UI pages come from

- **Read/plan/deploy pages** are plain Django views in `views.py`, `management_views.py`,
  `interface_views.py`, routed in `config/urls.py`.
- **Editing** firewalls, rules, aliases, groups, categories, firewall groups, DNS profiles and
  VIPs happens in **Django admin** (`/admin/fleet/...`) with custom forms from `forms.py` and a
  restyled admin shell. The rule list is the custom grid at `/rules/`; the admin rule
  changelist redirects there and the rule add/change form is framed into it as a modal.
  Details: [ui.md](ui.md).

## Key flows (entry points)

| Flow | Entry point | Core logic |
|---|---|---|
| Pull snapshot | `views.pull_snapshot` | `OPNsenseClient.snapshot`, `mappings.apply_default_mappings` |
| Drift report | `views.dashboard`, `views.firewall_detail` | `reconcile.plan_for` |
| Review & deploy | `views.deploy_rules` (GET/POST) | `deployment.combined_plan` → job → `deployment.execute_combined` |
| Definitions only | `views.sync_definitions` | `definition_sync.definition_plan` → job → `execute_definition_plan` |
| Alias CLI | `manage.py sync_aliases` | `alias_sync` |
| Import rules | `views.adopt_rules` | `import_rules.import_rules` |
| Map interfaces | `interface_views.save_mappings` | atomic bulk mapping replace |
| VIP apply/delete | `management_views.review_vip` / `delete_vip` (signed review → job) | `system_management.execute_vip_apply` / `execute_vip_delete` |
| Firmware | `management_views.firmware_task` | `system_management.firmware_action` |
| Deploy all firewalls | `views.deploy_all` | one `combined_plan` + job per checked firewall |
| DHCP reservations | `ipam_views.read_dhcp` / `sync_reservations` (job) | `dhcp.refresh_dhcp`, `dhcp.execute_reservation_sync` |
| Backup / restore | `management_views.backup_restore`, `manage.py backup` / `restore` | `backup.create_backup`, `backup.restore_backup` |
| Caddy domains | `caddy_views.read_caddy` / `import_domains` / `sync_caddy` (job) | `caddy.refresh_caddy`, `import_domains`, `execute_caddy_sync` |
| Push interface addresses | `ipam_views.push_addresses` (signed review → job) | `interface_push.review` / `execute` |

## Runtime characteristics

- **Web**: Gunicorn (`config.wsgi`), 1 worker × 2 threads (`opnmanager.service` on the LXC, `scripts/run-local.sh` locally). Views plan, render reviews,
  pull snapshots and *enqueue* writes. Pulls, inventory refreshes and firmware requests run synchronously in the
  request.
- **Worker**: `manage.py run_jobs` runs `DeviceJob`s (rule deploys, definition syncs, VIP apply/delete, DHCP
  reservation syncs, interface-address pushes, Caddy syncs) one at a time.
  Exactly one worker per data directory; on start it marks leftover `running` jobs `interrupted`.
- **Updates**: `deploy/update.sh`, run by systemd when Settings › Updates writes a request (`fleet/updates.py`);
  release folders with automatic rollback. See [deployment.md](deployment.md).
- **Storage**: SQLite at `DATA_DIR/db.sqlite3` (`OPNMANAGER_DATA_DIR`, default the repo root). Lock files, the signing
  key, the credential key and OIDC settings live there too. Single-host by design. See [deployment.md](deployment.md).
- No Celery/Redis, no Node build, no external DB. Static files: WhiteNoise. Single organization: permissions are
  fleet-wide Django permissions, not multi-tenant.
