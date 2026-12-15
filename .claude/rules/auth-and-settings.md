---
paths:
  - "config/**"
  - "fleet/auth.py"
  - "fleet/accounts.py"
  - "fleet/middleware.py"
  - "fleet/oidc_storage.py"
  - "fleet/context.py"
  - "fleet/management/commands/bootstrap_admin.py"
  - "scripts/**"
  - "deploy/**"
  - "fleet/updates.py"
  - "fleet/update_views.py"
---

# Auth and settings rules

Read `docs/auth-and-secrets.md` (and `docs/deployment.md` for the scripts and run modes) before changing these files.

- Settings come from environment variables only (no dotenv). Production without
  `DJANGO_SECRET_KEY` must keep failing unless `DJANGO_DEBUG=1` or `OPNMANAGER_LOCAL=1`.
- OIDC accounts bind to issuer + subject; never link or authorize by email; never grant privileges
  from provider claims. Keep all token checks in `SubjectOIDCBackend`.
- OIDC config is loaded at startup from `DATA_DIR/.oidc-settings.json` (UI) over env; changes need a
  restart. Secrets are Fernet-encrypted with the credential key and write-only in forms.
- Files written to `DATA_DIR` are created 0600; keys stay out of the database.
- `bootstrap_admin` must never reset or promote an existing account.
- `scripts/*.sh` must stay safe to repeat (upgrades re-run them) and keep `umask 077`.
- `deploy/bootstrap.sh` must stay safe to repeat and never overwrite an existing `env`, key or database.
  `deploy/update.sh` must keep: stop the worker and take the maintenance lock before backup/migrate, back up before migrating, switch back and
  restore on a failed health check, and never touch `env` or `data/` otherwise. Keep `deploy/sudoers` in step with
  its `OPNMANAGER_*_CMD` defaults, and `fleet/updates.py` in step with its `update/` file format. Run
  `shellcheck deploy/*.sh scripts/*.sh`.
- The web app never runs git, pip or systemctl; Settings › Updates stays superuser-only.
