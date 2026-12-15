"""Whole-database backup and restore, from the Backup & Restore page or `manage.py backup` / `restore`.

A backup is a zip with three members:

- `manifest.json`: format, version, creation time, the migrations the database had, row counts, and whether
  (and how) firewall API credentials are included.
- `db.sqlite3`: a consistent copy of the whole database (sqlite backup API), with sessions removed and the
  firewalls' encrypted API credentials blanked, then vacuumed so no freed page still holds them.
- `credentials.enc` (only with a passphrase): the firewalls' API keys and secrets, decrypted with this
  installation's credential key and re-encrypted with a key derived from the passphrase (scrypt + Fernet).

Restoring checks everything on a private copy first: the file is a valid backup, its migrations are all
known to this code (a backup from a newer version is refused), the passphrase opens the credentials. An
older backup is migrated forward in a subprocess against the copy. Only then, holding the maintenance lock
(no job running and the worker claims none) and every firewall's device-write lock, does it save the live
database to `DATA_DIR/backups/` and replace it in one sqlite backup step. Jobs that were queued or running
in the backup are marked interrupted, so a restored database never resumes a device write. Credentials are
re-encrypted with the target's own key, so the target keeps its `.credentials-key` and OIDC settings.
"""

import base64
import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import zipfile
from contextlib import ExitStack, closing
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken
from django.conf import settings
from django.db import connection
from django.db.migrations.loader import MigrationLoader
from django.utils import timezone

from .locks import device_write_lock, maintenance_lock
from .opnsense_errors import DeviceError

FORMAT = "opnmanager-backup"
VERSION = 1
SCRYPT = {"n": 2**15, "r": 8, "p": 1}
RESTORED_JOB_MESSAGE = (
    "This job was queued or running when the backup was made. It was not resumed after the restore; "
    "pull a fresh snapshot and review again."
)
MAX_DB_BYTES = 2 * 1024**3


class BackupError(Exception):
    """A backup could not be made or restored; the message says what was (not) changed."""


@dataclass
class RestoreResult:
    created_at: str
    migrated: bool
    credentials_restored: int
    credentials_note: str
    safety_copy: Path
    interrupted_jobs: int
    counts: dict = field(default_factory=dict)


def _derive(passphrase, salt, params):
    key = hashlib.scrypt(
        passphrase.encode(), salt=salt, n=params["n"], r=params["r"], p=params["p"], maxmem=128 * 1024**2, dklen=32
    )
    return Fernet(base64.urlsafe_b64encode(key))


def _work_dir():
    return tempfile.TemporaryDirectory(prefix=".backup-work-", dir=settings.DATA_DIR)


def _tables(db):
    return {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}


def _clear_sessions(db):
    if "django_session" in _tables(db):
        db.execute("DELETE FROM django_session")


def _counts(db):
    tables = {
        "firewalls": "fleet_firewall",
        "rules": "fleet_rule",
        "aliases": "fleet_alias",
        "logical interfaces": "fleet_logicalinterface",
        "snapshots": "fleet_snapshot",
        "user accounts": "auth_user",
    }
    existing = _tables(db)
    return {
        key: db.execute(f'SELECT COUNT(*) FROM "{table}"').fetchone()[0]
        for key, table in tables.items()
        if table in existing
    }


def _applied(db):
    return sorted([app, name] for app, name in db.execute("SELECT app, name FROM django_migrations"))


def create_backup(passphrase=""):
    """Return (filename, zip bytes, manifest) for the live database. With a passphrase, credentials are included."""
    from .credentials import get_credentials
    from .models import Firewall

    credentials, skipped = {}, []
    if passphrase:
        for firewall in Firewall.objects.exclude(encrypted_api_key="", encrypted_api_secret=""):
            try:
                key, secret = get_credentials(firewall)
            except DeviceError:
                skipped.append(firewall.name)
                continue
            credentials[str(firewall.pk)] = {"name": firewall.name, "key": key, "secret": secret}
    now = timezone.now()
    with _work_dir() as work:
        path = Path(work) / "db.sqlite3"
        connection.ensure_connection()
        with closing(sqlite3.connect(path)) as copy:
            connection.connection.backup(copy)
            _clear_sessions(copy)
            copy.execute("UPDATE fleet_firewall SET encrypted_api_key = '', encrypted_api_secret = ''")
            copy.commit()
            copy.execute("VACUUM")
            manifest = {
                "format": FORMAT,
                "version": VERSION,
                "created_at": now.isoformat(timespec="seconds"),
                "migrations": _applied(copy),
                "counts": _counts(copy),
                "credentials": "encrypted" if passphrase else "none",
                "credentials_skipped": skipped,
            }
        if passphrase:
            salt = os.urandom(16)
            manifest["kdf"] = {"name": "scrypt", "salt": base64.b64encode(salt).decode(), **SCRYPT}
            sealed = _derive(passphrase, salt, SCRYPT).encrypt(json.dumps(credentials).encode())
        archive = Path(work) / "backup.zip"
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as bundle:
            bundle.writestr("manifest.json", json.dumps(manifest, indent=2))
            bundle.write(path, "db.sqlite3")
            if passphrase:
                bundle.writestr("credentials.enc", sealed)
        data = archive.read_bytes()
    return f"opnmanager-backup-{now:%Y%m%d-%H%M%S}.zip", data, manifest


def _read_manifest(bundle):
    try:
        manifest = json.loads(bundle.read("manifest.json"))
    except (KeyError, ValueError) as exc:
        raise BackupError("This file is not an OPNmanager backup (no readable manifest). Nothing was changed.") from exc
    if not isinstance(manifest, dict) or manifest.get("format") != FORMAT:
        raise BackupError("This file is not an OPNmanager backup. Nothing was changed.")
    if not isinstance(manifest.get("version"), int) or manifest["version"] > VERSION:
        raise BackupError(
            "This backup was made by a newer OPNmanager version. Update this installation first. Nothing was changed."
        )
    return manifest


def _extract_database(bundle, target):
    try:
        info = bundle.getinfo("db.sqlite3")
    except KeyError as exc:
        raise BackupError("The backup has no database. Nothing was changed.") from exc
    if info.file_size > MAX_DB_BYTES:
        raise BackupError("The backup's database is larger than 2 GB. Nothing was changed.")
    with bundle.open(info) as source, open(target, "xb", opener=lambda p, f: os.open(p, f, 0o600)) as out:
        shutil.copyfileobj(source, out)


def _check_database(path):
    try:
        with closing(sqlite3.connect(f"file:{path}?mode=ro", uri=True)) as db:
            if db.execute("PRAGMA quick_check").fetchone()[0] != "ok":
                raise BackupError("The backup's database is damaged. Nothing was changed.")
            if not {"django_migrations", "fleet_firewall"} <= _tables(db):
                raise BackupError("The backup's database is not an OPNmanager database. Nothing was changed.")
            applied = {tuple(row) for row in _applied(db)}
    except sqlite3.DatabaseError as exc:
        raise BackupError("The backup's database can't be read. Nothing was changed.") from exc
    graph = MigrationLoader(None, ignore_no_migrations=True).graph
    known = set(graph.nodes)
    unknown = sorted(applied - known)
    if unknown:
        names = ", ".join(f"{app}.{name}" for app, name in unknown[:5])
        raise BackupError(
            f"This backup was made by a newer OPNmanager version (unknown migrations: {names}). "
            "Update this installation first. Nothing was changed."
        )
    return bool(known - applied)


def _migrate(work):
    env = {**os.environ, "OPNMANAGER_DATA_DIR": str(work)}
    command = [sys.executable, str(Path(settings.BASE_DIR) / "manage.py"), "migrate", "--noinput", "-v", "0"]
    try:
        result = subprocess.run(command, env=env, capture_output=True, text=True, timeout=600, check=False)
    except subprocess.TimeoutExpired as exc:
        raise BackupError("Upgrading the backup's database took too long. Nothing was changed.") from exc
    if result.returncode:
        raise BackupError(
            "The backup's database could not be upgraded to this version; see the server log. Nothing was changed."
        )


def _restore_credentials(bundle, manifest, passphrase, db):
    """Re-encrypt the backup's credentials with this installation's key. Returns (count, note)."""
    from .credentials import cipher

    if manifest.get("credentials") != "encrypted":
        return 0, "The backup has no firewall API credentials; enter them again or use environment variables."
    if not passphrase:
        return 0, "Firewall API credentials were not restored because no passphrase was given."
    try:
        kdf = manifest["kdf"]
        box = _derive(passphrase, base64.b64decode(kdf["salt"]), kdf)
        credentials = json.loads(box.decrypt(bundle.read("credentials.enc")))
    except InvalidToken as exc:
        raise BackupError("The passphrase does not open this backup's credentials. Nothing was changed.") from exc
    except (KeyError, ValueError, TypeError) as exc:
        raise BackupError("The backup's credentials are damaged. Nothing was changed.") from exc
    try:
        local = cipher()
    except DeviceError as exc:
        raise BackupError(f"{exc} Nothing was changed.") from exc
    count = 0
    for pk, entry in credentials.items():
        updated = db.execute(
            "UPDATE fleet_firewall SET encrypted_api_key = ?, encrypted_api_secret = ? WHERE id = ?",
            (local.encrypt(entry["key"].encode()).decode(), local.encrypt(entry["secret"].encode()).decode(), int(pk)),
        ).rowcount
        count += updated
    note = f"Restored API credentials for {count} firewall{'s' if count != 1 else ''}."
    if manifest.get("credentials_skipped"):
        note += (
            " Not included (unreadable when the backup was made): " + ", ".join(manifest["credentials_skipped"]) + "."
        )
    return count, note


def _prepare(db):
    """Make the restored copy safe to go live: no sessions, no job that could resume a device write."""
    _clear_sessions(db)
    return db.execute(
        "UPDATE fleet_devicejob SET status = 'interrupted', message = ?, finished_at = ? "
        "WHERE status IN ('queued', 'running')",
        (RESTORED_JOB_MESSAGE, timezone.now().isoformat(sep=" ")),
    ).rowcount


def _firewall_ids(db):
    return {row[0] for row in db.execute("SELECT id FROM fleet_firewall")}


def safety_copy_path():
    folder = settings.DATA_DIR / "backups"
    folder.mkdir(mode=0o700, exist_ok=True)
    return folder / f"pre-restore-{timezone.now():%Y%m%d-%H%M%S-%f}.sqlite3"


def restore_backup(upload, passphrase="", actor=""):
    """Replace the whole live database with the backup in `upload` (a path or binary file object)."""
    from .models import AuditEvent, Firewall

    if connection.in_atomic_block:
        raise BackupError("A restore can't run inside a database transaction. Nothing was changed.")
    with _work_dir() as work:
        work = Path(work)
        try:
            bundle = zipfile.ZipFile(upload)
        except (zipfile.BadZipFile, OSError) as exc:
            raise BackupError("This file is not an OPNmanager backup (not a zip file). Nothing was changed.") from exc
        with bundle:
            manifest = _read_manifest(bundle)
            path = work / "db.sqlite3"
            _extract_database(bundle, path)
            needs_migration = _check_database(path)
            if needs_migration:
                _migrate(work)
            with closing(sqlite3.connect(path)) as db:
                restored, note = _restore_credentials(bundle, manifest, passphrase, db)
                interrupted = _prepare(db)
                counts = _counts(db)
                backup_ids = _firewall_ids(db)
                db.commit()
        live_ids = set(Firewall.objects.values_list("pk", flat=True))
        with ExitStack() as locks:
            try:
                locks.enter_context(maintenance_lock())
                for pk in sorted(live_ids | backup_ids):
                    locks.enter_context(device_write_lock(pk, "A database restore"))
            except DeviceError as exc:
                raise BackupError(str(exc)) from exc
            safety = safety_copy_path()
            connection.ensure_connection()
            with closing(sqlite3.connect(safety)) as out:
                connection.connection.backup(out)
            safety.chmod(0o600)
            with closing(sqlite3.connect(path)) as source:
                source.backup(connection.connection)
            connection.close()
    AuditEvent.objects.create(
        actor=actor,
        action="backup.restored",
        detail=f"Backup from {manifest.get('created_at', 'unknown time')}; previous database saved as {safety.name}",
    )
    return RestoreResult(
        created_at=manifest.get("created_at", ""),
        migrated=needs_migration,
        credentials_restored=restored,
        credentials_note=note,
        safety_copy=safety,
        interrupted_jobs=interrupted,
        counts=counts,
    )
