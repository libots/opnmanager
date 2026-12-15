import io
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import zipfile
from contextlib import closing
from pathlib import Path

from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TransactionTestCase

from .backup import BackupError, create_backup, restore_backup
from .credentials import encrypt_credentials, get_credentials
from .jobs import run_pending
from .locks import maintenance_lock, worker_slot
from .models import AuditEvent, DeviceJob, Firewall, LogicalInterface, Rule
from .testing import make_rule

PASSPHRASE = "correct horse battery"


def _rewrite_database(data, change):
    """Return the backup zip `data` with `change(sqlite_connection)` applied to its database."""
    with tempfile.TemporaryDirectory() as work:
        source = zipfile.ZipFile(io.BytesIO(data))
        path = Path(work) / "db.sqlite3"
        path.write_bytes(source.read("db.sqlite3"))
        with closing(sqlite3.connect(path)) as db:
            change(db)
            db.commit()
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w") as bundle:
            for name in source.namelist():
                bundle.writestr(name, path.read_bytes() if name == "db.sqlite3" else source.read(name))
    return out.getvalue()


class BackupRestoreTests(TransactionTestCase):
    def setUp(self):
        self.firewall = Firewall.objects.create(name="edge", base_url="https://fw.test", credential_prefix="EDGE")
        encrypt_credentials(self.firewall, "api-key-value", "api-secret-value")
        self.firewall.save()
        self.lan = LogicalInterface.objects.create(name="LAN")
        self.rule = make_rule(self.lan, name="Allow LAN", sequence=10)

    def test_backup_leaves_credentials_out_of_the_database(self):
        _, data, manifest = create_backup(PASSPHRASE)
        bundle = zipfile.ZipFile(io.BytesIO(data))
        self.assertEqual(manifest["credentials"], "encrypted")
        self.assertEqual(sorted(bundle.namelist()), ["credentials.enc", "db.sqlite3", "manifest.json"])
        raw = bundle.read("db.sqlite3")
        self.assertNotIn(self.firewall.encrypted_api_key.encode(), raw)
        self.assertNotIn(b"api-key-value", raw)
        self.assertNotIn(b"api-key-value", bundle.read("credentials.enc"))

        _, data, manifest = create_backup()
        self.assertEqual(manifest["credentials"], "none")
        self.assertNotIn("credentials.enc", zipfile.ZipFile(io.BytesIO(data)).namelist())

    def test_restore_replaces_data_and_reencrypts_credentials(self):
        DeviceJob.objects.create(firewall=self.firewall, kind=DeviceJob.RULES_DEPLOY, actor="test")
        _, data, _ = create_backup(PASSPHRASE)
        Rule.objects.all().delete()
        Firewall.objects.create(name="other", base_url="https://other.test", credential_prefix="OTHER")
        # The target installation has its own credential key; the backup's credentials are re-encrypted with it.
        (settings.DATA_DIR / ".credentials-key").unlink()

        result = restore_backup(io.BytesIO(data), PASSPHRASE, actor="tester")

        self.assertEqual(list(Rule.objects.values_list("name", flat=True)), ["Allow LAN"])
        self.assertEqual(list(Firewall.objects.values_list("name", flat=True)), ["edge"])
        self.assertEqual(get_credentials(Firewall.objects.get()), ("api-key-value", "api-secret-value"))
        self.assertEqual(result.credentials_restored, 1)
        self.assertEqual(result.interrupted_jobs, 1)
        self.assertEqual(DeviceJob.objects.get().status, DeviceJob.INTERRUPTED)
        self.assertEqual(run_pending(), [])
        self.assertTrue(result.safety_copy.exists())
        self.assertEqual(oct(result.safety_copy.stat().st_mode & 0o777), "0o600")
        self.assertTrue(AuditEvent.objects.filter(action="backup.restored", actor="tester").exists())

    def test_restore_without_passphrase_leaves_credentials_empty(self):
        _, data, _ = create_backup(PASSPHRASE)
        result = restore_backup(io.BytesIO(data))
        firewall = Firewall.objects.get()
        self.assertEqual((firewall.encrypted_api_key, firewall.encrypted_api_secret), ("", ""))
        self.assertEqual(result.credentials_restored, 0)
        self.assertIn("no passphrase", result.credentials_note)

    def test_wrong_passphrase_changes_nothing(self):
        _, data, _ = create_backup(PASSPHRASE)
        Rule.objects.all().delete()
        folder = settings.DATA_DIR / "backups"
        before = set(folder.iterdir()) if folder.exists() else set()
        with self.assertRaisesMessage(BackupError, "passphrase does not open"):
            restore_backup(io.BytesIO(data), "wrong passphrase!")
        self.assertFalse(Rule.objects.exists())
        self.assertEqual(set(folder.iterdir()) if folder.exists() else set(), before)

    def test_refuses_files_that_are_not_backups(self):
        with self.assertRaisesMessage(BackupError, "not a zip file"):
            restore_backup(io.BytesIO(b"not a zip"))
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w") as bundle:
            bundle.writestr("manifest.json", json.dumps({"format": "something-else"}))
        with self.assertRaisesMessage(BackupError, "not an OPNmanager backup"):
            restore_backup(io.BytesIO(out.getvalue()))

    def test_refuses_backup_from_newer_version(self):
        _, data, _ = create_backup()
        data = _rewrite_database(
            data,
            lambda db: db.execute(
                "INSERT INTO django_migrations (app, name, applied) VALUES ('fleet', '9999_future', '2030-01-01')"
            ),
        )
        with self.assertRaisesMessage(BackupError, "newer OPNmanager version (unknown migrations: fleet.9999_future)"):
            restore_backup(io.BytesIO(data))
        self.assertTrue(Rule.objects.exists())

    def test_refused_while_a_job_is_running(self):
        _, data, _ = create_backup()
        Rule.objects.all().delete()
        with worker_slot() as free:
            self.assertTrue(free)
            with self.assertRaisesMessage(BackupError, "A device job is running"):
                restore_backup(io.BytesIO(data))
        self.assertFalse(Rule.objects.exists())

    def test_refused_while_a_firewall_write_is_in_progress(self):
        from .locks import device_write_lock

        _, data, _ = create_backup()
        with device_write_lock(self.firewall.pk, "Rule deployment"):
            with self.assertRaisesMessage(BackupError, "Rule deployment is already running"):
                restore_backup(io.BytesIO(data))

    def test_worker_claims_nothing_during_a_restore(self):
        job = DeviceJob.objects.create(firewall=self.firewall, kind=DeviceJob.RULES_DEPLOY, actor="test")
        with maintenance_lock():
            self.assertEqual(run_pending(), [])
        job.refresh_from_db()
        self.assertEqual(job.status, DeviceJob.QUEUED)

    def test_older_backup_is_upgraded(self):
        with tempfile.TemporaryDirectory() as work:
            env = {**os.environ, "OPNMANAGER_DATA_DIR": work}
            manage = [sys.executable, str(Path(settings.BASE_DIR) / "manage.py")]
            subprocess.run([*manage, "migrate", "-v", "0"], env=env, check=True)
            subprocess.run([*manage, "migrate", "fleet", "0024", "-v", "0"], env=env, check=True)
            db_path = Path(work) / "db.sqlite3"
            with closing(sqlite3.connect(db_path)) as db:
                values = {
                    "name": "legacy",
                    "base_url": "https://legacy.test",
                    "credential_prefix": "LEGACY",
                    "enabled": 1,
                    "position": 1,
                    "site_domain": "legacy.example",
                }
                columns = [row[1] for row in db.execute("PRAGMA table_info(fleet_firewall)") if row[1] != "id"]
                types = {row[1]: row[2] for row in db.execute("PRAGMA table_info(fleet_firewall)")}
                row = [values.get(c, 0 if types[c] in ("bool", "integer", "bigint") else "") for c in columns]
                db.execute(
                    f"INSERT INTO fleet_firewall ({', '.join(columns)}) VALUES ({', '.join('?' * len(columns))})", row
                )
                db.commit()
            out = io.BytesIO()
            with zipfile.ZipFile(out, "w") as bundle:
                bundle.writestr("manifest.json", json.dumps({"format": "opnmanager-backup", "version": 1}))
                bundle.write(db_path, "db.sqlite3")
        result = restore_backup(io.BytesIO(out.getvalue()))
        self.assertTrue(result.migrated)
        self.assertEqual(list(Firewall.objects.values_list("name", flat=True)), ["legacy"])
        from .models import DnsBaseValue

        self.assertEqual(DnsBaseValue.objects.get(base__name="domain").value, "legacy.example")


class BackupPageTests(TransactionTestCase):
    def setUp(self):
        self.admin = get_user_model().objects.create_superuser("backup-admin", password="Test-only-password-1")
        Firewall.objects.create(name="edge", base_url="https://fw.test", credential_prefix="EDGE")

    def test_superuser_only(self):
        user = get_user_model().objects.create_user("viewer", password="Test-only-password-2")
        self.client.force_login(user)
        response = self.client.get("/settings/backup/")
        self.assertNotEqual(response.status_code, 200)

    def test_download_and_restore(self):
        self.client.force_login(self.admin)
        self.assertContains(self.client.get("/settings/backup/"), "Download backup")
        response = self.client.post(
            "/settings/backup/",
            {"download": "1", "backup-passphrase": "short", "backup-confirm_passphrase": "short"},
        )
        self.assertContains(response, "at least 12 characters")
        response = self.client.post("/settings/backup/", {"download": "1"})
        self.assertEqual(response["Content-Type"], "application/zip")
        self.assertIn('attachment; filename="opnmanager-backup-', response["Content-Disposition"])
        data = response.content

        Firewall.objects.all().delete()
        upload = SimpleUploadedFile("backup.zip", data, content_type="application/zip")
        response = self.client.post("/settings/backup/", {"restore": "1", "restore-backup": upload})
        self.assertContains(response, "This field is required")  # the confirmation box
        self.assertFalse(Firewall.objects.exists())

        upload = SimpleUploadedFile("backup.zip", data, content_type="application/zip")
        response = self.client.post(
            "/settings/backup/", {"restore": "1", "restore-backup": upload, "restore-confirm": "on"}
        )
        self.assertContains(response, "was restored")
        self.assertEqual(list(Firewall.objects.values_list("name", flat=True)), ["edge"])
        # Everyone is signed out, including the person who restored.
        self.assertEqual(self.client.get("/settings/backup/").status_code, 302)

    def test_restore_error_is_shown(self):
        self.client.force_login(self.admin)
        upload = SimpleUploadedFile("backup.zip", b"nope", content_type="application/zip")
        response = self.client.post(
            "/settings/backup/", {"restore": "1", "restore-backup": upload, "restore-confirm": "on"}
        )
        self.assertContains(response, "not a zip file")
        self.assertTrue(AuditEvent.objects.filter(action="backup.restore.failed").exists())
