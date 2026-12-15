import getpass
import os

from django.core.management.base import BaseCommand, CommandError

from fleet.backup import BackupError, restore_backup


class Command(BaseCommand):
    help = (
        "Replace the whole database with a backup made by Settings: Backup & Restore or manage.py backup. The current "
        "database is saved to DATA_DIR/backups first. Refused while a device job is running."
    )

    def add_arguments(self, parser):
        parser.add_argument("backup", help="The backup .zip file.")
        parser.add_argument("--passphrase", action="store_true", help="Ask for the passphrase to restore credentials.")
        parser.add_argument("--yes", action="store_true", help="Don't ask for confirmation.")

    def handle(self, *args, **options):
        passphrase = os.getenv("OPNMANAGER_BACKUP_PASSPHRASE", "")
        if options["passphrase"] and not passphrase:
            passphrase = getpass.getpass("Backup passphrase: ")
        if not options["yes"] and input("Replace everything in this manager with the backup? [y/N] ").lower() != "y":
            raise CommandError("Nothing was changed.")
        try:
            with open(options["backup"], "rb") as upload:
                result = restore_backup(upload, passphrase, actor="manage.py restore")
        except OSError as exc:
            raise CommandError(f"Can't read {options['backup']}: {exc.strerror}. Nothing was changed.") from exc
        except BackupError as exc:
            raise CommandError(str(exc)) from exc
        self.stdout.write(
            f"Restored the backup from {result.created_at}{' and upgraded it' if result.migrated else ''}."
        )
        self.stdout.write(result.credentials_note)
        if result.interrupted_jobs:
            self.stdout.write(f"Marked {result.interrupted_jobs} job(s) from the backup as interrupted.")
        self.stdout.write(f"The previous database was saved as {result.safety_copy}.")
        self.stdout.write(
            "Restart the web server so it drops cached data, and sign in with an account from the backup."
        )
