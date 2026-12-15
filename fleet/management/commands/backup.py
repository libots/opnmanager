import getpass
import os
from pathlib import Path

from django.core.management.base import BaseCommand, CommandError

from fleet.backup import create_backup
from fleet.models import AuditEvent


class Command(BaseCommand):
    help = (
        "Write a backup of the whole database (the same file as Settings: Backup & Restore). Firewall API credentials "
        "are included only with a passphrase, read from OPNMANAGER_BACKUP_PASSPHRASE or asked for with --passphrase."
    )

    def add_arguments(self, parser):
        parser.add_argument("output", nargs="?", help="File or directory to write (default: the current directory).")
        parser.add_argument("--passphrase", action="store_true", help="Ask for a passphrase and include credentials.")

    def handle(self, *args, **options):
        passphrase = os.getenv("OPNMANAGER_BACKUP_PASSPHRASE", "")
        if options["passphrase"] and not passphrase:
            passphrase = getpass.getpass("Passphrase (12 characters or more): ")
            if passphrase != getpass.getpass("Confirm passphrase: "):
                raise CommandError("The passphrases don't match. No backup was written.")
        if passphrase and len(passphrase) < 12:
            raise CommandError("Use a passphrase of at least 12 characters. No backup was written.")
        filename, data, _ = create_backup(passphrase)
        target = Path(options["output"] or ".")
        if target.is_dir():
            target = target / filename
        with open(target, "xb", opener=lambda p, f: os.open(p, f, 0o600)) as out:
            out.write(data)
        detail = "with encrypted firewall credentials" if passphrase else "without firewall credentials"
        AuditEvent.objects.create(actor="manage.py backup", action="backup.downloaded", detail=detail)
        self.stdout.write(f"Wrote {target} ({detail}).")
