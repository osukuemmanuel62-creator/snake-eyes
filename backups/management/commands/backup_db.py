"""Create a validated database backup from the command line (for Windows Task Scheduler or cron).

    python manage.py backup_db --note "nightly" --keep 14
"""

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError

from backups import services


class Command(BaseCommand):
    help = "Create a validated backup of the SQLite database in BACKUP_ROOT."

    def add_arguments(self, parser):
        parser.add_argument("--note", default="command line", help="A short label stored with the backup.")
        parser.add_argument("--keep", type=int, default=0, help=f"Afterwards keep only the newest N backups created here (suggested: {settings.BACKUP_KEEP_DEFAULT}). 0 keeps all.")

    def handle(self, *args, **options):
        try:
            record = services.create_backup(None, options["note"])
            self.stdout.write(self.style.SUCCESS(f"Created {record.filename} ({record.size} bytes, SHA-256 {record.sha256[:16]}...)"))
            if options["keep"]:
                removed = services.apply_retention(options["keep"])
                self.stdout.write(f"Removed {removed} older backup file(s).")
        except services.BackupError as exc:
            raise CommandError(str(exc)) from None
