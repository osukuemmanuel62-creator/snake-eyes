from django.core.management.base import BaseCommand

from registration import services


class Command(BaseCommand):
    help = (
        "Delete public sign-ups that were never verified (no sign-in, not staff, not superuser) and are older than --days. "
        "Verified accounts and accounts created by administrators are never touched. Use --dry-run first."
    )

    def add_arguments(self, parser):
        parser.add_argument("--days", type=int, default=7, help="Minimum age in days (default 7).")
        parser.add_argument("--dry-run", action="store_true", help="Only count what would be deleted.")

    def handle(self, *args, **options):
        days = max(1, options["days"])
        count = services.purge_unverified(days, dry_run=options["dry_run"])
        verb = "Would delete" if options["dry_run"] else "Deleted"
        self.stdout.write(f"{verb} {count} unverified sign-up(s) older than {days} day(s).")
