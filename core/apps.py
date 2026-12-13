from django.apps import AppConfig
from django.db.models.signals import post_migrate


def _seed_modules(sender, **kwargs):
    from .seed import ensure_modules

    ensure_modules(using=kwargs.get("using", "default"))


class CoreConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "core"
    verbose_name = "Core"

    def ready(self) -> None:
        # After `migrate`, make sure every planned module has a database row.
        post_migrate.connect(_seed_modules, sender=self, dispatch_uid="core.seed_modules")
