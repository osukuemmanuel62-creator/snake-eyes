from django.apps import AppConfig


class RegistrationConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "registration"
    verbose_name = "Public registration"

    def ready(self):
        """Teach the (existing) audit log how to label and group the new events, without changing the audit app."""
        from audit import activity

        from .audit_labels import CATEGORY, LABELS

        activity.LABELS.update(LABELS)
        if not any(key == CATEGORY[0] for key, _l, _p in activity.CATEGORIES):
            activity.CATEGORIES.insert(0, CATEGORY)
            activity.CATEGORY_LABELS[CATEGORY[0]] = CATEGORY[1]
