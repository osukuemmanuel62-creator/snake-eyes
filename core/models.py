from __future__ import annotations

from django.db import models

from .phases import RELEASED_PHASE


class Module(models.Model):
    """One entry in the Snake Eyes module catalog, shown on the dashboard.

    Rows are created automatically after ``migrate`` (see ``core/seed.py``).
    A module is "live" when the phase that delivers it has been released.
    """

    slug = models.SlugField(unique=True)
    name = models.CharField(max_length=80)
    summary = models.CharField(max_length=200)
    icon = models.CharField(max_length=30)
    phase = models.PositiveSmallIntegerField(db_index=True)
    position = models.PositiveSmallIntegerField(default=0)

    class Meta:
        ordering = ["position", "phase", "name"]

    def __str__(self) -> str:
        return self.name

    @property
    def is_live(self) -> bool:
        return self.phase <= RELEASED_PHASE
