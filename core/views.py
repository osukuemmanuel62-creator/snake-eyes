from __future__ import annotations

from datetime import timedelta

from django.contrib.auth.mixins import LoginRequiredMixin
from django.db.models import Count, Exists, OuterRef
from django.utils import timezone
from django.views.generic import TemplateView

from accounts.models import User
from accounts.permissions import AdminRequiredMixin
from audit.models import AuditAction, AuditEvent
from cases.models import InvestigationCase
from forensics.models import EvidenceItem
from network_analysis.models import NetworkFinding, NetworkImport, NmapHost
from scanner.models import Finding, Scan, Severity

from . import charts, dashboard_data, system
from .models import Module
from .navigation import module_allowed, module_url
from .phases import PHASES, RELEASED_PHASE, phase_status


class DashboardView(LoginRequiredMixin, TemplateView):
    template_name = "core/dashboard.html"

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        user = self.request.user

        modules = list(Module.objects.all())
        for module in modules:
            allowed = module_allowed(module.slug, user)
            module.link = module_url(module.slug) if module.is_live and allowed else None
            module.denied = module.is_live and not allowed
        live_count = sum(1 for m in modules if m.is_live)

        ctx.update(
            modules=modules,
            modules_live=live_count,
            modules_total=len(modules),
            active_users=User.objects.filter(is_active=True).count(),
            roadmap=[
                {"number": n, "title": title, "summary": summary, "status": phase_status(n)}
                for n, title, summary in PHASES
            ],
            released_phase=RELEASED_PHASE,
            audit_visible=user.can_view_audit,
        )

        ctx.update(self.scanner_context())
        ctx.update(self.evidence_context())
        ctx.update(self.network_context())
        ctx.update(self.cases_context(user))
        ctx.update(dashboard_data.build(user))  # Phase 6: charts, alerts, activity feed
        ctx["severity_chart"] = dashboard_data._severity_chart(ctx["severity_rows"])

        if user.can_view_audit:
            since = timezone.now() - timedelta(hours=24)
            recent = AuditEvent.objects.filter(timestamp__gte=since)
            ctx.update(
                events_24h=recent.count(),
                failed_logins_24h=recent.filter(
                    action__in=[AuditAction.LOGIN_FAILED, AuditAction.LOGIN_LOCKED]
                ).count(),
                recent_events=AuditEvent.objects.select_related("actor")[:8],
            )
        return ctx


    @staticmethod
    def cases_context(user) -> dict:
        """Dashboard numbers from investigation cases (nothing is simulated)."""
        cases = InvestigationCase.objects.all()
        active = cases.exclude(status=InvestigationCase.Status.CLOSED)
        return {
            "cases_total": cases.count(),
            "cases_active": active.count(),
            "cases_urgent": active.filter(priority__gte=InvestigationCase.Priority.HIGH).count(),
            "cases_mine": active.filter(assigned_to=user).count(),
            "recent_cases": active.select_related("assigned_to")[:5],
        }

    @staticmethod
    def network_context() -> dict:
        """Dashboard numbers from imported network data (nothing is simulated)."""
        imports = NetworkImport.objects.all()
        return {
            "network_imports": imports.count(),
            "network_hosts": NmapHost.objects.filter(state="up").count(),
            "network_risky": NetworkFinding.objects.filter(severity__gte=2).count(),
            "recent_network": imports[:5],
        }

    @staticmethod
    def evidence_context() -> dict:
        """Dashboard numbers computed from the evidence vault (nothing is simulated)."""
        counts = {row["integrity_status"]: row["n"] for row in EvidenceItem.objects.values("integrity_status").annotate(n=Count("id"))}
        return {
            "evidence_total": sum(counts.values()),
            "evidence_verified": counts.get("verified", 0),
            "evidence_unverified": counts.get("unverified", 0),
            "evidence_failed": counts.get("failed", 0) + counts.get("missing", 0),
            "evidence_mismatches": EvidenceItem.objects.filter(extension_mismatch=True).count(),
            "recent_evidence": EvidenceItem.objects.all()[:5],
        }

    @staticmethod
    def scanner_context() -> dict:
        """Dashboard numbers computed from saved scans (nothing is simulated)."""
        completed = Scan.objects.filter(status=Scan.Status.COMPLETED)
        latest_ids = completed.annotate(
            newer=Exists(Scan.objects.filter(host=OuterRef("host"), status=Scan.Status.COMPLETED, id__gt=OuterRef("id")))
        ).filter(newer=False).values_list("id", flat=True)

        counts = {row["severity"]: row["n"] for row in
                  Finding.objects.filter(scan_id__in=latest_ids).values("severity").annotate(n=Count("id"))}
        biggest = max(counts.values(), default=0)
        severity_rows = [
            {"name": label, "slug": Severity(value).name.lower(), "n": counts.get(value, 0),
             "pct": (counts.get(value, 0) * 100 // biggest) if biggest else 0}
            for value, label in reversed(Severity.choices)
        ]

        recent = list(completed.annotate(n_total=Count("findings"))[:8])
        trend_max = max((s.n_total for s in recent), default=0)
        trend = [
            {"scan": s, "n": s.n_total, "pct": max(4, s.n_total * 100 // trend_max) if trend_max else 4}
            for s in reversed(recent)
        ]
        return {
            "scans_total": Scan.objects.count(),
            "targets_assessed": len(latest_ids),
            "open_findings": sum(counts.values()),
            "severity_rows": severity_rows,
            "trend": trend,
            "recent_scans": Scan.objects.annotate(n_total=Count("findings"))[:6],
        }


class SettingsView(AdminRequiredMixin, TemplateView):
    """Read-only overview of the installation and its security configuration."""

    template_name = "core/settings.html"

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        checks = system.security_checks()
        ctx.update(
            runtime=system.runtime_info(),
            checks=checks,
            checks_to_review=sum(1 for c in checks if c.status == "review"),
        )
        return ctx
