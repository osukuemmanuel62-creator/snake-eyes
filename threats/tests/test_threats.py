"""Threat Intelligence Centre: services, history, roles, validation, linking and notifications."""

from datetime import date, timedelta

from django.urls import reverse

from audit.models import AuditEvent, AuditImmutableError
from core.testsupport import WorldTestCase
from notifications.models import Notification
from threats import services
from threats.models import Threat, ThreatAsset, ThreatNote, ThreatUpdate

VALID = {"title": "Phishing campaign against finance", "description": "Emails with a fake invoice.", "category": "phishing", "severity": "3",
         "source": "SOC ticket 4411", "first_seen": "", "owner": ""}


class ThreatBase(WorldTestCase):
    def new(self, **kw):
        kw.setdefault("title", "Ransom note found")
        kw.setdefault("description", "desc")
        kw.setdefault("category", "ransomware")
        kw.setdefault("severity", 4)
        return services.create_threat(kw.pop("user", self.investigator), **kw)


class ServiceTests(ThreatBase):
    def test_create_records_history_and_audit(self):
        t = self.new(owner=self.other)
        self.assertRegex(t.threat_id, r"^TI-\d{4}-\d{4}$")
        self.assertEqual(Threat.pk_from_threat_id(t.threat_id), t.pk)
        self.assertEqual(list(t.updates.values_list("kind", flat=True)), ["created"])
        self.assertTrue(AuditEvent.objects.filter(action="threat.created", target=t.threat_id).exists())

    def test_owner_must_be_admin_or_investigator(self):
        with self.assertRaises(services.ThreatError):
            self.new(owner=self.reviewer)

    def test_status_change_is_recorded_and_noop_is_detected(self):
        t = self.new()
        self.assertTrue(services.change_status(t, self.investigator, "investigating"))
        self.assertFalse(services.change_status(t, self.investigator, "investigating"))
        self.assertEqual(t.updates.filter(kind="status_changed").get().detail, "new -> investigating")
        with self.assertRaises(services.ThreatError):
            services.change_status(t, self.investigator, "nonsense")

    def test_severity_and_details_changes_write_separate_history(self):
        t = self.new(severity=2)
        services.update_details(t, self.investigator, title="New title", description=t.description, category=t.category, severity=4, source="", first_seen=None)
        kinds = list(t.updates.values_list("kind", flat=True))
        self.assertEqual(kinds, ["created", "details_updated", "severity_changed"])
        self.assertIn("Medium -> Critical", t.updates.get(kind="severity_changed").detail)

    def test_unchanged_details_report_no_change(self):
        t = self.new()
        self.assertFalse(services.update_details(t, self.investigator, title=t.title, description=t.description, category=t.category, severity=t.severity,
                                                 source=t.source, first_seen=t.first_seen))
        self.assertEqual(t.updates.count(), 1)

    def test_closed_threat_is_read_only_until_reopened(self):
        t = self.new()
        services.change_status(t, self.investigator, "closed")
        for call in (lambda: services.add_note(t, self.investigator, "x"), lambda: services.add_asset(t, self.investigator, name="srv", asset_type="host"),
                     lambda: services.assign_owner(t, self.investigator, self.other),
                     lambda: services.update_details(t, self.investigator, title="y", description="", category="other", severity=1, source="", first_seen=None),
                     lambda: services.link_case(t, self.investigator, self.make_case())):
            with self.assertRaises(services.ThreatError):
                call()
        services.change_status(t, self.investigator, "investigating")
        services.add_note(t, self.investigator, "now allowed")

    def test_assets_add_duplicate_and_remove(self):
        t = self.new()
        a = services.add_asset(t, self.investigator, name="fin-srv-01", asset_type="host", impact="Encrypted")
        with self.assertRaisesRegex(services.ThreatError, "already recorded"):
            services.add_asset(t, self.investigator, name="fin-srv-01", asset_type="host")
        services.add_asset(t, self.investigator, name="fin-srv-01", asset_type="application")  # same name, different type is allowed
        services.remove_asset(t, self.investigator, a)
        self.assertEqual(t.assets.count(), 1)
        self.assertEqual(t.updates.filter(kind="asset_removed").count(), 1)  # the removal stays in the history

    def test_cannot_remove_an_asset_of_another_threat(self):
        t1, t2 = self.new(title="One"), self.new(title="Two")
        asset = services.add_asset(t1, self.investigator, name="x", asset_type="host")
        with self.assertRaises(services.ThreatError):
            services.remove_asset(t2, self.investigator, asset)

    def test_notes_and_history_are_append_only(self):
        t = self.new()
        note = services.add_note(t, self.investigator, "A note")
        note.body = "changed"
        with self.assertRaises(AuditImmutableError):
            note.save()
        with self.assertRaises(AuditImmutableError):
            note.delete()
        with self.assertRaises(AuditImmutableError):
            ThreatNote.objects.all().delete()
        update = t.updates.first()
        update.detail = "rewritten"
        with self.assertRaises(AuditImmutableError):
            update.save()
        with self.assertRaises(AuditImmutableError):
            ThreatUpdate.objects.all().update(detail="x")

    def test_link_and_unlink_case(self):
        t, case = self.new(), self.make_case(assigned_to=self.other)
        services.link_case(t, self.investigator, case)
        with self.assertRaises(services.ThreatError):
            services.link_case(t, self.investigator, case)
        self.assertEqual(list(case.threats.all()), [t])
        self.assertTrue(Notification.objects.filter(recipient=self.other, kind="threat").exists())  # the case assignee hears about it
        services.unlink_case(t, self.investigator, case)
        with self.assertRaises(services.ThreatError):
            services.unlink_case(t, self.investigator, case)
        self.assertEqual(list(t.updates.values_list("kind", flat=True)), ["created", "case_linked", "case_unlinked"])

    def test_owner_is_notified_about_changes_by_others_but_not_their_own(self):
        t = self.new(owner=self.other)
        Notification.objects.all().delete()
        services.change_status(t, self.investigator, "confirmed")
        self.assertEqual(Notification.objects.filter(recipient=self.other, kind="threat").count(), 1)
        Notification.objects.all().delete()
        services.change_status(t, self.other, "mitigated")
        self.assertEqual(Notification.objects.count(), 0)

    def test_deleting_a_case_keeps_the_threat(self):
        t, case = self.new(), self.make_case()
        services.link_case(t, self.investigator, case)
        case.delete()
        self.assertTrue(Threat.objects.filter(pk=t.pk).exists())


class AccessTests(ThreatBase):
    def test_anonymous_is_redirected(self):
        t = self.new()
        for name, args in (("threats:list", []), ("threats:detail", [t.pk]), ("threats:create", [])):
            r = self.client.get(reverse(name, args=args))
            self.assertEqual(r.status_code, 302, name)
            self.assertIn("/accounts/login/", r["Location"])

    def test_reviewer_can_read_but_not_change(self):
        t = self.new()
        self.login(self.reviewer)
        self.assertContains(self.client.get(reverse("threats:list")), t.title)
        r = self.client.get(reverse("threats:detail", args=[t.pk]))
        self.assertContains(r, t.title)
        self.assertNotContains(r, "Add note")
        self.assertNotContains(r, reverse("threats:status", args=[t.pk]))
        self.assertNotContains(self.client.get(reverse("threats:list")), reverse("threats:create"))
        self.assertEqual(self.client.get(reverse("threats:create")).status_code, 403)
        for name in ("details", "status", "owner", "note", "asset_add", "case_link"):
            self.assertEqual(self.client.post(reverse(f"threats:{name}", args=[t.pk]), {"status": "closed", "body": "x"}).status_code, 403, name)
        self.assertEqual(self.client.post(reverse("threats:asset_remove", args=[t.pk, 1])).status_code, 403)
        self.assertEqual(self.client.post(reverse("threats:case_unlink", args=[t.pk, 1])).status_code, 403)
        t.refresh_from_db()
        self.assertEqual((t.status, t.notes.count()), ("new", 0))

    def test_investigator_and_admin_can_create(self):
        for user in (self.investigator, self.admin):
            self.login(user)
            self.assertEqual(self.client.get(reverse("threats:create")).status_code, 200)

    def test_post_only_actions_reject_get(self):
        t = self.new()
        self.login(self.investigator)
        for name in ("details", "status", "owner", "note", "asset_add", "case_link"):
            self.assertEqual(self.client.get(reverse(f"threats:{name}", args=[t.pk])).status_code, 405, name)


class ViewTests(ThreatBase):
    def setUp(self):
        super().setUp()
        self.login(self.investigator)

    def test_create_via_form(self):
        r = self.client.post(reverse("threats:create"), {**VALID, "owner": self.other.pk, "first_seen": date.today().isoformat()})
        t = Threat.objects.get()
        self.assertRedirects(r, reverse("threats:detail", args=[t.pk]))
        self.assertEqual((t.severity, t.category, t.owner, t.created_by_label), (3, "phishing", self.other, "inv1"))

    def test_validation_errors_are_shown_and_nothing_is_saved(self):
        for bad, text in (({"title": "   "}, "required"), ({"title": "x" * 201}, "at most 200"), ({"severity": "9"}, "valid choice"), ({"category": "nope"}, "valid choice"),
                          ({"first_seen": (date.today() + timedelta(days=3)).isoformat()}, "future"), ({"first_seen": "yesterday"}, "valid date"),
                          ({"owner": self.reviewer.pk}, "valid choice")):
            r = self.client.post(reverse("threats:create"), {**VALID, **bad})
            self.assertEqual(r.status_code, 200, bad)
            self.assertContains(r, text, msg_prefix=str(bad))
        self.assertEqual(Threat.objects.count(), 0)

    def test_csrf_is_enforced(self):
        from django.test import Client
        c = Client(enforce_csrf_checks=True)
        c.force_login(self.investigator)
        self.assertEqual(c.post(reverse("threats:create"), VALID).status_code, 403)

    def test_detail_workflow_through_views(self):
        t = self.new()
        base = lambda n, *a: reverse(f"threats:{n}", args=[t.pk, *a])  # noqa: E731
        self.client.post(base("status"), {"status": "investigating"})
        self.client.post(base("note"), {"body": "  Seen on two hosts  "})
        self.client.post(base("asset_add"), {"name": "fin-srv-01", "asset_type": "host", "impact": "encrypted"})
        case = self.make_case()
        self.client.post(base("case_link"), {"case": case.pk})
        self.client.post(base("owner"), {"owner": self.other.pk})
        r = self.client.get(base("detail"))
        for text in ("Investigating", "Seen on two hosts", "fin-srv-01", case.case_id, "inv2", "Status changed", "Affected asset added", "Linked to case"):
            self.assertContains(r, text)
        self.client.post(base("asset_remove", t.assets.get().pk))
        self.client.post(base("case_unlink", case.pk))
        self.assertEqual((t.assets.count(), t.cases.count()), (0, 0))

    def test_empty_note_and_asset_are_rejected(self):
        t = self.new()
        self.client.post(reverse("threats:note", args=[t.pk]), {"body": "   "})
        self.client.post(reverse("threats:asset_add", args=[t.pk]), {"name": "  ", "asset_type": "host"})
        self.client.post(reverse("threats:asset_add", args=[t.pk]), {"name": "x", "asset_type": "bogus"})
        self.assertEqual((t.notes.count(), t.assets.count()), (0, 0))

    def test_closed_threat_hides_edit_forms_and_shows_banner(self):
        t = self.new()
        services.change_status(t, self.investigator, "closed")
        r = self.client.get(reverse("threats:detail", args=[t.pk]))
        self.assertContains(r, "read-only until its status is changed")
        self.assertNotContains(r, "Add note")
        self.assertContains(r, "Change status")  # reopening stays possible

    def test_user_text_is_escaped(self):
        t = self.new(title="<script>alert(1)</script>", description="<img src=x onerror=alert(1)>")
        services.add_asset(t, self.investigator, name="<b>srv</b>", asset_type="host")
        for page in (reverse("threats:list"), reverse("threats:detail", args=[t.pk])):
            r = self.client.get(page)
            self.assertNotContains(r, "<script>alert(1)</script>")
            self.assertNotContains(r, "<img src=x")
            self.assertNotContains(r, "<b>srv</b>")

    def test_unknown_threat_is_404(self):
        self.assertEqual(self.client.get(reverse("threats:detail", args=[9999])).status_code, 404)
        self.assertEqual(self.client.post(reverse("threats:status", args=[9999]), {"status": "closed"}).status_code, 404)


class ListFilterTests(ThreatBase):
    def setUp(self):
        super().setUp()
        self.login(self.reviewer)
        self.a = self.new(title="Ransomware on finance", severity=4, category="ransomware", owner=self.investigator)
        self.b = self.new(title="Open S3 bucket", severity=2, category="data_exposure", description="public bucket")
        services.add_asset(self.b, self.investigator, name="bucket-logs", asset_type="data")
        services.change_status(self.b, self.investigator, "closed")

    def titles(self, **params):
        return {t.title for t in self.client.get(reverse("threats:list"), params).context["threats"]}

    def test_filters(self):
        self.assertEqual(self.titles(), {"Ransomware on finance", "Open S3 bucket"})
        self.assertEqual(self.titles(status="active"), {"Ransomware on finance"})
        self.assertEqual(self.titles(status="closed"), {"Open S3 bucket"})
        self.assertEqual(self.titles(severity="4"), {"Ransomware on finance"})
        self.assertEqual(self.titles(category="data_exposure"), {"Open S3 bucket"})
        self.assertEqual(self.titles(owner="none"), {"Open S3 bucket"})
        self.assertEqual(self.titles(q="bucket-logs"), {"Open S3 bucket"})  # matches an affected asset
        self.assertEqual(self.titles(q=self.a.threat_id), {"Ransomware on finance"})
        self.assertEqual(self.titles(q="no such thing"), set())

    def test_hostile_parameters_do_not_break_the_page(self):
        r = self.client.get(reverse("threats:list"), {"severity": "x", "status": "'; DROP TABLE", "sort": "bogus", "dir": "sideways", "page": "999", "q": "%" * 300})
        self.assertEqual(r.status_code, 200)

    def test_stats_and_empty_state(self):
        r = self.client.get(reverse("threats:list"))
        self.assertEqual((r.context["total"], r.context["active"], r.context["critical_active"]), (2, 1, 1))
        Threat.objects.all().delete()
        self.assertContains(self.client.get(reverse("threats:list")), "No threats recorded yet")
