"""Phase 6 case features: history panels on the detail page, extra list filters, and the global activity timeline."""

from datetime import timedelta

from django.urls import reverse
from django.utils import timezone

from cases import services
from cases.models import CaseEvent, InvestigationCase
from core.testsupport import WorldTestCase
from reports import services as report_services
from threats import services as threat_services


class DetailHistoryTests(WorldTestCase):
    def setUp(self):
        super().setUp()
        self.case = self.make_case("History case", assigned_to=self.other, priority=2)
        services.update_details(self.case, self.investigator, title="History case", description="d", priority=4)
        services.change_status(self.case, self.investigator, "in_progress")
        services.assign(self.case, self.investigator, self.investigator)
        services.change_status(self.case, self.investigator, "closed", "All done")

    def test_detail_page_shows_all_history_panels(self):
        self.login(self.reviewer)
        r = self.client.get(reverse("cases:detail", args=[self.case.pk]))
        self.assertEqual(r.status_code, 200)
        for text in ("Case history", "Status history", "Priority history", "Assignment history", "Investigator activity", "In progress", "Closed", "Critical", "inv2", "Time in each status"):
            self.assertContains(r, text)
        self.assertEqual([x["new"] for x in r.context["status_history"]], ["open", "in_progress", "closed"])
        self.assertEqual([(x["old"], x["new"]) for x in r.context["priority_history"]], [(None, "Medium"), ("Medium", "Critical")])

    def test_existing_timeline_is_still_there(self):
        self.login(self.reviewer)
        r = self.client.get(reverse("cases:detail", args=[self.case.pk]))
        self.assertContains(r, "Timeline (")
        self.assertContains(r, "Status changed")
        self.assertEqual(len(r.context["events"]), self.case.events.count())

    def test_links_to_threats_and_reports_are_shown(self):
        threat = threat_services.create_threat(self.investigator, title="Linked threat", description="", category="other", severity=3)
        threat_services.link_case(threat, self.investigator, self.case)
        report = report_services.generate_case_report(self.case, self.investigator)
        self.login(self.reviewer)
        r = self.client.get(reverse("cases:detail", args=[self.case.pk]))
        self.assertContains(r, threat.threat_id)
        self.assertContains(r, report.report_id)

    def test_status_and_priority_never_become_stale(self):
        self.login(self.reviewer)
        services.change_status(self.case, self.investigator, "open")
        r = self.client.get(reverse("cases:detail", args=[self.case.pk]))
        self.assertEqual(r.context["status_history"][-1]["new"], "open")


class ListFilterTests(WorldTestCase):
    def setUp(self):
        super().setUp()
        self.login(self.reviewer)
        self.plain = self.make_case("Plain case")
        self.rich, scan, ev, imp = self.populate("Rich case")
        self.old = self.make_case("Old case")
        InvestigationCase.objects.filter(pk=self.old.pk).update(created_at=timezone.now() - timedelta(days=60))

    def titles(self, **params):
        return {c.title for c in self.client.get(reverse("cases:list"), params).context["cases"]}

    def test_existing_filters_still_work(self):
        self.assertEqual(self.titles(), {"Plain case", "Rich case", "Old case"})
        self.assertEqual(self.titles(q="Rich"), {"Rich case"})
        self.assertEqual(self.titles(priority="3"), {"Rich case"})
        self.assertEqual(self.titles(assignee="none"), {"Plain case", "Old case"})

    def test_date_range(self):
        cutoff = (timezone.now() - timedelta(days=30)).date().isoformat()
        self.assertEqual(self.titles(**{"from": cutoff}), {"Plain case", "Rich case"})
        self.assertEqual(self.titles(to=cutoff), {"Old case"})
        self.assertEqual(self.titles(**{"from": "not-a-date", "to": "2026-99-99"}), {"Plain case", "Rich case", "Old case"})  # bad dates are ignored

    def test_linked_item_filters(self):
        self.assertEqual(self.titles(links="evidence"), {"Rich case"})
        self.assertEqual(self.titles(links="scans"), {"Rich case"})
        self.assertEqual(self.titles(links="network"), {"Rich case"})
        self.assertEqual(self.titles(links="none"), {"Plain case", "Old case"})
        self.assertEqual(self.titles(links="reports"), set())
        report_services.generate_case_report(self.rich, self.investigator)
        self.assertEqual(self.titles(links="reports"), {"Rich case"})
        t = threat_services.create_threat(self.investigator, title="T", description="", category="other", severity=1)
        threat_services.link_case(t, self.investigator, self.plain)
        self.assertEqual(self.titles(links="threats"), {"Plain case"})

    def test_overdue_filter(self):
        from datetime import date
        services.add_remediation(self.plain, self.investigator, title="Late", details="", due_date=date.today() - timedelta(days=3))
        services.add_remediation(self.rich, self.investigator, title="Future", details="", due_date=date.today() + timedelta(days=3))
        self.assertEqual(self.titles(overdue="1"), {"Plain case"})

    def test_results_are_not_duplicated_by_joins(self):
        services.link_item(self.rich, self.investigator, "scan", self.make_scan("second.example"))
        r = self.client.get(reverse("cases:list"), {"links": "scans"})
        self.assertEqual(len(r.context["cases"]), 1)

    def test_filters_combine(self):
        self.assertEqual(self.titles(links="evidence", priority="3", status="active"), {"Rich case"})
        self.assertEqual(self.titles(links="evidence", priority="1"), set())

    def test_list_page_offers_new_filters_and_timeline_link(self):
        r = self.client.get(reverse("cases:list"))
        for text in ("Created from", "Linked items", "Overdue remediation", reverse("cases:timeline")):
            self.assertContains(r, text)

    def test_hostile_values(self):
        r = self.client.get(reverse("cases:list"), {"links": "'; DROP", "overdue": "yes", "from": "' OR 1=1", "to": "\x00"})
        self.assertEqual(r.status_code, 200)


class TimelineViewTests(WorldTestCase):
    def setUp(self):
        super().setUp()
        self.a = self.make_case("Alpha", assigned_to=self.other, priority=4)
        self.b = self.make_case("Beta", user=self.other)
        services.add_note(self.a, self.investigator, "alpha note")
        services.change_status(self.b, self.other, "in_progress")
        self.login(self.reviewer)

    def events(self, **params):
        return list(self.client.get(reverse("cases:timeline"), params).context["events"])

    def test_requires_login_and_is_readable_by_reviewers(self):
        self.client.logout()
        self.assertEqual(self.client.get(reverse("cases:timeline")).status_code, 302)
        self.login(self.reviewer)
        r = self.client.get(reverse("cases:timeline"))
        self.assertContains(r, "Investigation activity timeline")
        self.assertContains(r, self.a.case_id)

    def test_newest_first_across_all_cases(self):
        rows = self.events()
        self.assertEqual(len(rows), CaseEvent.objects.count())
        stamps = [e.timestamp for e in rows]
        self.assertEqual(stamps, sorted(stamps, reverse=True))
        self.assertEqual({e.case_id for e in rows}, {self.a.pk, self.b.pk})

    def test_filters(self):
        self.assertEqual({e.case_id for e in self.events(case=self.a.case_id)}, {self.a.pk})
        self.assertEqual({e.case_id for e in self.events(case=str(self.b.pk))}, {self.b.pk})
        self.assertEqual({e.kind for e in self.events(kind="status_changed")}, {"status_changed"})
        self.assertEqual({e.actor_label for e in self.events(actor="inv2")}, {"inv2"})
        self.assertEqual({e.case_id for e in self.events(priority="4")}, {self.a.pk})
        self.assertEqual({e.case_id for e in self.events(q="Alpha")}, {self.a.pk})
        self.assertEqual(self.events(case="CASE-2000-9999"), [])
        self.assertEqual(self.events(case="garbage"), [])

    def test_date_filters(self):
        today = timezone.now().date().isoformat()
        self.assertEqual(len(self.events(**{"from": today, "to": today})), CaseEvent.objects.count())
        self.assertEqual(self.events(**{"from": (timezone.now() + timedelta(days=2)).date().isoformat()}), [])
        self.assertEqual(len(self.events(**{"from": "oops"})), CaseEvent.objects.count())

    def test_charts_are_built_from_real_events(self):
        r = self.client.get(reverse("cases:timeline"))
        self.assertEqual(sum(r.context["activity_chart"]["series"][0]["values"]), CaseEvent.objects.count())
        self.assertEqual(dict(zip(r.context["actor_chart"]["labels"], r.context["actor_chart"]["series"][0]["values"]))["inv2"], 2)

    def test_empty_state(self):
        CaseEvent.objects.filter(pk__gt=0)  # events are append-only; use a filter that matches nothing
        r = self.client.get(reverse("cases:timeline"), {"q": "no-such-text"})
        self.assertContains(r, "No activity matches")

    def test_pagination_and_out_of_range_page(self):
        for i in range(40):
            services.add_note(self.a, self.investigator, f"n{i}")
        r = self.client.get(reverse("cases:timeline"))
        self.assertEqual(len(r.context["events"]), 30)
        self.assertEqual(self.client.get(reverse("cases:timeline"), {"page": "2"}).status_code, 200)

    def test_event_text_is_escaped(self):
        services.add_finding(self.a, self.investigator, title="<script>alert(1)</script>", severity=1, description="")
        self.assertNotContains(self.client.get(reverse("cases:timeline")), "<script>alert(1)</script>")

    def test_existing_case_urls_are_unchanged(self):
        for name, args in (("cases:list", []), ("cases:create", []), ("cases:detail", [self.a.pk])):
            self.assertEqual(self.client.get(reverse(name, args=args)).status_code, 200 if name != "cases:create" else 403)
        self.assertEqual(reverse("cases:list"), "/cases/")
        self.assertEqual(reverse("cases:detail", args=[5]), "/cases/5/")
