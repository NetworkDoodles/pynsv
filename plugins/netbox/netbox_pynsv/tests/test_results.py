"""Run inside NetBox: python manage.py test netbox_pynsv"""
import json
from datetime import UTC, datetime, timedelta

from core.models import ObjectType
from dcim.models import Device, DeviceRole, DeviceType, Manufacturer, Site
from django.test import TestCase, override_settings
from django.urls import reverse
from users.models import ObjectPermission, Token, User

from ..models import Result

URL = "/api/plugins/pynsv/reports/"


def entry(device, verdict="failed", read=None, **data):
    return {"device": device, "verdict": verdict,
            "read": (read or datetime(2026, 1, 1, tzinfo=UTC)).isoformat(),
            "data": {"format": 1, "pynsv_version": "0.5.0", "live": True,
                     "baseline": {"name": "before.json", "created": "2026-01-01T00:00:00+00:00"},
                     "change_count": 1, "not_compared": [],
                     "changes": [{"feature": "bgp", "kind": "changed", "key": "default|192.0.2.1",
                                  "field": "state", "before": "established", "after": "idle",
                                  "path": ["neighbors"]}],
                     "checks": [
                         {"check": "Fine", "outcome": "passed", "why": []},
                         {"check": "BGP is up", "outcome": "failed",
                          "why": ["state is <b>idle</b>"], "file": "c.yaml", "line": 1}], **data}}


class ResultTest(TestCase):
    @classmethod
    def setUpTestData(cls):
        role = DeviceRole.objects.create(name="Leaf", slug="leaf")
        maker = Manufacturer.objects.create(name="Maker", slug="maker")
        kind = DeviceType.objects.create(manufacturer=maker, model="Box", slug="box")
        sites = [Site.objects.create(name=name, slug=name) for name in ("one", "two")]
        cls.leaf1, cls.leaf2, *_ = (
            Device.objects.create(name=name, site=site, role=role, device_type=kind)
            for name, site in (("leaf1", sites[0]), ("leaf2", sites[0]),
                               ("twin", sites[0]), ("twin", sites[1])))
        cls.user = User.objects.create_user("sender")
        cls.allow(Device, ["view"])

    @classmethod
    def allow(cls, model, actions, constraints=None):
        permission = ObjectPermission.objects.create(
            name=f"{model.__name__} {actions}", actions=actions, constraints=constraints)
        permission.object_types.add(ObjectType.objects.get_for_model(model))
        permission.users.add(cls.user)

    def send(self, *entries, write=True):
        token = Token(user=self.user, version=1, write_enabled=write)
        token.save()
        return self.client.post(URL, json.dumps({"results": entries}),
                                content_type="application/json",
                                headers={"Authorization": f"Token {token.token}"})

    def test_results_are_kept(self):
        self.allow(Result, ["add"])
        answer = self.send(entry("leaf1"), entry("nobody"), entry("twin"))
        self.assertEqual(answer.status_code, 201, answer.content)
        self.assertEqual(answer.json(), {"saved": ["leaf1"], "unknown": ["nobody", "twin"]})
        result = Result.objects.get()
        self.assertEqual((result.device, result.verdict, result.failed), (self.leaf1, "failed", 1))

    def test_who_may_not(self):
        self.assertEqual(self.send(entry("leaf1")).status_code, 403)
        self.allow(Result, ["add"], {"device__name": "leaf2"})
        self.assertEqual(self.send(entry("leaf2"), entry("leaf1")).status_code, 403)
        self.assertFalse(Result.objects.exists())
        self.assertEqual(self.send(entry("leaf2"), write=False).status_code, 403)
        self.assertEqual(self.send(entry("leaf2")).status_code, 201)
        self.assertEqual(self.client.post(URL, {}).status_code, 403)

    def test_what_is_refused(self):
        self.allow(Result, ["add"])
        for wrong in (entry("leaf1", "fine"), entry("leaf1", format=2),
                      entry("leaf1", checks=[{"check": "x", "outcome": "?", "why": []}]),
                      {"device": "leaf1"}):
            self.assertEqual(self.send(wrong).status_code, 400)
        self.assertFalse(Result.objects.exists())

    @override_settings(PLUGINS_CONFIG={"netbox_pynsv": {"keep": 3}})
    def test_old_ones_go(self):
        self.allow(Result, ["add"])
        start = datetime(2026, 1, 1, tzinfo=UTC)
        self.send(entry("leaf2"))
        for day in range(5):
            self.send(entry("leaf1", read=start + timedelta(days=day)))
        self.assertEqual([one.read.day for one in Result.objects.filter(device=self.leaf1)],
                         [5, 4, 3])
        self.assertEqual(Result.objects.filter(device=self.leaf2).count(), 1)

    def test_pages(self):
        self.allow(Result, ["add"])
        self.send(entry("leaf1"))
        self.client.force_login(self.user)
        tab = reverse("dcim:device_pynsv", args=[self.leaf1.pk])
        device = reverse("dcim:device", args=[self.leaf1.pk])
        self.assertNotContains(self.client.get(device), tab)
        self.assertEqual(self.client.get(tab).status_code, 200)
        self.assertNotContains(self.client.get(tab), "BGP is up")
        self.allow(Result, ["view"])
        result = Result.objects.get()
        self.assertContains(self.client.get(device), tab)
        for url in (tab, result.get_absolute_url()):
            page = self.client.get(url)
            self.assertContains(page, "state is &lt;b&gt;idle&lt;/b&gt;")
            self.assertContains(page, "before.json")
            self.assertLess(page.content.index(b"BGP is up"), page.content.index(b"Fine"))
        page = self.client.get(reverse("plugins:netbox_pynsv:result_list") + "?verdict=failed")
        self.assertContains(page, "leaf1")
        page = self.client.get(reverse("dcim:device_pynsv", args=[self.leaf2.pk]))
        self.assertNotContains(page, "BGP is up")

    def test_reading_them_over_the_api(self):
        self.allow(Result, ["add", "view"])
        self.send(entry("leaf1"), entry("leaf2", "passed"))
        token = Token(user=self.user, version=1)
        token.save()
        answer = self.client.get("/api/plugins/pynsv/results/?device=leaf2",
                                 headers={"Authorization": f"Token {token.token}"}).json()
        self.assertEqual([one["verdict"]["value"] for one in answer["results"]], ["passed"])
