import copy
import itertools
import json

from django.contrib.auth import get_user_model
from django.contrib.auth.models import Permission
from django.core.exceptions import ValidationError
from django.db import connection
from django.test import SimpleTestCase, TestCase
from django.test.utils import CaptureQueriesContext

from .caddy import caddy_plan, execute_caddy_sync, import_domains, importable, observation, refresh_caddy
from .caddy_values import check_domain, check_networks, check_upstreams, is_template, resolve_networks
from .ipam import TemplateError
from .jobs import run_pending
from .models import (
    AuditEvent,
    CaddyAccessList,
    CaddyDomain,
    CaddyHandler,
    CaddyOrigin,
    CaddySubdomain,
    DeviceInventory,
    DeviceJob,
    Firewall,
)
from .opnsense import DeviceError
from .rule_identity import short_marker

# Rows as os-caddy 2.2's search endpoints return them, with the plugin's defaults.
DEFAULTS = {
    "accesslist": {
        "accesslistName": "",
        "clientIps": "",
        "accesslistInvert": "0",
        "HttpResponseCode": "",
        "HttpResponseMessage": "",
        "RequestMatcher": "client_ip",
        "description": "",
    },
    "reverse": {
        "enabled": "1",
        "FromDomain": "",
        "FromPort": "",
        "accesslist": "",
        "basicauth": "",
        "description": "",
        "header": "",
        "DnsChallenge": "0",
        "DnsChallengeOverrideDomain": "",
        "CustomCertificate": "",
        "AccessLog": "0",
        "DynDns": "0",
        "AcmePassthrough": "",
        "DisableTls": "0",
        "ClientAuthMode": "",
        "ClientAuthTrustPool": "",
    },
    "subdomain": {
        "enabled": "1",
        "reverse": "",
        "FromDomain": "",
        "accesslist": "",
        "basicauth": "",
        "header": "",
        "description": "",
        "DynDns": "0",
        "AcmePassthrough": "",
        "ClientAuthMode": "",
        "ClientAuthTrustPool": "",
    },
    "handle": {
        "enabled": "1",
        "reverse": "",
        "subdomain": "",
        "HandleType": "handle",
        "HandlePath": "",
        "accesslist": "",
        "basicauth": "",
        "header": "",
        "HandleDirective": "reverse_proxy",
        "ToDomain": "",
        "ToPort": "",
        "ToPath": "",
        "ForwardAuth": "0",
        "HttpTls": "0",
        "HttpVersion": "",
        "HttpKeepalive": "",
        "HttpTlsInsecureSkipVerify": "0",
        "HttpTlsTrustedCaCerts": "",
        "HttpTlsServerName": "",
        "lb_policy": "",
        "description": "",
        "health_uri": "",
        "health_follow_redirects": "0",
    },
}
ENDPOINTS = {"access_list": "accesslist", "reverse_proxy": "reverse", "subdomain": "subdomain", "handle": "handle"}


class FakeCaddy:
    """An in-memory os-caddy: search/add/set/del with safe delete, and reconfigure. Records its writes."""

    def __init__(self, service="running"):
        self.rows = {kind: {} for kind in DEFAULTS}
        self.service, self.writes, self.ids = service, [], itertools.count(1)
        self.fail_on = None

    def add(self, kind, **fields):
        uuid = f"00000000-0000-4000-8000-{next(self.ids):012d}"
        self.rows[kind][uuid] = {"uuid": uuid, **DEFAULTS[kind], **fields}
        return uuid

    def get(self, path):
        if path != "/api/caddy/service/status":
            raise AssertionError(path)
        if self.service is None:
            raise DeviceError("HTTP 404", 404)
        return {"status": self.service}

    def post(self, path, payload, write=True):
        if path == "/api/caddy/service/reconfigure":
            self.writes.append("reconfigure")
            return {"status": "failed" if self.fail_on == "reconfigure" else "ok"}
        action, _, rest = path.removeprefix("/api/caddy/reverse_proxy/").partition("_")
        endpoint, _, uuid = rest.partition("/")
        kind = ENDPOINTS[endpoint]
        if action == "search":
            if write:
                raise AssertionError("searching is read-only")
            # OPNsense adds "%field" descriptions next to some values.
            return {"rows": [{**copy.deepcopy(r), "%reverse": "shown name"} for r in self.rows[kind].values()]}
        self.writes.append(f"{action} {kind}")
        if self.fail_on == f"{action} {kind}":
            return {"result": "failed", "validations": {"x": "secret detail"}}
        if action == "del":
            if any(uuid in row.values() for rows in self.rows.values() for u, row in rows.items() if u != uuid):
                raise DeviceError("HTTP 500")
            del self.rows[kind][uuid]
            return {"result": "deleted"}
        fields = payload[kind]
        if not all(isinstance(value, str) for value in fields.values()) or not fields.keys() <= DEFAULTS[kind].keys():
            raise AssertionError(fields)
        if action == "add":
            return {"result": "saved", "uuid": self.add(kind, **fields)}
        self.rows[kind][uuid].update(fields)
        return {"result": "saved"}


class CaddyValueTests(SimpleTestCase):
    def test_domains(self):
        self.assertEqual(check_domain("*.Example.com", wildcard=True), "*.example.com")
        for value in ("*.example.com", "nas.example.com/x", "a b.com", "10.0.0.1", "", "nas_1.example.com", "a.com {"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                check_domain(value)

    def test_upstreams_and_networks(self):
        self.assertEqual(check_upstreams("NAS.lan, 10.x.10.5,2001:DB8::1"), "nas.lan,10.x.10.5,2001:db8::1")
        self.assertTrue(is_template("10.x.10.5"))
        self.assertFalse(is_template("x.example.com"))
        for value in ("https://nas.lan", "nas.lan:80", "10.0.0.256", "10.x.0.0/16", ""):
            with self.subTest(value=value), self.assertRaises(ValueError):
                check_upstreams(value)
        for value in ("192.168.1.5/24", "nas.lan", ""):
            with self.subTest(value=value), self.assertRaises(ValueError):
                check_networks(value)

    def test_network_templates_resolve_or_fail_never_widen(self):
        home = Firewall(name="Home", ipv4_site_prefix="10.20.0.0/16")
        self.assertEqual(resolve_networks("10.x.0.0/16,1.2.3.4", home), "1.2.3.4,10.20.0.0/16")
        for value, firewall in (
            ("10.x.0.0/8", home),
            ("10.x.10.1/24", home),
            ("10.x.0.0/16", Firewall(name="Bare")),
        ):
            with self.subTest(value=value), self.assertRaises(TemplateError):
                resolve_networks(value, firewall)


class CaddyTests(TestCase):
    def setUp(self):
        self.home = Firewall.objects.create(
            name="Home", base_url="https://home.test", credential_prefix="HOME", ipv4_site_prefix="10.20.0.0/16"
        )
        self.cloud = Firewall.objects.create(
            name="Cloud", base_url="https://cloud.test", credential_prefix="CLOUD", ipv4_site_prefix="10.30.0.0/16"
        )
        self.device = FakeCaddy()
        self.user = get_user_model().objects.create_superuser("admin-test", password="Test-only-pw-1")
        self.client.force_login(self.user)

    def site(self, name="nas.example.com", **fields):
        domain = CaddyDomain.objects.create(domain=name, **fields)
        CaddyHandler.objects.create(domain=domain, upstreams="10.x.10.5", upstream_port=5001, upstream_protocol="1")
        return domain

    def sync(self, selected=None, remove=(), firewall=None):
        firewall = firewall or self.home
        plan = caddy_plan(firewall)
        if selected is None:
            selected = [row["id"] for row in plan["rows"] if row["operations"]]
        return execute_caddy_sync(firewall, plan["approval_sha256"], selected, remove, self.device, "test")

    def row(self, kind):
        (row,) = self.device.rows[kind].values()
        return row

    # --- Reading

    def test_read_reports_a_missing_plugin_and_an_old_one(self):
        self.device.service = None
        with self.assertRaisesMessage(DeviceError, "Install os-caddy"):
            refresh_caddy(self.home, self.device)
        self.device.service = "running"
        uuid = self.device.add("accesslist", accesslistName="LAN")
        del self.device.rows["accesslist"][uuid]["RequestMatcher"]
        with self.assertRaisesMessage(DeviceError, "Update os-caddy"):
            refresh_caddy(self.home, self.device)
        self.assertEqual(observation(self.home), {})

    def test_read_keeps_names_of_other_settings_but_never_values(self):
        self.device.add("reverse", FromDomain="a.example.com", basicauth="secret-ref", CustomCertificate="cert-ref")
        self.device.add("handle", reverse="x", ToDomain="h", HttpKeepalive="0")
        state = refresh_caddy(self.home, self.device)
        self.assertEqual(state["reverse"][0]["other"], ["Basic Auth", "Certificate"])
        self.assertEqual(state["handle"][0]["other"], ["HTTP Keepalive"])
        self.assertNotIn("-ref", json.dumps(DeviceInventory.objects.get().data))

    # --- Planning and writing

    def test_push_writes_in_dependency_order_with_site_addresses_then_is_in_sync(self):
        lan = CaddyAccessList.objects.create(name="LAN", client_ips="192.168.1.0/24,10.x.0.0/16")
        domain = self.site("*.example.com", access_list=lan, dns_challenge=True)
        sub = CaddySubdomain.objects.create(parent=domain, domain="tv.example.com", access_list=lan)
        CaddyHandler.objects.create(domain=domain, subdomain=sub, upstreams="tv.lan", path="/tv/*")
        refresh_caddy(self.home, self.device)
        self.assertEqual(self.sync(), (5, 0))
        self.assertEqual(
            self.device.writes,
            ["add accesslist", "add reverse", "add subdomain", "add handle", "add handle", "reconfigure"],
        )
        reverse, subdomain = self.row("reverse"), self.row("subdomain")
        self.assertEqual(self.row("accesslist")["clientIps"], "10.20.0.0/16,192.168.1.0/24")
        self.assertEqual(reverse["accesslist"], self.row("accesslist")["uuid"])
        self.assertEqual(reverse["description"], short_marker(domain.uid))
        self.assertEqual(subdomain["reverse"], reverse["uuid"])
        handlers = {row["ToDomain"]: row for row in self.device.rows["handle"].values()}
        self.assertEqual(handlers["10.20.10.5"]["subdomain"], "")
        self.assertEqual(handlers["tv.lan"]["subdomain"], subdomain["uuid"])
        plan = caddy_plan(self.home)
        self.assertEqual([row["operations"] for row in plan["rows"]], [[]])
        self.assertTrue(AuditEvent.objects.filter(action="caddy.sync.completed").exists())

    def test_the_same_domain_resolves_per_firewall(self):
        self.site()
        for fw in (self.home, self.cloud):
            refresh_caddy(fw, self.device)
        hosts = [caddy_plan(fw)["rows"][0]["operations"][1]["payload"]["ToDomain"] for fw in (self.home, self.cloud)]
        self.assertEqual(hosts, ["10.20.10.5", "10.30.10.5"])

    def test_update_writes_only_what_changed_and_keeps_other_settings(self):
        domain = self.site()
        refresh_caddy(self.home, self.device)
        self.sync()
        self.row("handle")["lb_policy"] = "first"
        refresh_caddy(self.home, self.device)
        domain.handlers.update(upstream_port=443)
        (row,) = caddy_plan(self.home)["rows"]
        self.assertIn("Load Balance Policy", row["warnings"][0])
        (op,) = row["operations"]
        self.assertEqual(op["changes"], [{"label": "Upstream Port", "actual": "5001", "desired": "443"}])
        self.device.writes.clear()
        self.assertEqual(self.sync(), (1, 0))
        self.assertEqual(self.device.writes, ["set handle", "reconfigure"])
        self.assertEqual((self.row("handle")["ToPort"], self.row("handle")["lb_policy"]), ("443", "first"))

    def test_shared_access_list_is_written_once(self):
        lan = CaddyAccessList.objects.create(name="LAN", client_ips="192.168.1.0/24")
        self.site("a.example.com", access_list=lan)
        self.site("b.example.com", access_list=lan)
        refresh_caddy(self.home, self.device)
        self.sync()
        self.assertEqual(self.device.writes.count("add accesslist"), 1)

    def test_an_unresolvable_access_list_blocks_its_domain(self):
        self.home.ipv4_site_prefix = ""
        self.home.save()
        lan = CaddyAccessList.objects.create(name="LAN", client_ips="10.x.0.0/16,192.168.1.0/24")
        domain = CaddyDomain.objects.create(domain="nas.example.com", access_list=lan)
        refresh_caddy(self.home, self.device)
        (row,) = caddy_plan(self.home)["rows"]
        self.assertIn("needs an IPv4 site prefix", row["errors"][0])
        self.assertEqual(row["operations"], [])
        with self.assertRaisesMessage(DeviceError, "Select only unblocked"):
            self.sync([str(domain.uid)])
        self.assertEqual(self.device.writes, [])

    def test_a_domain_already_on_the_firewall_blocks(self):
        self.site()
        self.device.add("reverse", FromDomain="nas.example.com", FromPort="443")
        refresh_caddy(self.home, self.device)
        self.assertIn("Import that entry", caddy_plan(self.home)["rows"][0]["errors"][0])

    def test_duplicate_manager_domains_block_each_other(self):
        self.site()
        self.site(port=443)
        self.site(port=8443)
        refresh_caddy(self.home, self.device)
        rows = caddy_plan(self.home)["rows"]
        self.assertEqual(sorted(bool(row["errors"]) for row in rows), [False, True, True])

    def test_nothing_is_written_when_the_device_or_the_manager_changed(self):
        domain = self.site()
        refresh_caddy(self.home, self.device)
        approved = caddy_plan(self.home)["approval_sha256"]
        self.device.add("reverse", FromDomain="new.example.com")
        with self.assertRaisesMessage(DeviceError, "changed since they were read"):
            execute_caddy_sync(self.home, approved, [str(domain.uid)], [], self.device, "test")
        domain.handlers.update(upstream_port=1)
        with self.assertRaisesMessage(DeviceError, "plan changed"):
            execute_caddy_sync(self.home, approved, [str(domain.uid)], [], self.device, "test")
        self.assertEqual(self.device.writes, [])

    def test_a_rejected_write_stops_before_anything_is_applied(self):
        self.site()
        refresh_caddy(self.home, self.device)
        self.device.fail_on = "add handle"
        with self.assertRaises(DeviceError) as caught:
            self.sync()
        self.assertIn("Partial changes may remain", str(caught.exception))
        self.assertNotIn("secret detail", str(caught.exception))
        self.assertNotIn("reconfigure", self.device.writes)
        self.assertTrue(AuditEvent.objects.filter(action="caddy.sync.failed").exists())

    def test_a_failed_apply_and_a_stopped_service_are_reported(self):
        self.site()
        refresh_caddy(self.home, self.device)
        self.device.fail_on = "reconfigure"
        with self.assertRaisesMessage(DeviceError, "Caddy didn't accept them"):
            self.sync()
        self.device.fail_on, self.device.service = None, "stopped"
        refresh_caddy(self.home, self.device)
        CaddyDomain.objects.update(description="again")
        with self.assertRaisesMessage(DeviceError, "Caddy isn't running"):
            self.sync()

    # --- Removing

    def test_deleted_domain_is_removed_only_when_selected_with_everything_under_it(self):
        lan = CaddyAccessList.objects.create(name="LAN", client_ips="192.168.1.0/24")
        domain = self.site("*.example.com", access_list=lan)
        sub = CaddySubdomain.objects.create(parent=domain, domain="tv.example.com")
        CaddyHandler.objects.create(domain=domain, subdomain=sub, upstreams="tv.lan")
        refresh_caddy(self.home, self.device)
        self.sync()
        domain.delete()
        other = self.site("other.example.com")
        self.sync([str(other.uid)])
        self.assertEqual(len(self.device.rows["reverse"]), 2)
        removals = {item["kind"]: item for item in caddy_plan(self.home)["removals"]}
        self.assertEqual(removals.keys(), {"reverse", "accesslist"})
        self.assertEqual(len(removals["reverse"]["includes"]), 3)
        with self.assertRaisesMessage(DeviceError, "still uses an entry selected for removal"):
            self.sync([], [removals["accesslist"]["uuid"]])
        self.device.writes.clear()
        self.assertEqual(self.sync([], [item["uuid"] for item in removals.values()]), (0, 5))
        self.assertEqual(
            self.device.writes,
            ["del handle", "del handle", "del subdomain", "del reverse", "del accesslist", "reconfigure"],
        )
        self.assertEqual(self.row("reverse")["FromDomain"], "other.example.com")

    def test_a_retired_domain_with_a_local_handler_cant_be_removed(self):
        domain = self.site()
        refresh_caddy(self.home, self.device)
        self.sync()
        self.device.add("handle", reverse=self.row("reverse")["uuid"], ToDomain="local.lan", HandlePath="/x")
        refresh_caddy(self.home, self.device)
        self.assertIn("Made on the firewall", caddy_plan(self.home)["rows"][0]["warnings"][0])
        domain.scope = "selected"
        domain.save()
        (item,) = caddy_plan(self.home)["removals"]
        self.assertIn("local.lan", item["blocked"])
        with self.assertRaisesMessage(DeviceError, "Select only unblocked"):
            self.sync([], [item["uuid"]])

    # --- Importing

    def device_site(self, **domain):
        lan = self.device.add("accesslist", accesslistName="LAN", clientIps="192.168.1.0/24,10.0.0.0/8")
        wild = self.device.add(
            "reverse", FromDomain="*.example.com", DnsChallenge="1", accesslist=lan, description="Home", **domain
        )
        sub = self.device.add("subdomain", reverse=wild, FromDomain="tv.example.com", accesslist=lan)
        self.device.add("handle", reverse=wild, subdomain=sub, ToDomain="10.20.10.9,10.20.10.8", ToPort="80")
        return wild

    def test_import_is_lossless_and_the_first_sync_only_adds_tags(self):
        uuid = self.device_site()
        refresh_caddy(self.home, self.device)
        self.assertEqual(import_domains(self.home, [uuid], "test"), 1)
        domain = CaddyDomain.objects.get()
        self.assertEqual((domain.domain, domain.access_list.name), ("*.example.com", "LAN"))
        self.assertTrue(domain.applies_to(self.home) and not domain.applies_to(self.cloud))
        self.assertEqual(domain.handlers.get().upstreams, "10.20.10.9,10.20.10.8")
        self.assertEqual(importable(self.home), [])
        plan = caddy_plan(self.home)
        for op in plan["rows"][0]["operations"]:
            self.assertEqual(op["action"], "update")
            before = next(r for r in observation(self.home)[op["kind"]] if r["uuid"] == op["remote_uuid"])
            self.assertEqual({f for f, v in op["payload"].items() if v != before[f]}, {"description"})
        self.assertEqual(self.device.writes, [])
        self.assertEqual(self.sync(), (4, 0))
        self.assertEqual({k: len(v) for k, v in self.device.rows.items()}, dict.fromkeys(DEFAULTS, 1))
        self.assertEqual(self.row("reverse")["description"], f"Home {short_marker(domain.uid)}")

    def test_import_refuses_other_settings_and_is_all_or_nothing(self):
        bad = self.device_site(CustomCertificate="abc")
        good = self.device.add("reverse", FromDomain="ok.example.com")
        refresh_caddy(self.home, self.device)
        with self.assertRaisesMessage(DeviceError, "uses Certificate"):
            import_domains(self.home, [good, bad], "test")
        odd = self.device.add("reverse", FromDomain="odd.example.com")
        self.device.add("handle", reverse=odd, ToDomain="h.lan", HandlePath='/a"b')
        refresh_caddy(self.home, self.device)
        with self.assertRaisesMessage(DeviceError, "can't be imported"):
            import_domains(self.home, [good, odd], "test")
        self.assertFalse(
            CaddyDomain.objects.exists() or CaddyAccessList.objects.exists() or CaddyOrigin.objects.exists()
        )

    def test_equal_access_lists_are_shared_between_imports(self):
        first = self.device_site()
        refresh_caddy(self.home, self.device)
        import_domains(self.home, [first], "test")
        self.device = FakeCaddy()
        self.device.add("handle", reverse="gone", ToDomain="unused")  # Shifts the device's identities.
        second = self.device_site()
        refresh_caddy(self.cloud, self.device)
        import_domains(self.cloud, [second], "test")
        self.assertEqual((CaddyDomain.objects.count(), CaddyAccessList.objects.count()), (2, 1))
        for fw in (self.home, self.cloud):
            self.assertEqual([len(r["operations"]) for r in caddy_plan(fw)["rows"]], [4])

    # --- Editing and pages

    def test_model_checks(self):
        wild = self.site("*.example.com")
        plain = self.site()
        sub = CaddySubdomain.objects.create(parent=wild, domain="tv.example.com")
        wild.domain = "example.com"
        invalid = [
            wild,
            CaddyDomain(domain="a.example.com", disable_tls=True, dns_challenge=True),
            CaddySubdomain(parent=plain, domain="tv.nas.example.com"),
            CaddySubdomain(parent=wild, domain="tv.other.com"),
            CaddyHandler(domain=plain, subdomain=sub, upstreams="h"),
            CaddyHandler(domain=plain, upstreams="h", path="nope"),
            CaddyHandler(domain=plain, upstreams="h", path="/a {"),
            CaddyAccessList(name="x", client_ips="1.2.3.4", response_message='say "hi"'),
        ]
        for obj in invalid:
            with self.subTest(obj=repr(obj)), self.assertRaises(ValidationError):
                obj.full_clean()

    def test_editors_save_from_the_dialog(self):
        page = self.client.post(
            "/admin/fleet/caddydomain/add/?_modal=1",
            {"_modal": "1", "enabled": "on", "disable_tls": "False", "domain": "Nas.Example.com", "targets": "all"},
        )
        self.assertContains(page, "opn-dialog")
        domain = CaddyDomain.objects.get()
        self.assertEqual((domain.domain, domain.disable_tls), ("nas.example.com", False))
        form = self.client.get(f"/admin/fleet/caddyhandler/add/?_modal=1&domain={domain.pk}")
        self.assertContains(form, f'<option value="{domain.pk}" selected>')
        self.client.post(
            "/admin/fleet/caddyhandler/add/?_modal=1",
            {
                "_modal": "1",
                "enabled": "on",
                "domain": domain.pk,
                "handle_type": "handle",
                "directive": "reverse_proxy",
                "upstream_protocol": "0",
                "upstreams": ["b.lan", "10.x.10.5"],
            },
        )
        self.assertEqual(domain.handlers.get().upstreams, "b.lan,10.x.10.5")

    def test_review_queues_a_job_and_the_worker_writes(self):
        domain = self.site()
        self.assertContains(self.client.get("/services/caddy/"), "Not read")
        refresh_caddy(self.home, self.device)
        self.assertContains(self.client.get("/services/caddy/"), "To synchronize")
        url = f"/services/caddy/{self.home.pk}/sync/"
        page = self.client.get(url)
        self.assertContains(page, "10.20.10.5")
        data = {"approval_sha256": page.context["plan"]["approval_sha256"], "selected": str(domain.uid)}
        self.client.post(url, data)
        self.assertFalse(DeviceJob.objects.exists())
        self.client.post(url, {**data, "acknowledge": "yes"})
        self.assertEqual(self.device.writes, [])
        (job,) = run_pending(client_factory=lambda fw: self.device)
        self.assertEqual(job.status, DeviceJob.SUCCEEDED, job.message)
        self.assertContains(self.client.get("/services/caddy/"), "In sync")
        self.assertContains(self.client.get(f"/jobs/{job.pk}/"), "Return to Caddy")

    def test_import_page_and_permissions(self):
        uuid = self.device_site()
        refresh_caddy(self.home, self.device)
        self.assertContains(self.client.get("/services/caddy/"), "Made on Home")
        viewer = get_user_model().objects.create_user("viewer", password="Test-only-pw-1")
        viewer.user_permissions.add(Permission.objects.get(codename="view_firewall"))
        self.client.force_login(viewer)
        self.assertEqual(self.client.get("/services/caddy/").status_code, 200)
        self.assertEqual(self.client.get(f"/services/caddy/{self.home.pk}/sync/").status_code, 403)
        for action in ("read", "import"):
            self.assertEqual(self.client.post(f"/services/caddy/{self.home.pk}/{action}/").status_code, 403)
        self.client.force_login(self.user)
        self.client.post(f"/services/caddy/{self.home.pk}/import/", {"uuid": uuid})
        self.assertEqual(CaddyDomain.objects.count(), 1)

    def test_page_queries_dont_grow_with_domains(self):
        refresh_caddy(self.home, self.device)
        counts = []
        for start in (0, 5):
            for index in range(start, start + 5):
                self.site(f"n{index}.example.com")
            self.client.get("/services/caddy/")
            with CaptureQueriesContext(
                connection,
            ) as queries:
                self.client.get("/services/caddy/")
            counts.append(len(queries))
        self.assertEqual(counts[0], counts[1])
