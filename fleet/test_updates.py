"""Updates page and health check (fleet/updates.py, fleet/update_views.py). deploy/update.sh itself is checked by
shellcheck in CI and was tried end to end against a scratch folder (docs/deployment.md, "Trying update.sh"). The
systemd units and run-local.sh are checked against the pinned Gunicorn's options."""

import json
import re
import shlex
import tempfile
from pathlib import Path

from django.contrib.auth import get_user_model
from django.test import SimpleTestCase, TestCase, override_settings
from gunicorn.config import Config

from fleet import updates
from fleet.models import AuditEvent, DeviceJob, Firewall


class UpdatesPageTests(TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="opnmanager-updates-"))
        self.dir = self.tmp / "update"
        self.admin = get_user_model().objects.create_superuser("root-test", password="Test-only-password-1")
        self.client.force_login(self.admin)

    def on(self):
        return override_settings(SELF_UPDATE=True, UPDATE_DIR=str(self.dir), IN_CONTAINER=False)

    def post(self, **data):
        return self.client.post("/settings/updates/", data)

    def write(self, name, data):
        self.dir.mkdir(parents=True, exist_ok=True)
        (self.dir / name).write_text(json.dumps(data) if not isinstance(data, str) else data)

    def test_off_by_default(self):
        page = self.client.get("/settings/updates/")
        self.assertContains(page, "Updating from this page is turned off")
        self.assertNotContains(page, "Check for updates")
        self.post(action="check")
        self.assertFalse((self.dir / "request.json").exists())
        self.assertEqual(updates.status()["mode"], "off")

    def test_container_mode_never_writes_requests(self):
        with self.on(), override_settings(IN_CONTAINER=True):
            self.assertContains(self.client.get("/settings/updates/"), "pulling a newer image")
            self.post(action="check")
        self.assertFalse((self.dir / "request.json").exists())

    def test_superusers_only(self):
        staff = get_user_model().objects.create_user("staff-test", password="Test-only-password-1", is_staff=True)
        self.client.force_login(staff)
        with self.on():
            self.assertEqual(self.client.get("/settings/updates/").status_code, 302)
            self.post(action="check")
            self.assertEqual(self.client.get("/settings/updates/status/").status_code, 302)
        self.assertFalse((self.dir / "request.json").exists())
        self.assertNotContains(self.client.get("/settings/"), "/settings/updates/")

    def test_check_writes_one_request_at_a_time(self):
        with self.on():
            self.post(action="check")
            self.assertEqual(json.loads((self.dir / "request.json").read_text())["action"], "check")
            self.assertTrue(AuditEvent.objects.filter(action="manager.update.check", actor="root-test").exists())
            page = self.client.get("/settings/updates/")
            self.assertContains(page, "Waiting for the updater to start")
            self.assertContains(page, 'data-busy="1"')
            response = self.client.post("/settings/updates/", {"action": "apply", "sha": "a" * 40, "confirm": "yes"})
            self.assertContains(self.client.get(response.url), "already in progress")
            (self.dir / "request.json").unlink()
            self.write("status.json", {"state": "running", "message": "Migrating"})
            self.post(action="check")
            self.assertFalse((self.dir / "request.json").exists())

    def test_apply_needs_a_commit_and_confirmation(self):
        with self.on():
            self.assertEqual(self.post(action="reboot").status_code, 400)
            self.post(action="apply", sha="main; rm -rf /", confirm="yes")
            self.post(action="apply", sha="abc1234")
            self.assertFalse((self.dir / "request.json").exists())
            self.post(action="apply", sha="abc1234", confirm="yes")
        self.assertEqual(
            json.loads((self.dir / "request.json").read_text()),
            {"action": "apply", "sha": "abc1234", "by": "root-test"},
        )

    def test_rollback_needs_a_previous_release(self):
        with self.on():
            self.post(action="rollback", confirm="yes")
            self.assertFalse((self.dir / "request.json").exists())
            self.write("status.json", {"state": "idle", "can_rollback": True})
            self.assertContains(self.client.get("/settings/updates/"), "Go back to the previous version")
            self.post(action="rollback", confirm="yes")
        self.assertEqual(json.loads((self.dir / "request.json").read_text())["action"], "rollback")

    def test_page_shows_available_changes_and_active_jobs(self):
        fw = Firewall.objects.create(name="Lab", base_url="https://lab.invalid")
        DeviceJob.objects.create(firewall=fw, kind=DeviceJob.RULES_DEPLOY, actor="x")
        commits = [{"sha": "b" * 40, "date": "2026-12-01T10:00:00Z", "subject": "Show <b>things</b>"}]
        self.write(
            "status.json",
            {"state": "idle", "branch": "main", "latest": "b" * 40, "current": "c" * 40, "commits": commits,
             "checked_at": "2026-12-15T10:00:00Z", "can_rollback": False},
        )  # fmt: skip
        with self.on():
            page = self.client.get("/settings/updates/")
        self.assertContains(page, "Install bbbbbbb")
        self.assertContains(page, "Show &lt;b&gt;things&lt;/b&gt;")
        self.assertContains(page, "1 device job is queued or running")
        self.assertNotContains(page, "Go back to the previous version")

    def test_status_json_returns_the_log_tail(self):
        self.write("status.json", {"state": "running", "message": "Installing requirements"})
        self.write("log", "x" * 30000 + "\nDone")
        with self.on():
            data = self.client.get("/settings/updates/status/").json()
        self.assertTrue(data["busy"])
        self.assertEqual(data["message"], "Installing requirements")
        self.assertTrue(data["log"].endswith("Done"))
        self.assertLessEqual(len(data["log"]), updates.LOG_TAIL)

    def test_revision(self):
        with override_settings(BASE_DIR=self.tmp):
            self.assertEqual(updates.revision()["sha"], "")
            (self.tmp / "REVISION.json").write_text(json.dumps({"sha": "d" * 40, "ref": "main", "built_at": "x"}))
            self.assertEqual(updates.revision(), {"sha": "d" * 40, "ref": "main", "built_at": "x"})
            self.assertContains(self.client.get("/settings/updates/"), "d" * 12)


class HealthCheckTests(TestCase):
    def test_answers_without_signing_in(self):
        response = self.client.get("/healthz")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.content, b"ok")

    @override_settings(SECURE_SSL_REDIRECT=True, ALLOWED_HOSTS=["manager.example.org", "localhost"])
    def test_plain_http_on_localhost_is_not_redirected(self):
        self.assertEqual(self.client.get("/healthz", HTTP_HOST="localhost").status_code, 200)
        self.assertEqual(self.client.get("/", HTTP_HOST="manager.example.org").status_code, 301)


REPO = Path(__file__).resolve().parent.parent


def gunicorn_commands():
    """Yield (source, argv after the gunicorn binary) for every place the deployment starts Gunicorn."""
    for unit in sorted((REPO / "deploy" / "systemd").glob("*.service")):
        for line in unit.read_text().splitlines():
            if line.startswith("ExecStart=") and "/gunicorn " in line:
                argv = shlex.split(line.removeprefix("ExecStart="))
                yield unit.name, argv[1:]
    script = (REPO / "scripts" / "run-local.sh").read_text()
    for match in re.finditer(r"^\.venv/bin/gunicorn (.*?)(?<!\\)$", script, re.M | re.S):
        yield "run-local.sh", shlex.split(match.group(1).replace("\\\n", " "))


class GunicornOptionTests(SimpleTestCase):
    def test_every_gunicorn_command_parses_with_the_installed_gunicorn(self):
        commands = list(gunicorn_commands())
        self.assertEqual({source for source, _ in commands}, {"opnmanager.service", "run-local.sh"})
        parser = Config().parser()
        # argparse exits on an unknown option; turn that into a failure that names the command.
        parser.error = lambda message: self.fail(message)
        for source, argv in commands:
            with self.subTest(source=source):
                args = parser.parse_args(argv)
                self.assertEqual(args.args, ["config.wsgi:application"])
