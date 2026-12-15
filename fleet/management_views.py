import json

from django.conf import settings
from django.contrib import messages
from django.contrib.auth.decorators import login_required, permission_required, user_passes_test
from django.core import signing
from django.http import HttpResponseBadRequest
from django.shortcuts import get_object_or_404, redirect, render
from django.utils.http import url_has_allowed_host_and_scheme
from django.views.decorators.debug import sensitive_post_parameters
from django.views.decorators.http import require_POST

from .alias_sync import digest
from .jobs import enqueue
from .models import AuditEvent, DeviceInventory, DeviceJob, Firewall, FirmwareJob, VirtualIP
from .opnsense import DeviceError, OPNsenseClient
from .system_management import (
    firmware_action,
    read_vips,
    refresh_firmware,
    refresh_inventory,
    update_state,
    vip_plan,
    vip_review_digest,
)


def chosen(request):
    ids = request.GET.getlist("firewalls")
    return (
        list(Firewall.objects.filter(pk__in=[v for v in ids if v.isdigit()]))
        if "firewalls" in request.GET or "selection" in request.GET
        else list(Firewall.objects.all())
    )


@login_required
@permission_required("fleet.view_firewall", raise_exception=True)
def interfaces(request):
    devices = chosen(request)
    names = sorted(
        {
            r.get("name")
            for fw in devices
            for r in getattr(getattr(fw, "inventory", None), "data", {}).get("interfaces", [])
            if r.get("name")
        }
    )
    rows = []
    for name in names:
        cells = []
        for fw in devices:
            inventory = getattr(getattr(fw, "inventory", None), "data", {})
            observed = next((r for r in inventory.get("interfaces", []) if r["name"] == name), None)
            cells.append(
                {
                    "firewall": fw,
                    "observed": observed,
                    "observed_at": getattr(getattr(fw, "inventory", None), "updated_at", None),
                }
            )
        rows.append({"name": name, "cells": cells})
    return render(
        request,
        "fleet/interface_matrix.html",
        {"devices": devices, "all_firewalls": Firewall.objects.all(), "rows": rows},
    )


@login_required
@permission_required(("fleet.refresh_firewall", "fleet.view_firewall"), raise_exception=True)
@require_POST
def read_interfaces(request):
    for fw in Firewall.objects.filter(pk__in=request.POST.getlist("selected_firewalls"), enabled=True):
        try:
            refresh_inventory(fw, OPNsenseClient(fw))
            messages.success(request, fw.name + ": interface inventory refreshed.")
        except DeviceError as exc:
            messages.error(request, fw.name + ": " + str(exc))
    target = request.POST.get("next", "")
    if url_has_allowed_host_and_scheme(target, {request.get_host()}, request.is_secure()):
        return redirect(target)
    return redirect("interface_overview")


@login_required
@permission_required("fleet.view_firewall", raise_exception=True)
def firmware(request, updates=False):
    rows = []
    for fw in Firewall.objects.all():
        inventory = getattr(getattr(fw, "inventory", None), "data", {})
        status = inventory.get("firmware", {})
        rows.append(
            {
                "firewall": fw,
                "status": status,
                "state": update_state(status) if fw.enabled else "disabled",
                "job": fw.firmwarejob_set.first(),
            }
        )
    return render(request, "fleet/firmware.html", {"rows": rows, "updates": updates})


@login_required
@permission_required(("fleet.refresh_firewall", "fleet.view_firewall"), raise_exception=True)
@require_POST
def firmware_task(request):
    action = request.POST.get("action")
    if action not in ("check", "refresh", "update"):
        return HttpResponseBadRequest("Unknown firmware action")
    if action == "update" and not request.user.has_perm("fleet.install_firmware"):
        from django.core.exceptions import PermissionDenied

        raise PermissionDenied
    if action == "update" and request.POST.get("confirm") != "yes":
        messages.error(request, "Confirm the firmware update warning first.")
        return redirect("firmware_updates")
    for fw in Firewall.objects.filter(pk__in=request.POST.getlist("selected_firewalls"), enabled=True):
        try:
            client = OPNsenseClient(fw)
            if action == "refresh":
                refresh_firmware(fw, client)
            else:
                firmware_action(fw, action, client, request.user.username)
            messages.success(
                request, fw.name + ": " + action + " request completed; verify the reported device status."
            )
        except DeviceError as exc:
            messages.error(request, fw.name + ": " + str(exc))
    if action == "check":
        messages.info(
            request,
            "A check downloads the package catalog on each firewall, which takes a minute. Refresh the update status "
            "afterwards to see core and plugin updates.",
        )
    target = request.POST.get("next", "")
    if url_has_allowed_host_and_scheme(target, {request.get_host()}, request.is_secure()):
        return redirect(target)
    return redirect("firmware_updates" if action == "update" else "firmware_status")


@login_required
@permission_required("fleet.view_firewall", raise_exception=True)
def deployment_overview(request):
    return render(
        request,
        "fleet/deployment_overview.html",
        {
            "devices": Firewall.objects.all(),
            "jobs": FirmwareJob.objects.select_related("firewall")[:30],
            "device_jobs": DeviceJob.objects.select_related("firewall").order_by("-created_at", "-pk")[:20],
        },
    )


@login_required
@permission_required(("fleet.view_virtualip", "fleet.view_firewall"), raise_exception=True)
def virtual_ips(request):
    return render(
        request,
        "fleet/virtual_ips.html",
        {
            "devices": Firewall.objects.all(),
            "desired": VirtualIP.objects.select_related("interface"),
            "observations": [
                {"firewall": fw, "rows": getattr(getattr(fw, "inventory", None), "data", {}).get("vips", [])}
                for fw in Firewall.objects.all()
            ],
        },
    )


@login_required
@permission_required(("fleet.view_firewall", "fleet.change_virtualip", "fleet.sync_definitions"), raise_exception=True)
def review_vip(request, pk, vip_id):
    """Review one desired VIP against the device; applying it is queued for the job worker."""
    fw = get_object_or_404(Firewall, pk=pk, enabled=True)
    vip = get_object_or_404(VirtualIP, pk=vip_id)
    if not vip.applies_to(fw):
        return HttpResponseBadRequest("VIP does not target this firewall")
    try:
        if request.method == "POST":
            try:
                approved = signing.loads(request.POST.get("approval", ""), salt="vip-review", max_age=600)
            except signing.BadSignature:
                raise DeviceError("Virtual IP review expired or is invalid. Review again.") from None
            if approved.get("firewall") != fw.pk or approved.get("vip") != vip.pk:
                raise DeviceError("Device or desired VIP changed. Review again.")
            # The worker re-reads the device and must reproduce the reviewed digest before writing.
            job = enqueue(
                fw, DeviceJob.VIP_APPLY, {"vip_id": vip.pk, "digest": approved["digest"]}, request.user.username
            )
            return redirect("job", pk=job.pk)
        observed = read_vips(OPNsenseClient(fw))
        plan = vip_plan(fw, vip, observed)
        token = signing.dumps(
            {"firewall": fw.pk, "vip": vip.pk, "digest": vip_review_digest(observed, plan)}, salt="vip-review"
        )
        return render(request, "fleet/vip_review.html", {"firewall": fw, "vip": vip, "plan": plan, "approval": token})
    except DeviceError as exc:
        if request.method == "POST":
            AuditEvent.objects.create(actor=request.user.username, action="vip.apply.failed", detail=fw.name)
        messages.error(request, str(exc))
        return redirect("virtual_ips")


@login_required
@user_passes_test(lambda u: u.is_superuser)
@sensitive_post_parameters("client_secret")
def oidc_options(request):
    from .credentials import cipher
    from .forms import OIDCSettingsForm
    from .oidc_storage import FIELDS, save

    path = settings.DATA_DIR / ".oidc-settings.json"
    stored = json.loads(path.read_text()) if path.exists() else {}
    mapping = dict(
        zip(
            ("issuer", "client_id", "authorization_endpoint", "token_endpoint", "user_endpoint", "jwks_endpoint"),
            FIELDS,
            strict=True,
        )
    )
    initial = {field: stored.get(key, getattr(settings, key, "")) for field, key in mapping.items()}
    initial["enabled"] = stored.get("OIDC_ENABLED", settings.OIDC_ENABLED)
    form = OIDCSettingsForm(request.POST if request.method == "POST" else None, initial=initial)
    if request.method == "POST" and form.is_valid():
        data = {key: form.cleaned_data[field] for field, key in mapping.items()}
        data["OIDC_ENABLED"] = form.cleaned_data["enabled"]
        if form.cleaned_data["client_secret"]:
            data["encrypted_secret"] = cipher().encrypt(form.cleaned_data["client_secret"].encode()).decode()
        elif stored.get("encrypted_secret"):
            data["encrypted_secret"] = stored["encrypted_secret"]
        elif getattr(settings, "OIDC_RP_CLIENT_SECRET", ""):
            data["encrypted_secret"] = cipher().encrypt(settings.OIDC_RP_CLIENT_SECRET.encode()).decode()
        if data["OIDC_ENABLED"] and not data.get("encrypted_secret"):
            form.add_error("client_secret", "A client secret is required.")
        else:
            save(settings.DATA_DIR, data)
            AuditEvent.objects.create(actor=request.user.username, action="oidc.saved", detail="Restart required")
            messages.success(
                request, "OIDC settings saved. Restart the manager to activate them. Local accounts remain available."
            )
            return redirect("oidc_options")
    return render(request, "fleet/oidc_options.html", {"form": form})


@login_required
@user_passes_test(lambda u: u.is_superuser)
@sensitive_post_parameters("passphrase", "confirm_passphrase")
def backup_restore(request):
    from django.http import HttpResponse

    from .backup import BackupError, create_backup, restore_backup
    from .forms import BackupForm, RestoreForm

    backup_form, restore_form = BackupForm(prefix="backup"), RestoreForm(prefix="restore")
    if request.method == "POST" and "download" in request.POST:
        backup_form = BackupForm(request.POST, prefix="backup")
        if backup_form.is_valid():
            passphrase = backup_form.cleaned_data["passphrase"]
            filename, data, manifest = create_backup(passphrase)
            detail = "with encrypted firewall credentials" if passphrase else "without firewall credentials"
            AuditEvent.objects.create(actor=request.user.username, action="backup.downloaded", detail=detail)
            response = HttpResponse(data, content_type="application/zip")
            response["Content-Disposition"] = f'attachment; filename="{filename}"'
            return response
    elif request.method == "POST" and "restore" in request.POST:
        restore_form = RestoreForm(request.POST, request.FILES, prefix="restore")
        if restore_form.is_valid():
            try:
                result = restore_backup(
                    restore_form.cleaned_data["backup"],
                    restore_form.cleaned_data["passphrase"],
                    actor=request.user.username,
                )
            except BackupError as exc:
                AuditEvent.objects.create(actor=request.user.username, action="backup.restore.failed", detail=str(exc))
                restore_form.add_error(None, str(exc))
            else:
                from django.contrib.auth import logout
                from django.contrib.contenttypes.models import ContentType

                ContentType.objects.clear_cache()
                logout(request)
                return render(request, "fleet/restore_done.html", {"result": result})
    return render(
        request,
        "fleet/backup_restore.html",
        {"backup_form": backup_form, "restore_form": restore_form, "safety_folder": settings.DATA_DIR / "backups"},
    )


@login_required
@permission_required(("fleet.view_dnsprofile", "fleet.view_firewall"), raise_exception=True)
def dns_general(request):
    from .models import DNSProfile

    profiles = list(DNSProfile.objects.all())
    rows = [
        {"firewall": fw, "profiles": [profile for profile in profiles if profile.applies_to(fw)]}
        for fw in Firewall.objects.all()
    ]
    return render(request, "fleet/dns_general.html", {"rows": rows})


@login_required
@permission_required(("fleet.view_firewall", "fleet.view_virtualip", "fleet.refresh_firewall"), raise_exception=True)
@require_POST
def refresh_vips(request):
    for fw in Firewall.objects.filter(pk__in=request.POST.getlist("selected_firewalls"), enabled=True):
        try:
            rows = read_vips(OPNsenseClient(fw))
            inventory, _ = DeviceInventory.objects.get_or_create(firewall=fw)
            inventory.data = {**inventory.data, "vips": rows}
            inventory.save()
            messages.success(request, fw.name + ": virtual IP inventory refreshed.")
        except DeviceError as exc:
            messages.error(request, fw.name + ": " + str(exc))
    return redirect("virtual_ips")


@login_required
@permission_required(("fleet.view_firewall", "fleet.add_virtualip"), raise_exception=True)
@require_POST
def adopt_vip(request, pk, uuid):
    from django.core.exceptions import ValidationError
    from django.db import transaction

    from .models import VirtualIPOrigin

    fw = get_object_or_404(Firewall, pk=pk)
    rows = getattr(getattr(fw, "inventory", None), "data", {}).get("vips", [])
    row = next((r for r in rows if r.get("uuid") == str(uuid)), None)
    if not row:
        messages.error(request, "Refresh virtual IP inventory before adopting.")
        return redirect("virtual_ips")
    try:
        with transaction.atomic():
            if VirtualIPOrigin.objects.filter(firewall=fw, remote_uuid=str(uuid)).exists():
                raise DeviceError("This virtual IP has already been adopted.")
            if row.get("mode") not in ("ipalias", "proxyarp"):
                raise DeviceError("Only IP Alias and Proxy ARP definitions can be adopted here; manage CARP on-device.")
            mapping = fw.interface_mappings.filter(device_interface=row.get("interface")).first()
            if not mapping:
                raise DeviceError("Map this virtual IP interface to a logical interface first.")
            desired = VirtualIP(
                name=(fw.name[:40] + " " + row.get("subnet", "")[:45] + " " + str(uuid)[:8])[:100],
                interface=mapping.logical_interface,
                network=row.get("subnet", "") + "/" + row.get("subnet_bits", ""),
                mode=row["mode"],
                scope="selected",
            )
            desired.full_clean()
            desired.save()
            desired.firewalls.add(fw)
            VirtualIPOrigin.objects.create(firewall=fw, virtual_ip=desired, remote_uuid=str(uuid))
            AuditEvent.objects.create(actor=request.user.username, action="vip.adopted", detail=fw.name)
            messages.success(request, "Virtual IP adopted into manager definitions; device unchanged.")
    except (DeviceError, ValidationError) as exc:
        messages.error(request, str(exc))
    return redirect("virtual_ips")


@login_required
@permission_required(("fleet.view_firewall", "fleet.delete_virtualip", "fleet.sync_definitions"), raise_exception=True)
def delete_vip(request, pk, uuid):
    """Review deleting one device VIP; the deletion is queued for the job worker."""
    fw = get_object_or_404(Firewall, pk=pk, enabled=True)
    try:
        if request.method == "POST":
            try:
                approved = signing.loads(request.POST.get("approval", ""), salt="vip-delete", max_age=600)
            except signing.BadSignature:
                raise DeviceError("Deletion review expired. Review again.") from None
            if approved.get("firewall") != fw.pk or approved.get("uuid") != str(uuid):
                raise DeviceError("Virtual IP configuration changed. Review again.")
            # The worker re-reads the device and must reproduce the reviewed digest before deleting.
            job = enqueue(
                fw, DeviceJob.VIP_DELETE, {"uuid": str(uuid), "digest": approved["digest"]}, request.user.username
            )
            return redirect("job", pk=job.pk)
        rows = read_vips(OPNsenseClient(fw))
        row = next((r for r in rows if r.get("uuid") == str(uuid)), None)
        if not row:
            raise DeviceError("Virtual IP no longer exists. Refresh inventory.")
        if row.get("mode") == "carp":
            raise DeviceError("CARP deletion is device-local because of HA dependencies.")
        expected = {"firewall": fw.pk, "uuid": str(uuid), "digest": digest(rows)}
        return render(
            request,
            "fleet/vip_delete.html",
            {"firewall": fw, "row": row, "approval": signing.dumps(expected, salt="vip-delete")},
        )
    except DeviceError as exc:
        if request.method == "POST":
            AuditEvent.objects.create(actor=request.user.username, action="vip.delete.failed", detail=fw.name)
        messages.error(request, str(exc))
        return redirect("virtual_ips")
