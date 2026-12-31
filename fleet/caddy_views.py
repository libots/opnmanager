"""Services: Caddy pages. Planning and device access live in `caddy.py`; editing happens in Django admin."""

from django.contrib import messages
from django.contrib.auth.decorators import login_required, permission_required
from django.shortcuts import get_object_or_404, redirect, render
from django.utils.dateparse import parse_datetime
from django.views.decorators.http import require_POST

from . import caddy
from .jobs import enqueue
from .models import CaddyAccessList, DeviceJob, Firewall
from .opnsense import DeviceError, OPNsenseClient


def _count(number, noun):
    return f"{number} {noun}{'' if number == 1 else 's'}"


@login_required
@permission_required("fleet.view_firewall", raise_exception=True)
def reverse_proxy(request):
    """Every domain with its handlers and its state on each firewall; read, import and review per firewall."""
    domains = caddy.load_domains()
    firewalls = [
        fw for fw in Firewall.objects.select_related("inventory").prefetch_related("caddy_origins") if fw.enabled
    ]
    states, panels = {}, []
    for fw in firewalls:
        inventory = getattr(fw, "inventory", None)
        observed = (inventory.data.get("caddy") if inventory else None) or {}
        plan = caddy.caddy_plan(fw, observed, domains)
        for row in plan["rows"]:
            state = "blocked" if row["errors"] else "pending" if row["operations"] else "in_sync"
            states[(row["id"], fw.pk)] = {"state": state, "errors": row["errors"], "warnings": row["warnings"]}
        panels.append(
            {
                "firewall": fw,
                "service": observed.get("service", ""),
                "read_at": parse_datetime(observed.get("read_at", "") or ""),
                "pending": sum(bool(row["operations"]) for row in plan["rows"]),
                "blocked": sum(bool(row["errors"]) for row in plan["rows"]),
                "removals": len(plan["removals"]),
                "importable": caddy.importable(fw, observed, domains) if observed else [],
            }
        )
    rows = []
    for domain in domains:
        subdomains, handlers = list(domain.subdomains.all()), list(domain.handlers.all())
        cells = []
        for fw in firewalls:
            if not domain.applies_to(fw):
                cells.append({"state": "none"})
            else:
                cells.append(states.get((str(domain.uid), fw.pk), {"state": "unread"}))
        rows.append(
            {
                "domain": domain,
                "handlers": [h for h in handlers if not h.subdomain_id],
                "subdomains": [(s, [h for h in handlers if h.subdomain_id == s.pk]) for s in subdomains],
                "cells": cells,
            }
        )
    return render(
        request,
        "fleet/caddy.html",
        {
            "rows": rows,
            "firewalls": firewalls,
            "panels": panels,
            "access_lists": CaddyAccessList.objects.all(),
            "columns": len(firewalls) + 2,
        },
    )


@login_required
@permission_required(("fleet.view_firewall", "fleet.refresh_firewall"), raise_exception=True)
@require_POST
def read_caddy(request, pk):
    fw = get_object_or_404(Firewall, pk=pk, enabled=True)
    try:
        state = caddy.refresh_caddy(fw, OPNsenseClient(fw))
        messages.success(
            request,
            f"{fw.name}: read {_count(len(state[caddy.DOMAIN]), 'domain')}, "
            f"{_count(len(state[caddy.SUBDOMAIN]), 'subdomain')} and {_count(len(state[caddy.HANDLER]), 'handler')}. "
            "Nothing was changed on the firewall.",
        )
    except DeviceError as exc:
        messages.error(request, f"{fw.name}: {exc} Nothing was changed on the firewall.")
    return redirect("caddy")


@login_required
@permission_required(
    (
        "fleet.view_firewall",
        "fleet.add_caddydomain",
        "fleet.add_caddysubdomain",
        "fleet.add_caddyhandler",
        "fleet.add_caddyaccesslist",
    ),
    raise_exception=True,
)
@require_POST
def import_domains(request, pk):
    """Adopt selected device domains (read earlier) with everything they use. Device unchanged."""
    fw = get_object_or_404(Firewall, pk=pk, enabled=True)
    try:
        count = caddy.import_domains(fw, request.POST.getlist("uuid"), request.user.username)
        messages.success(request, f"Imported {_count(count, 'domain')} from {fw.name}. The firewall is unchanged.")
    except DeviceError as exc:
        messages.error(request, f"{exc} Nothing was imported.")
    return redirect("caddy")


@login_required
@permission_required(("fleet.view_firewall", "fleet.sync_caddy"), raise_exception=True)
def sync_caddy(request, pk):
    """Review what differs on one firewall (from its last read); applying runs as a job."""
    fw = get_object_or_404(Firewall, pk=pk)
    if request.method == "POST":
        params = {
            "approval_sha256": request.POST.get("approval_sha256", ""),
            "selected": [v for v in request.POST.getlist("selected") if v],
            "remove": [v for v in request.POST.getlist("remove") if v],
        }
        try:
            if request.POST.get("acknowledge") != "yes":
                raise DeviceError("Confirm the warning before synchronizing.")
            if not params["selected"] and not params["remove"]:
                raise DeviceError("Select at least one domain or removal.")
            job = enqueue(fw, DeviceJob.CADDY_SYNC, params, request.user.username)
        except DeviceError as exc:
            messages.error(request, f"{exc} Nothing was queued.")
            return redirect("caddy_sync", pk=pk)
        return redirect("job", pk=job.pk)
    observed = caddy.observation(fw)
    plan = caddy.caddy_plan(fw, observed)
    for row in plan["rows"]:
        for op in row["operations"]:
            op["kind_label"] = caddy.KIND_LABELS[op["kind"]]
    return render(
        request,
        "fleet/caddy_sync.html",
        {
            "firewall": fw,
            "plan": plan,
            "changing": [row for row in plan["rows"] if row["operations"] or row["errors"]],
            "unchanged": [row for row in plan["rows"] if not row["operations"] and not row["errors"]],
            "actionable": any(row["operations"] for row in plan["rows"]) or bool(plan["removals"]),
            "read_at": parse_datetime(observed.get("read_at", "") or ""),
        },
    )
