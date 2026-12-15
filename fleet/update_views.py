"""Updates page (superusers) and the health check the updater uses (fleet/updates.py, deploy/update.sh)."""

from django.contrib import messages
from django.contrib.auth.decorators import login_required, user_passes_test
from django.db import connection
from django.http import HttpResponse, HttpResponseBadRequest, JsonResponse
from django.shortcuts import redirect, render
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_GET

from . import updates
from .models import AuditEvent, DeviceJob

SUPERUSER = user_passes_test(lambda u: u.is_superuser)


@require_GET
@never_cache
def healthz(request):
    """Answers once the app and its database work: deploy/update.sh waits for this after restarting."""
    with connection.cursor() as cursor:
        cursor.execute("SELECT 1")
    return HttpResponse("ok", content_type="text/plain")


def _context():
    state = updates.status()
    st = state["status"] or {}
    current = state["revision"]["sha"] or st.get("current", "")
    latest = st.get("latest", "")
    return {
        "state": state,
        "st": st,
        "busy": updates.busy(state),
        "current": current,
        "latest": latest,
        "available": bool(latest) and latest != current,
        "active_jobs": DeviceJob.objects.filter(status__in=DeviceJob.ACTIVE).count(),
    }


@login_required
@SUPERUSER
@never_cache
def updates_page(request):
    if request.method == "POST":
        action = request.POST.get("action", "")
        if action not in updates.ACTIONS:
            return HttpResponseBadRequest("Unknown update action")
        if action in ("apply", "rollback") and request.POST.get("confirm") != "yes":
            messages.error(request, "Confirm the restart warning first; nothing was requested.")
            return redirect("updates")
        try:
            body = updates.request(action, request.POST.get("sha", ""), request.user)
        except updates.UpdateError as exc:
            messages.error(request, str(exc))
            return redirect("updates")
        AuditEvent.objects.create(
            actor=request.user.username, action="manager.update." + action, detail=body["sha"][:12] or action
        )
        messages.success(
            request,
            {
                "check": "Checking GitHub for a newer version. This page updates by itself.",
                "apply": "The update was requested. OPNmanager restarts when it is installed; this page follows along.",
                "rollback": "Going back to the previous version was requested. OPNmanager restarts when it is done.",
            }[action],
        )
        return redirect("updates")
    return render(request, "fleet/updates.html", _context())


@login_required
@SUPERUSER
@never_cache
@require_GET
def updates_status(request):
    """Polled by static/updates.js while an update task runs."""
    state = updates.status()
    st = state["status"] or {}
    return JsonResponse(
        {
            "busy": updates.busy(state),
            "state": st.get("state", ""),
            "message": st.get("message", ""),
            "finished_at": st.get("finished_at", ""),
            "log": state["log"],
        }
    )
