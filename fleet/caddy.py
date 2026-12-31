"""Caddy reverse proxy (os-caddy plugin) on OPNsense: read, import, plan and reviewed synchronization.

Four kinds of plugin objects are managed, always written in this order because later ones refer to
earlier ones by device UUID: access lists, domains, subdomains, handlers. Device identity is the usual
`[om:<12 hex>]` description suffix, or the UUID an object was imported from (`CaddyOrigin`).

Only the search endpoints of those four lists are read. The plugin's whole-model endpoints also return
the DNS provider's API key, so they're never called. A setting the manager doesn't model (custom
certificate, basic auth, headers, load balancing…) refuses an import and is left alone by an update.

Writes follow the shared safety pattern: reviewed digest → write lock → preflight re-read compared with
the reviewed observation → write → reconfigure → readback verify → store observation → audit.
"""

from urllib.parse import quote

from django.core.exceptions import ValidationError
from django.db import transaction
from django.utils import timezone

from .alias_sync import digest
from .caddy_values import canonical_networks, resolve_networks, resolve_upstreams, split_list
from .ipam import TemplateError
from .locks import device_write_lock
from .models import (
    AuditEvent,
    CaddyAccessList,
    CaddyDomain,
    CaddyHandler,
    CaddyOrigin,
    CaddySubdomain,
    DeviceInventory,
    ScopedPolicy,
)
from .opnsense import DeviceError
from .rule_identity import marker_of, short_marker, tagged, untagged

SEARCH = {"current": 1, "rowCount": -1, "searchPhrase": ""}
API = "/api/caddy/reverse_proxy/"
LIMIT = 2000  # Rows per list; a firewall with more is refused rather than read in part.

ACCESS_LIST, DOMAIN, SUBDOMAIN, HANDLER = "accesslist", "reverse", "subdomain", "handle"
KINDS = (ACCESS_LIST, DOMAIN, SUBDOMAIN, HANDLER)  # Write order; removals go the other way.
ENDPOINT = {ACCESS_LIST: "access_list", DOMAIN: "reverse_proxy", SUBDOMAIN: "subdomain", HANDLER: "handle"}
KIND_LABELS = {ACCESS_LIST: "Access list", DOMAIN: "Domain", SUBDOMAIN: "Subdomain", HANDLER: "Handler"}

# Managed fields of each kind, with OPNsense's labels, in its dialog order.
FIELDS = {
    ACCESS_LIST: {
        "accesslistName": "Access List Name",
        "clientIps": "Client IP Addresses",
        "accesslistInvert": "Invert List",
        "HttpResponseCode": "HTTP Response Code",
        "HttpResponseMessage": "HTTP Response Message",
        "RequestMatcher": "Request Matcher",
        "description": "Description",
    },
    DOMAIN: {
        "enabled": "Enabled",
        "DisableTls": "Protocol",
        "FromDomain": "Domain",
        "FromPort": "Port",
        "DnsChallenge": "DNS-01 Challenge",
        "description": "Description",
        "accesslist": "Access List",
        "AccessLog": "HTTP Access Log",
    },
    SUBDOMAIN: {
        "enabled": "Enabled",
        "reverse": "Domain",
        "FromDomain": "Subdomain",
        "description": "Description",
        "accesslist": "Access List",
    },
    HANDLER: {
        "enabled": "Enabled",
        "reverse": "Domain",
        "subdomain": "Subdomain",
        "HandleType": "Handler",
        "HandlePath": "Path",
        "accesslist": "Access List",
        "HandleDirective": "Directive",
        "HttpTls": "Protocol",
        "ToDomain": "Upstream Domain",
        "ToPort": "Upstream Port",
        "ToPath": "Upstream Path",
        "HttpTlsInsecureSkipVerify": "TLS Insecure Skip Verify",
        "HttpTlsServerName": "TLS Server Name",
        "description": "Description",
    },
}
BOOLEANS = {"enabled", "accesslistInvert", "DnsChallenge", "AccessLog", "HttpTlsInsecureSkipVerify"}
RELATIONS = {"reverse": DOMAIN, "subdomain": SUBDOMAIN, "accesslist": ACCESS_LIST}
CHOICES = {
    "DisableTls": {"0": "https://", "1": "http://"},
    "HttpTls": {"0": "http://", "1": "https://", "2": "h2c://"},
}
# Settings the manager doesn't model, by their OPNsense labels (others show their field name).
OTHER_LABELS = {
    "CustomCertificate": "Certificate",
    "AcmePassthrough": "HTTP-01 Challenge Redirection",
    "DnsChallengeOverrideDomain": "DNS-01 Override Domain",
    "DynDns": "Dynamic DNS",
    "header": "HTTP Headers",
    "basicauth": "Basic Auth",
    "ClientAuthTrustPool": "Client Auth Trust Pool",
    "ClientAuthMode": "Client Auth Mode",
    "ForwardAuth": "Forward Auth",
    "HttpVersion": "HTTP Version",
    "HttpKeepalive": "HTTP Keepalive",
    "HttpTlsTrustedCaCerts": "TLS Trust Pool",
    "lb_policy": "Load Balance Policy",
    "PassiveHealthFailDuration": "Fail Duration",
    "health_uri": "Health URI",
}
ZERO_IS_SET = {"HttpKeepalive", "lb_try_interval"}  # Here "0" is a choice, not "off".


# --- Reading ---------------------------------------------------------------------------------------


def _canonical(field, value):
    value = str(value if value is not None else "").strip()
    if field in BOOLEANS:
        return "1" if value == "1" else "0"
    if field == "clientIps":
        return canonical_networks(value)
    if field == "ToDomain":
        return ",".join(split_list(value.lower()))
    if field in ("FromDomain", "HttpTlsServerName"):
        return value.lower()
    return value


def _row(kind, raw):
    missing = [field for field in FIELDS[kind] if field not in raw]
    if missing or not raw.get("uuid"):
        raise DeviceError(
            "This firewall's Caddy plugin doesn't report the settings OPNmanager manages "
            f"({', '.join(missing) or 'uuid'}). Update os-caddy on the firewall, then read Caddy again."
        )
    other = [
        OTHER_LABELS.get(field, field)
        for field, value in raw.items()
        if field not in FIELDS[kind]
        and field != "uuid"
        and not field.startswith("%")
        and str(value if value is not None else "").strip() not in (("",) if field in ZERO_IS_SET else ("", "0"))
    ]
    values = {field: _canonical(field, raw[field]) for field in FIELDS[kind]}
    # Names of other settings in use, never their values.
    return {"uuid": str(raw["uuid"]), **values, "other": sorted(other)}


def _search(client, kind):
    response = client.post(f"{API}search_{ENDPOINT[kind]}", SEARCH, write=False)
    rows = response.get("rows") if isinstance(response, dict) else None
    if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
        raise DeviceError("Unsupported Caddy response from the firewall. Check that os-caddy is up to date.")
    if len(rows) > LIMIT:
        raise DeviceError(f"The firewall has more than {LIMIT} Caddy entries of one kind; OPNmanager can't manage it.")
    return sorted((_row(kind, row) for row in rows), key=lambda row: row["uuid"])


def read_state(client):
    """The Caddy service status and the four managed lists as the firewall reports them. Read-only."""
    try:
        service = client.get("/api/caddy/service/status")
    except DeviceError as exc:
        if exc.status_code == 404:
            raise DeviceError(
                "The Caddy plugin isn't installed on this firewall. Install os-caddy under "
                "System: Firmware: Plugins, then read Caddy again.",
                404,
            ) from exc
        raise
    status = str(service.get("status", "")) if isinstance(service, dict) else ""
    state = {"service": status if status in ("running", "stopped", "disabled") else "unknown"}
    for kind in KINDS:
        state[kind] = _search(client, kind)
    return state


def _store(firewall, state):
    inventory, _ = DeviceInventory.objects.get_or_create(firewall=firewall)
    inventory.data = {**inventory.data, "caddy": {**state, "read_at": timezone.now().isoformat(timespec="seconds")}}
    inventory.save()
    return inventory.data["caddy"]


def refresh_caddy(firewall, client):
    return _store(firewall, read_state(client))


def observation(firewall):
    inventory = DeviceInventory.objects.filter(firewall=firewall).first()
    return (inventory.data.get("caddy") if inventory else None) or {}


def fingerprint(state):
    """What a write depends on: the four lists. The service status may change by itself."""
    return digest({kind: state.get(kind, []) for kind in KINDS})


# --- Planning --------------------------------------------------------------------------------------


def load_domains():
    """Every manager domain with all it needs, in a fixed number of queries; share it between plans."""
    return list(
        CaddyDomain.objects.select_related("access_list").prefetch_related(
            *ScopedPolicy.SCOPE_PREFETCH, "subdomains__access_list", "handlers__access_list", "handlers__subdomain"
        )
    )


def _flag(value):
    return "1" if value else "0"


def _text(value):
    return "" if value is None else str(value)


def _reference(obj):
    return f"@{obj.uid}" if obj is not None else ""


def _payload(kind, obj, firewall):
    """What the firewall should hold; relations are "@<uid>" until the device UUID is known."""
    if kind == ACCESS_LIST:
        fields = {
            "accesslistName": obj.name,
            "clientIps": resolve_networks(obj.client_ips, firewall),
            "accesslistInvert": _flag(obj.invert),
            "HttpResponseCode": _text(obj.response_code),
            "HttpResponseMessage": obj.response_message,
            "RequestMatcher": obj.request_matcher,
        }
    elif kind == DOMAIN:
        fields = {
            "enabled": _flag(obj.enabled),
            "DisableTls": _flag(obj.disable_tls),
            "FromDomain": obj.domain,
            "FromPort": _text(obj.port),
            "DnsChallenge": _flag(obj.dns_challenge),
            "accesslist": _reference(obj.access_list),
            "AccessLog": _flag(obj.access_log),
        }
    elif kind == SUBDOMAIN:
        fields = {
            "enabled": _flag(obj.enabled),
            "reverse": _reference(obj.parent),
            "FromDomain": obj.domain,
            "accesslist": _reference(obj.access_list),
        }
    else:
        fields = {
            "enabled": _flag(obj.enabled),
            "reverse": _reference(obj.domain),
            "subdomain": _reference(obj.subdomain),
            "HandleType": obj.handle_type,
            "HandlePath": obj.path,
            "accesslist": _reference(obj.access_list),
            "HandleDirective": obj.directive,
            "HttpTls": obj.upstream_protocol,
            "ToDomain": resolve_upstreams(obj.upstreams, firewall),
            "ToPort": _text(obj.upstream_port),
            "ToPath": obj.upstream_path,
            "HttpTlsInsecureSkipVerify": _flag(obj.tls_skip_verify),
            "HttpTlsServerName": obj.tls_server_name,
        }
    fields["description"] = tagged(obj.description, obj.uid)
    return {field: _canonical(field, value) for field, value in fields.items()}


def _parts(domain):
    """(kind, object) of a domain and everything under it, in write order; each access list once."""
    subdomains = sorted(domain.subdomains.all(), key=lambda s: (s.domain, s.pk))
    handlers = sorted(domain.handlers.all(), key=lambda h: (h.path, h.pk))
    lists = {o.access_list.pk: o.access_list for o in [domain, *subdomains, *handlers] if o.access_list}
    return (
        [(ACCESS_LIST, lists[pk]) for pk in sorted(lists)]
        + [(DOMAIN, domain)]
        + [(SUBDOMAIN, s) for s in subdomains]
        + [(HANDLER, h) for h in handlers]
    )


def _ports(port):
    return {port} if port else {"80", "443"}


def row_label(kind, row):
    if kind == ACCESS_LIST:
        return row["accesslistName"]
    if kind == HANDLER:
        hosts = row["ToDomain"].replace(",", ", ") + (f":{row['ToPort']}" if row["ToPort"] else "")
        return f"{row['HandlePath'] or 'any path'} → {CHOICES['HttpTls'].get(row['HttpTls'], '')}{hosts}{row['ToPath']}"
    if kind == DOMAIN and row["FromPort"]:
        return f"{row['FromDomain']}:{row['FromPort']}"
    return row["FromDomain"]


class _Device:
    """Lookups in one firewall's observed lists."""

    def __init__(self, state, origins):
        self.rows = {kind: {row["uuid"]: row for row in state.get(kind, [])} for kind in KINDS}
        self.origins = origins
        self.tags = {}
        for kind in KINDS:
            for row in self.rows[kind].values():
                marker = marker_of(row["description"])
                if marker:
                    self.tags.setdefault((kind, marker), []).append(row)
        self.names = {}
        for row in self.rows[DOMAIN].values():
            self.names.setdefault(row["FromDomain"], []).append((_ports(row["FromPort"]), row["uuid"], row))
        for row in self.rows[SUBDOMAIN].values():
            parent = self.rows[DOMAIN].get(row["reverse"], {})
            self.names.setdefault(row["FromDomain"], []).append((_ports(parent.get("FromPort")), row["uuid"], row))

    def matches(self, kind, obj):
        found = self.tags.get((kind, short_marker(obj.uid)), [])
        if found:
            return found
        row = self.rows[kind].get(self.origins.get(obj.uid))
        return [row] if row else []

    def show(self, field, value):
        """A field's value for the review: relations by name, choices as OPNsense shows them."""
        if field in RELATIONS and value:
            row = self.rows[RELATIONS[field]].get(value)
            return row_label(RELATIONS[field], row) if row else value
        if field in BOOLEANS:
            return "Yes" if value == "1" else "No"
        return untagged(value) if field == "description" else CHOICES.get(field, {}).get(value, value)


def _object_label(kind, obj, payload=None):
    if kind == HANDLER and payload:
        return row_label(kind, payload)
    return str(obj)


def _plan_domain(domain, firewall, device):
    """One review row: the operations that bring a domain and everything under it in line."""
    parts = _parts(domain)
    row = {"id": str(domain.uid), "name": domain.address, "errors": [], "warnings": [], "operations": []}
    known, names = {}, {f"@{obj.uid}": str(obj) for _, obj in parts}
    for kind, obj in parts:
        found = device.matches(kind, obj)
        if len(found) > 1:
            row["errors"].append(
                f"The firewall has several copies of {KIND_LABELS[kind].lower()} {obj} with this manager identity; "
                "remove the extra ones there."
            )
        elif found:
            known[obj.uid] = found[0]
    for kind, obj in parts:
        try:
            payload = _payload(kind, obj, firewall)
        except TemplateError as exc:
            row["errors"].append(f"{KIND_LABELS[kind]} {obj}: {exc}")
            continue
        for field in RELATIONS.keys() & payload.keys():
            # Point at the device object that already exists; only new ones stay placeholders.
            existing = next((r for uid, r in known.items() if payload[field] == f"@{uid}"), None)
            if existing:
                payload[field] = existing["uuid"]
        actual = known.get(obj.uid)
        if kind in (DOMAIN, SUBDOMAIN):
            port = domain.port and str(domain.port)
            for ports, uuid, other in device.names.get(payload["FromDomain"], []):
                if not (actual and uuid == actual["uuid"]) and ports & _ports(port):
                    made = (
                        "another manager entry" if marker_of(other["description"]) else "an entry made on the firewall"
                    )
                    row["errors"].append(
                        f"{payload['FromDomain']} is already used by {made}. Import that entry, or remove it first."
                    )
        if actual and actual["other"]:
            row["warnings"].append(
                f"{KIND_LABELS[kind]} {_object_label(kind, obj, payload)} also uses settings made on the firewall, "
                f"which are kept: {', '.join(actual['other'])}."
            )
        changed = [f for f in FIELDS[kind] if not actual or actual[f] != payload[f]]
        if not changed:
            continue
        # A new object lists what it sets; empty and "off" fields would only be noise.
        shown = changed if actual else [f for f in changed if payload[f] not in ("", "0") or f in CHOICES]
        row["operations"].append(
            {
                "kind": kind,
                "uid": str(obj.uid),
                "label": _object_label(kind, obj, payload),
                "action": "update" if actual else "create",
                "remote_uuid": actual["uuid"] if actual else None,
                "payload": payload,
                "changes": [
                    {
                        "label": FIELDS[kind][f],
                        "actual": device.show(f, actual[f]) if actual else "",
                        "desired": names.get(payload[f]) or device.show(f, payload[f]),
                    }
                    for f in shown
                    if not (f == "description" and not actual and not untagged(payload[f]))
                ],
            }
        )
    managed = {r["uuid"] for r in known.values()}
    host = known.get(domain.uid)
    if host:
        extra = [
            f"{KIND_LABELS[kind].lower()} {row_label(kind, r)}"
            for kind in (SUBDOMAIN, HANDLER)
            for r in device.rows[kind].values()
            if r["reverse"] == host["uuid"] and r["uuid"] not in managed and not marker_of(r["description"])
        ]
        if extra:
            row["warnings"].append(f"Made on the firewall under this domain, and kept: {', '.join(extra)}.")
    return row


def _removals(device, wanted):
    """Tagged device entries without a manager object for this firewall. A parent carries its children."""
    orphans = {
        kind: {
            uuid: row
            for uuid, row in device.rows[kind].items()
            if (tag := marker_of(row["description"])) and (kind, tag) not in wanted
        }
        for kind in KINDS
    }
    removals = []
    for kind in (DOMAIN, SUBDOMAIN, HANDLER, ACCESS_LIST):
        for uuid, row in orphans[kind].items():
            if kind == SUBDOMAIN and row["reverse"] in orphans[DOMAIN]:
                continue
            if kind == HANDLER and (row["reverse"] in orphans[DOMAIN] or row["subdomain"] in orphans[SUBDOMAIN]):
                continue
            field = {DOMAIN: "reverse", SUBDOMAIN: "subdomain"}.get(kind)
            under = [
                (child, r)
                for child in (SUBDOMAIN, HANDLER)
                for r in device.rows[child].values()
                if field and r.get(field) == uuid
            ]
            kept = [f"{KIND_LABELS[c].lower()} {row_label(c, r)}" for c, r in under if r["uuid"] not in orphans[c]]
            removals.append(
                {
                    "uuid": uuid,
                    "kind": kind,
                    "kind_label": KIND_LABELS[kind],
                    "label": row_label(kind, row),
                    "includes": [
                        {"kind": c, "uuid": r["uuid"], "label": f"{KIND_LABELS[c]} {row_label(c, r)}"}
                        for c, r in under
                        if r["uuid"] in orphans[c]
                    ],
                    "blocked": f"Still used by {', '.join(kept)}. Remove that first." if kept else "",
                }
            )
    return removals


def caddy_plan(firewall, state=None, domains=None):
    """Per targeted domain, what differs on this firewall; plus tagged leftovers that can be removed."""
    state = observation(firewall) if state is None else state
    plan = {"firewall": firewall.name, "errors": [], "warnings": [], "rows": [], "removals": []}
    if not firewall.enabled:
        plan["errors"].append("Firewall is disabled; nothing is planned.")
    elif not state:
        plan["errors"].append("Read Caddy from this firewall first.")
    if plan["errors"]:
        plan["approval_sha256"] = digest(plan)
        return plan
    if state["service"] == "disabled":
        plan["warnings"].append(
            "Caddy is turned off on this firewall. Changes are saved there, but nothing is served until you enable "
            "Caddy under Services: Caddy: General Settings on the firewall."
        )
    elif state["service"] != "running":
        plan["warnings"].append(
            "Caddy is enabled on this firewall but wasn't running when it was read. Synchronizing starts it."
        )
    device = _Device(state, {o.uid: o.remote_uuid for o in firewall.caddy_origins.all()})
    targeted = [d for d in (load_domains() if domains is None else domains) if d.applies_to(firewall)]
    wanted, claims = set(), {}
    for domain in targeted:
        row = _plan_domain(domain, firewall, device)
        plan["rows"].append(row)
        for kind, obj in _parts(domain):
            wanted.add((kind, short_marker(obj.uid)))
            if kind in (DOMAIN, SUBDOMAIN):
                for port in _ports(domain.port and str(domain.port)):
                    claims.setdefault((obj.domain, port), []).append(row)
    for (name, _), rows in sorted(claims.items(), key=lambda item: item[0]):
        message = f"{name} is defined more than once in the manager for this firewall. Change where one is deployed to."
        for row in rows if len(rows) > 1 else ():
            if message not in row["errors"]:
                row["errors"].append(message)
    for row in plan["rows"]:
        if row["errors"]:
            row["operations"] = []
    plan["removals"] = _removals(device, wanted)
    plan["fingerprint"] = fingerprint(state)
    plan["approval_sha256"] = digest(plan)
    return plan


# --- Execution -------------------------------------------------------------------------------------


def _check_removals(state, operations, removed):
    """Refuse a removal that an entry staying on the firewall would still point at."""
    updates = {op["remote_uuid"]: op["payload"] for op in operations if op["remote_uuid"]}
    for kind in (DOMAIN, SUBDOMAIN, HANDLER):
        for row in state[kind]:
            if row["uuid"] in removed:
                continue
            row = {**row, **updates.get(row["uuid"], {})}
            for field in RELATIONS.keys() & row.keys():
                if row[field] in removed:
                    raise DeviceError(
                        f"{KIND_LABELS[kind]} {row_label(kind, row)} still uses an entry selected for removal. Select "
                        "that change or removal too. Nothing was written."
                    )


def _resolved(payload, created):
    result = {}
    for field, value in payload.items():
        if field in RELATIONS and value.startswith("@"):
            if value not in created:
                raise DeviceError("A Caddy entry this one refers to wasn't created.")
            value = created[value]
        result[field] = value
    return result


def _write(client, operations, removals):
    """Save and delete in dependency order; returns {(kind, device uuid): written values}."""
    created, written = {}, {}
    for op in operations:
        payload = _resolved(op["payload"], created)
        path = f"{API}{'set' if op['remote_uuid'] else 'add'}_{ENDPOINT[op['kind']]}"
        if op["remote_uuid"]:
            path += "/" + quote(op["remote_uuid"], safe="")
        result = client.post(path, {op["kind"]: payload})
        if not isinstance(result, dict) or result.get("result") != "saved":
            raise DeviceError(
                f"OPNsense rejected {KIND_LABELS[op['kind']].lower()} {op['label']}. Check its settings against "
                "Services: Caddy on the firewall."
            )
        uuid = op["remote_uuid"] or str(result.get("uuid") or "")
        if not uuid:
            raise DeviceError(f"OPNsense saved {op['label']} without returning its identity.")
        created[f"@{op['uid']}"] = uuid
        written[(op["kind"], uuid)] = payload
    for kind, uuid, label in removals:
        result = client.post(f"{API}del_{ENDPOINT[kind]}/" + quote(uuid, safe=""), {})
        if not isinstance(result, dict) or result.get("result") != "deleted":
            raise DeviceError(f"OPNsense did not delete {label}; something on the firewall may still use it.")
    result = client.post("/api/caddy/service/reconfigure", {})
    if not isinstance(result, dict) or str(result.get("status", "")).lower() != "ok":
        raise DeviceError(
            "The changes were saved but Caddy didn't accept them. Check Services: Caddy: Log File on the firewall."
        )
    return written


def _verify(state, written, removals):
    rows = {(kind, row["uuid"]): row for kind in KINDS for row in state[kind]}
    if any((kind, uuid) in rows for kind, uuid, _ in removals):
        raise DeviceError("Readback still lists a Caddy entry selected for removal.")
    for key, payload in written.items():
        row = rows.get(key)
        if row is None or any(row[field] != value for field, value in payload.items()):
            raise DeviceError(f"Readback of {row_label(key[0], payload)} doesn't match what was written.")
    if state["service"] not in ("running", "disabled"):
        raise DeviceError("The changes were saved but Caddy isn't running. Check its log file on the firewall.")


def execute_caddy_sync(firewall, approved, selected, remove, client, actor):
    """Write the selected domains (by uid) and removals (by device uuid) of a reviewed plan."""
    with device_write_lock(firewall.pk, "A Caddy synchronization"):
        plan = caddy_plan(firewall)
        if plan["errors"] or plan["approval_sha256"] != approved:
            raise DeviceError("The Caddy plan changed or is blocked. Review it again. Nothing was written.")
        eligible = {row["id"]: row for row in plan["rows"] if row["operations"]}
        removable = {row["uuid"]: row for row in plan["removals"] if not row["blocked"]}
        selected, remove = set(selected), set(remove)
        if not selected and not remove:
            raise DeviceError("Nothing was selected to synchronize.")
        if not selected <= eligible.keys() or not remove <= removable.keys():
            raise DeviceError("Select only unblocked entries from the current plan. Nothing was written.")
        # Domains can share an access list: write each object once, in dependency order.
        operations = {op["uid"]: op for key in sorted(selected) for op in eligible[key]["operations"]}
        operations = sorted(operations.values(), key=lambda op: KINDS.index(op["kind"]))
        removals = [
            (item["kind"], item["uuid"], item["label"])
            for uuid in sorted(remove)
            for item in [removable[uuid], *removable[uuid]["includes"]]
        ]
        removals.sort(key=lambda item: -KINDS.index(item[0]))
        current = read_state(client)
        if fingerprint(current) != plan["fingerprint"]:
            raise DeviceError(
                "Caddy's settings on the firewall changed since they were read. Read Caddy again and review. "
                "Nothing was written."
            )
        _check_removals(current, operations, {uuid for _, uuid, _ in removals})
        if caddy_plan(firewall)["approval_sha256"] != approved:
            raise DeviceError("Manager settings changed during preflight. Review again. Nothing was written.")
        AuditEvent.objects.create(
            actor=actor,
            action="caddy.sync.started",
            detail=f"{firewall.name} {approved}: {len(operations)} upserts, {len(removals)} removals",
        )
        try:
            written = _write(client, operations, removals)
            observed = read_state(client)
            _verify(observed, written, removals)
        except DeviceError as exc:
            AuditEvent.objects.create(
                actor=actor, action="caddy.sync.failed", detail=f"{firewall.name}; partial changes may remain"
            )
            raise DeviceError(f"{exc} Partial changes may remain; read Caddy again before retrying.") from exc
        _store(firewall, observed)
        for kind, uuid, label in removals:
            AuditEvent.objects.create(
                actor=actor, action="caddy.removed", detail=f"{firewall.name}: {KIND_LABELS[kind]} {label} ({uuid})"
            )
        AuditEvent.objects.create(
            actor=actor,
            action="caddy.sync.completed",
            detail=f"{firewall.name}: " + ", ".join(eligible[key]["name"] for key in sorted(selected)),
        )
        return len(operations), len(removals)


# --- Import ----------------------------------------------------------------------------------------


def _tree(state, uuid):
    """(kind, row) of a device domain and everything it uses, in write order."""
    rows = {kind: {row["uuid"]: row for row in state.get(kind, [])} for kind in KINDS}
    under = [(kind, row) for kind in (SUBDOMAIN, HANDLER) for row in state.get(kind, []) if row["reverse"] == uuid]
    parts = [(DOMAIN, rows[DOMAIN][uuid]), *under]
    lists = sorted({row["accesslist"] for _, row in parts if row["accesslist"]})
    return [(ACCESS_LIST, rows[ACCESS_LIST][key]) for key in lists if key in rows[ACCESS_LIST]] + parts


def importable(firewall, state=None, domains=None):
    """Device domains no manager domain for this firewall stands for, with why one can't be imported."""
    state = observation(firewall) if state is None else state
    origins = {o.remote_uuid: o.uid for o in firewall.caddy_origins.all()}
    targeted = {d.uid for d in (load_domains() if domains is None else domains) if d.applies_to(firewall)}
    result = []
    for row in state.get(DOMAIN, []):
        if marker_of(row["description"]) or origins.get(row["uuid"]) in targeted:
            continue
        tree = _tree(state, row["uuid"])
        problems = [
            f"{KIND_LABELS[kind]} {row_label(kind, r)} uses {', '.join(r['other'])}" for kind, r in tree if r["other"]
        ]
        result.append(
            {
                "uuid": row["uuid"],
                "address": CHOICES["DisableTls"].get(row["DisableTls"], "") + row_label(DOMAIN, row),
                "description": row["description"],
                "handlers": [row_label(kind, r) for kind, r in tree if kind == HANDLER],
                "subdomains": [row_label(kind, r) for kind, r in tree if kind == SUBDOMAIN],
                "blocked": f"{'; '.join(problems)}. OPNmanager doesn't manage that yet." if problems else "",
            }
        )
    return sorted(result, key=lambda item: item["address"])


def _number(value):
    return int(value) if value else None


def _build(kind, row, made):
    description = untagged(row["description"])
    access_list = made.get(row.get("accesslist"))
    if kind == ACCESS_LIST:
        return CaddyAccessList(
            name=row["accesslistName"],
            client_ips=row["clientIps"],
            invert=row["accesslistInvert"] == "1",
            response_code=_number(row["HttpResponseCode"]),
            response_message=row["HttpResponseMessage"],
            request_matcher=row["RequestMatcher"],
            description=description,
        )
    if kind == DOMAIN:
        return CaddyDomain(
            scope=ScopedPolicy.SELECTED,
            enabled=row["enabled"] == "1",
            disable_tls=row["DisableTls"] == "1",
            domain=row["FromDomain"],
            port=_number(row["FromPort"]),
            dns_challenge=row["DnsChallenge"] == "1",
            access_list=access_list,
            access_log=row["AccessLog"] == "1",
            description=description,
        )
    if kind == SUBDOMAIN:
        return CaddySubdomain(
            enabled=row["enabled"] == "1",
            parent=made[row["reverse"]],
            domain=row["FromDomain"],
            access_list=access_list,
            description=description,
        )
    return CaddyHandler(
        enabled=row["enabled"] == "1",
        domain=made[row["reverse"]],
        subdomain=made[row["subdomain"]] if row["subdomain"] else None,
        handle_type=row["HandleType"],
        path=row["HandlePath"],
        access_list=access_list,
        directive=row["HandleDirective"],
        upstream_protocol=row["HttpTls"],
        upstreams=row["ToDomain"],
        upstream_port=_number(row["ToPort"]),
        upstream_path=row["ToPath"],
        tls_skip_verify=row["HttpTlsInsecureSkipVerify"] == "1",
        tls_server_name=row["HttpTlsServerName"],
        description=description,
    )


def _same_list(firewall, row):
    """A manager access list that already stands for this device list, or has exactly its settings."""
    marker = marker_of(row["description"])
    origin = CaddyOrigin.objects.filter(firewall=firewall, remote_uuid=row["uuid"]).values_list("uid", flat=True)
    new = _build(ACCESS_LIST, row, {})
    fields = ("name", "invert", "response_code", "response_message", "request_matcher", "description")
    for item in CaddyAccessList.objects.all():
        if item.uid in origin or (marker and short_marker(item.uid) == marker):
            return item
        if marker is None and canonical_networks(item.client_ips) == new.client_ips:
            if all(getattr(item, field) == getattr(new, field) for field in fields):
                return item
    return None


def import_domains(firewall, uuids, actor):
    """Adopt device domains (from the last read), with all they use, for this firewall; all or nothing."""
    state = observation(firewall)
    offered = {item["uuid"]: item for item in importable(firewall, state)}
    uuids = list(dict.fromkeys(u for u in uuids if u))
    if not uuids or not set(uuids) <= offered.keys():
        raise DeviceError("Select domains from the last Caddy read of this firewall.")
    for uuid in uuids:
        if offered[uuid]["blocked"]:
            raise DeviceError(f"{offered[uuid]['address']} can't be imported: {offered[uuid]['blocked']}")
    with transaction.atomic():
        for uuid in uuids:
            made = {}
            for kind, row in _tree(state, uuid):
                obj = _same_list(firewall, row) if kind == ACCESS_LIST else None
                try:
                    if obj is None:
                        obj = _build(kind, row, made)
                        obj.full_clean()
                        obj.save()
                    lossy = [
                        FIELDS[kind][field]
                        for field, value in _payload(kind, obj, firewall).items()
                        if field not in RELATIONS and field != "description" and value != row[field]
                    ]
                except (ValidationError, KeyError, ValueError) as exc:
                    reason = (
                        " ".join(exc.messages) if isinstance(exc, ValidationError) else "it has an unknown setting."
                    )
                    raise DeviceError(
                        f"{KIND_LABELS[kind]} {row_label(kind, row)} can't be imported: {reason}"
                    ) from None
                if lossy and kind != ACCESS_LIST:
                    raise DeviceError(
                        f"{KIND_LABELS[kind]} {row_label(kind, row)} can't be imported without changing {', '.join(lossy)}."
                    )
                if row.get("accesslist") and row["accesslist"] not in made:
                    raise DeviceError(f"{row_label(kind, row)} uses an access list the firewall doesn't list.")
                made[row["uuid"]] = obj
                if kind == DOMAIN:
                    obj.firewalls.add(firewall)
                CaddyOrigin.objects.update_or_create(
                    firewall=firewall, remote_uuid=row["uuid"], defaults={"uid": obj.uid}
                )
    AuditEvent.objects.create(
        actor=actor,
        action="caddy.imported",
        detail=f"{firewall.name}: " + ", ".join(offered[uuid]["address"] for uuid in uuids),
    )
    return len(uuids)
