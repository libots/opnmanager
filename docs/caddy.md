# Caddy reverse proxy (os-caddy)

Files: `fleet/caddy.py` (read, plan, write, import), `fleet/caddy_values.py` (pure validation and site templates),
`fleet/caddy_views.py`, `templates/fleet/caddy.html`, `caddy_sync.html`, `partials/caddy_handler.html`; editors in
`admin.py`. Tests: `fleet/test_caddy.py` (`FakeCaddy` is an in-memory plugin).

## What is managed

| Manager model | Plugin object (`KINDS`) | Endpoint suffix | Post key |
| --- | --- | --- | --- |
| `CaddyAccessList` | `reverseproxy.accesslist` | `access_list` | `accesslist` |
| `CaddyDomain` (`ScopedPolicy`) | `reverseproxy.reverse` | `reverse_proxy` | `reverse` |
| `CaddySubdomain` (FK domain) | `reverseproxy.subdomain` | `subdomain` | `subdomain` |
| `CaddyHandler` (FK domain, optional subdomain) | `reverseproxy.handle` | `handle` | `handle` |

Only the domain has a "Deploy to"; subdomains and handlers follow it, and an access list is written where a targeted
domain (or something under it) uses it. `caddy.FIELDS` lists the managed plugin fields. Not managed: General Settings,
certificates, basic auth, headers, client auth, forward auth, transport and load-balancing options, Layer4.

Upstreams and access-list addresses accept address templates (`10.x.10.5`, `10.x.0.0/16`), resolved with the
firewall's site prefix. One that doesn't resolve blocks the whole domain there; an access list is never shortened.

## Reading

`read_state` calls `GET service/status` and the four `search_*` endpoints. **Never call `general/get`,
`reverse_proxy/get` or the diagnostics endpoints**: they return the whole model or Caddyfile, including the DNS
provider's API key. The result is stored in `DeviceInventory.data["caddy"]`. Each row keeps the managed fields in
canonical form plus `other`: the *labels* of unmanaged settings in use, never their values. A row without a managed
field means an os-caddy that is too old (before 2.0.0, which added Request Matcher) and is refused. A 404 means the plugin isn't installed.

## Planning (`caddy_plan`)

One row per targeted domain with ordered `operations` (access lists, domain, subdomains, handlers). Relations are device
UUIDs when the target exists, else `"@<uid>"`, filled in during the write from the UUID that `add_*` returns. Identity
is the `[om:…]` description suffix, or `CaddyOrigin` (firewall, device UUID → object `uid`) for an imported object that
hasn't been pushed yet. `set_*` changes only the posted fields, so unmanaged settings survive an update; the row warns
about them, and about untagged subdomains and handlers made on the firewall under a managed domain.

Blocked: unresolved templates, the same name and port already used on the device or by another manager domain,
duplicate identity tags. `removals` lists tagged device entries nothing here stands for; a domain or subdomain carries its
tagged children, and is blocked while untagged ones hang under it.

## Writing (`execute_caddy_sync`, job kind `caddy.sync`)

The usual pattern (see device-writes.md): digest → lock → preflight fingerprint of the four lists → write in `KINDS`
order → deletes in reverse → one `service/reconfigure` → readback of every written field and the service status. A
rejected write stops before `reconfigure`, so Caddy keeps running its old configuration, but saved entries become active
with the next apply on the firewall. There is no automatic rollback.

## Import (`import_domains`)

Takes a device domain with everything under it, scoped to that firewall, all or nothing. Any `other` setting refuses it.
An access list equal to an existing one is shared. The first sync afterwards only adds the tags.

## Pitfalls

- An unmanaged setting that becomes managed must move into `FIELDS`, `_payload`, `_build`, the model and the editor;
  otherwise imports lose it.
- `ZERO_IS_SET`: for a few plugin fields `"0"` is a real choice, not "off".
- Safe delete on the device refuses entries still referenced, including from General Settings, which isn't read.
- Caddy's own validation runs at `reconfigure`; text that ends up in the Caddyfile is restricted by the model validators.
