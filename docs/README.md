# Developer documentation

For contributors and coding agents. User-facing feature descriptions, setup and the required OPNsense API privileges
are in the root [README.md](../README.md) (the operator manual); these docs explain how the code implements them.
Read only the files your task needs.

| Read when you are working on… | Doc |
|---|---|
| Orientation, layers, process model, where a flow starts | [architecture.md](architecture.md) |
| Models, relationships, snapshot JSON, `DeviceInventory.data`, migrations | [data-model.md](data-model.md) |
| Drift planning: `reconcile.py`, identity tags, `canonical`, dependencies, alias patterns | [planning.md](planning.md) |
| Deploys (one firewall or all), definition/alias syncs, rollback, jobs, write locks | [device-writes.md](device-writes.md) |
| Calling a new OPNsense endpoint, error handling, snapshot reads | [opnsense-client.md](opnsense-client.md) |
| Rule adoption from a snapshot, interface mappings, the Logical Interfaces page | [import-and-mappings.md](import-and-mappings.md) |
| Views, URLs, Django-admin editors and dialogs, the rule dialog and grid, JS/CSS/templates | [ui.md](ui.md) |
| Interface inventory, firmware, virtual IPs, DNS profiles | [system-management.md](system-management.md) |
| Address plan templates, DNS options, DHCP scopes, ranges, reservations and leases (Dnsmasq/Kea), interface-address push | [ipam.md](ipam.md) |
| Caddy reverse proxy (os-caddy): domains, subdomains, handlers, access lists | [caddy.md](caddy.md) |
| Settings, login/OIDC, permissions, credential encryption, data-dir files | [auth-and-secrets.md](auth-and-secrets.md) |
| Running and writing tests, the mocked device | [testing.md](testing.md) |
| LXC install (`deploy/`), systemd units, self-update and rollback, local scripts, run modes, `DATA_DIR`, containers | [deployment.md](deployment.md) |
| Why things are the way they are | [decisions.md](decisions.md) |
| Cross-cutting gotchas | [pitfalls.md](pitfalls.md) |

Keep these docs current: when a change alters something described here (a flow, a convention, a model, a gotcha),
update the relevant file in the same commit. Prefer pointing to code (`module.function`) over copying it.
