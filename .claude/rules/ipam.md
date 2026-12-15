---
paths:
  - "fleet/ipam.py"
  - "fleet/ipam_checks.py"
  - "fleet/ipam_views.py"
  - "fleet/dhcp.py"
  - "fleet/interface_push.py"
---

# Addressing (IPAM / DHCP) rules

Read `docs/ipam.md` before changing these files.

- `ipam.py` stays pure (no device calls, no DB writes); views resolve models into the plain dicts it takes
  (`models.dns_bases()`, `models.dns_lists()`).
- Device writes (DHCP reservation sync, interface-address push) follow the shared pattern: reviewed digest →
  `device_write_lock` → preflight re-read → write → readback → audit, and run as `DeviceJob`s.
- Reservation plans are hashed: keep them deterministic and built from the stored observation.
- Remove only tagged reservations that were explicitly selected; never adopt untagged device entries silently.
- DHCP scopes are not deployed; their renderers are previews.
- Overlap findings are warnings, never errors.
- Tests go in `fleet/test_ipam.py` with a `Mock` client; see `docs/testing.md`.
