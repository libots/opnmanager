import ipaddress
import uuid
from urllib.parse import urlsplit

from django.conf import settings
from django.core.exceptions import ValidationError
from django.core.validators import MaxLengthValidator, MaxValueValidator, MinValueValidator, RegexValidator
from django.db import models, transaction

from .caddy_values import check_domain, check_networks, check_upstreams, is_template
from .ipam import (
    BASE_NAME,
    HOSTNAME,
    OPTION_TYPES,
    RESERVED_BASES,
    TemplateError,
    check_base_value,
    check_option_value,
    check_preference,
    check_range,
    check_template,
    expand_lists,
    interface_plan,
    normalize_mac,
    parse_site_prefix,
    preference_tokens,
)
from .sorting import natural_key

identifier = RegexValidator(
    r"^[A-Za-z_][A-Za-z0-9_]*$", "Use letters, digits and underscores; start with a letter or underscore."
)


class FirewallGroup(models.Model):
    name = models.CharField(max_length=100, unique=True)
    description = models.CharField(max_length=255, blank=True)
    firewalls = models.ManyToManyField("Firewall", blank=True, related_name="groups")

    def __str__(self):
        return self.name

    class Meta:
        ordering = ["name"]


class Firewall(models.Model):
    name = models.CharField(max_length=100, unique=True)
    base_url = models.URLField(help_text="HTTPS management URL, e.g. https://fw.example.net")
    enabled = models.BooleanField(default=True)
    credential_prefix = models.CharField(
        max_length=80,
        blank=True,
        validators=[identifier],
        help_text="Environment variable prefix, e.g. BRANCH1; reads BRANCH1_API_KEY and BRANCH1_API_SECRET",
    )
    ca_bundle = models.CharField(
        max_length=500, blank=True, help_text="Optional PEM CA file path; TLS verification is always enabled."
    )
    notes = models.TextField(blank=True)
    auto_map_interfaces = models.BooleanField(
        default=True,
        help_text="Add missing mappings using unique interface display names when pulling a snapshot; preserve manual mappings.",
    )
    encrypted_api_key = models.TextField(blank=True, editable=False)
    encrypted_api_secret = models.TextField(blank=True, editable=False)
    # Display order everywhere firewalls are listed (rows, matrix columns); set by dragging on the overview.
    position = models.PositiveIntegerField(default=0, editable=False, db_index=True)
    ipv4_site_prefix = models.CharField(
        "IPv4 site prefix",
        max_length=50,
        blank=True,
        help_text="This site's part of the address plan, e.g. 10.20.0.0/16. Interface templates such as "
        "10.x.40.1/21 take their x parts from it.",
    )
    ipv6_site_prefix = models.CharField(
        "IPv6 site prefix",
        max_length=60,
        blank=True,
        help_text="e.g. 2001:db8:0:1400::/56. Templates such as x:x:x:40::1/64 take their x parts from it.",
    )
    DNSMASQ, KEA = "dnsmasq", "kea"
    dhcp_backend = models.CharField(
        "DHCP server",
        max_length=10,
        choices=[(DNSMASQ, "Dnsmasq DNS & DHCP"), (KEA, "Kea DHCP")],
        default=DNSMASQ,
        help_text="Which OPNsense DHCP service holds reservations and leases on this firewall. Reservations are "
        "stored independently of it, so switching only changes where they're read from and written to.",
    )

    def clean(self):
        errors = {}
        for field, family in (("ipv4_site_prefix", 4), ("ipv6_site_prefix", 6)):
            value = getattr(self, field).strip()
            setattr(self, field, value)
            if value:
                try:
                    setattr(self, field, str(parse_site_prefix(value, family)))
                except TemplateError as exc:
                    errors[field] = str(exc)
        if errors:
            raise ValidationError(errors)
        url = urlsplit(self.base_url)
        if (
            url.scheme != "https"
            or not url.hostname
            or url.username
            or url.password
            or url.query
            or url.fragment
            or url.path not in ("", "/")
        ):
            raise ValidationError({"base_url": "Use an HTTPS origin without credentials, path, query or fragment."})

    def __str__(self):
        return self.name

    def save(self, *args, **kwargs):
        if self._state.adding and not self.position:
            # New firewalls go to the end of the list.
            last = Firewall.objects.aggregate(models.Max("position"))["position__max"]
            self.position = (last or 0) + 1
        super().save(*args, **kwargs)

    class Meta:
        ordering = ["position", "name"]
        permissions = [
            ("refresh_firewall", "Can import and refresh firewall snapshots"),
            ("manage_credentials", "Can manage firewall API credentials"),
            ("sync_definitions", "Can synchronize aliases, categories and interface groups"),
            ("deploy_rules", "Can deploy selected firewall rules"),
            ("sync_dhcp", "Can synchronize DHCP reservations"),
            ("push_interface_addresses", "Can push planned interface addresses"),
            ("sync_caddy", "Can synchronize Caddy reverse proxy settings"),
        ]


class LogicalInterface(models.Model):
    name = models.CharField(max_length=50, unique=True, validators=[identifier])
    description = models.CharField(max_length=200, blank=True)
    # Natural order (VL49 before VL100_Parents) as OPNsense lists interfaces; kept in sync by save().
    sort_key = models.CharField(max_length=100, editable=False, default="", db_index=True)

    def __str__(self):
        return self.name

    def save(self, *args, **kwargs):
        self.sort_key = natural_key(self.name)
        if kwargs.get("update_fields") is not None and "name" in kwargs["update_fields"]:
            kwargs["update_fields"] = {*kwargs["update_fields"], "sort_key"}
        previous = None
        if self.pk:
            previous = LogicalInterface.objects.filter(pk=self.pk).values_list("name", flat=True).first()
        with transaction.atomic():
            super().save(*args, **kwargs)
            if previous and previous != self.name:
                # Bindings, groups and mappings follow the foreign key; addresses name it as text.
                for rule in Rule.objects.filter(
                    models.Q(source__contains=f"@{previous}:") | models.Q(destination__contains=f"@{previous}:")
                ):
                    changed = False
                    for field in ("source", "destination"):
                        value = getattr(rule, field)
                        for kind in ("net", "ip"):
                            value, _ = _replace_token(value, f"@{previous}:{kind}", f"@{self.name}:{kind}", ",")
                        if value != getattr(rule, field):
                            setattr(rule, field, value)
                            changed = True
                    if changed:
                        rule.save()

    class Meta:
        ordering = ["sort_key", "name"]


class InterfaceMapping(models.Model):
    firewall = models.ForeignKey(Firewall, on_delete=models.CASCADE, related_name="interface_mappings")
    logical_interface = models.ForeignKey(LogicalInterface, on_delete=models.PROTECT)
    device_interface = models.CharField(
        max_length=50, validators=[identifier], help_text="Local OPNsense identifier, e.g. opt2, not its display label."
    )

    def __str__(self):
        return f"{self.firewall}: {self.logical_interface} → {self.device_interface}"

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["firewall", "logical_interface"], name="one_logical_interface_per_firewall"
            ),
            models.UniqueConstraint(fields=["firewall", "device_interface"], name="one_device_interface_per_firewall"),
        ]


class ScopedPolicy(models.Model):
    ALL = "all"
    SELECTED = "selected"
    scope = models.CharField(
        max_length=10,
        choices=[(ALL, "All enabled firewalls"), (SELECTED, "Selected firewalls / firewall groups")],
        default=ALL,
    )
    firewalls = models.ManyToManyField(
        Firewall,
        blank=True,
        help_text="Used for Selected firewalls / firewall groups. Direct selections and group memberships are combined; an empty combined selection targets none.",
    )
    firewall_groups = models.ManyToManyField(
        FirewallGroup,
        blank=True,
        help_text="Combined with directly selected firewalls. Membership changes apply automatically.",
    )

    class Meta:
        abstract = True

    SCOPE_PREFETCH = ("firewalls", "firewall_groups__firewalls")

    def applies_to(self, firewall):
        if not firewall.enabled:
            return False
        if self.scope == self.ALL:
            return True
        cache = getattr(self, "_prefetched_objects_cache", {})
        if "firewalls" in cache and "firewall_groups" in cache:
            # Loaded with SCOPE_PREFETCH: answer from memory instead of two queries per object.
            return any(f.pk == firewall.pk for f in self.firewalls.all()) or any(
                f.pk == firewall.pk for group in self.firewall_groups.all() for f in group.firewalls.all()
            )
        return (
            self.firewalls.filter(pk=firewall.pk).exists() or self.firewall_groups.filter(firewalls=firewall).exists()
        )


# OPNsense descriptions hold 255 characters; pushes append " [om:<12 hex>]" (18).
DESCRIPTION_MAX = 237


def _replace_token(text, old, new, separator):
    tokens = text.split(separator)
    changed = [new if token.strip() == old else token for token in tokens]
    return separator.join(changed), changed != tokens


class Alias(ScopedPolicy):
    # Stable identity tagged on the device ("[om:<12 hex>]" in the description), so a
    # rename updates the same device alias and a deleted alias can be found for removal.
    uid = models.UUIDField(default=uuid.uuid4, unique=True, editable=False)
    name = models.CharField(max_length=32, unique=True, validators=[identifier])
    type = models.CharField(
        max_length=10, choices=[("host", "Hosts"), ("network", "Networks"), ("port", "Ports")], default="host"
    )
    content = models.TextField(
        help_text="One address, CIDR, wildcard/range pattern, port, or nested alias per line. URL/GeoIP aliases are not managed in this version."
    )
    description = models.CharField(max_length=255, blank=True, validators=[MaxLengthValidator(DESCRIPTION_MAX)])
    enabled = models.BooleanField(default=True)

    def __str__(self):
        return self.name

    def save(self, *args, **kwargs):
        previous = None
        if self.pk:
            previous = Alias.objects.filter(pk=self.pk).values_list("name", flat=True).first()
        with transaction.atomic():
            super().save(*args, **kwargs)
            if previous and previous != self.name:
                self._rename_references(previous)

    def _rename_references(self, old):
        """Point manager rules and nested aliases at the new name, as OPNsense does on the device."""
        for rule in Rule.objects.all():
            changed = False
            for field in ("source", "destination", "source_port", "destination_port"):
                value, hit = _replace_token(getattr(rule, field), old, self.name, ",")
                if hit:
                    setattr(rule, field, value)
                    changed = True
            if changed:
                rule.save()
        for alias in Alias.objects.exclude(pk=self.pk):
            content, hit = _replace_token(alias.content, old, self.name, "\n")
            if hit:
                Alias.objects.filter(pk=alias.pk).update(content=content)

    class Meta:
        ordering = ["name"]
        verbose_name_plural = "aliases"


class InterfaceGroup(ScopedPolicy):
    # Stable identity tagged on the device ("[om:<12 hex>]" in the description), as for
    # aliases: a rename updates the same device group, and a deleted group can be removed.
    uid = models.UUIDField(default=uuid.uuid4, unique=True, editable=False)
    name = models.CharField(max_length=15, unique=True, validators=[identifier])
    description = models.CharField(max_length=255, blank=True, validators=[MaxLengthValidator(DESCRIPTION_MAX)])
    members = models.ManyToManyField(LogicalInterface, related_name="groups")
    sequence = models.PositiveIntegerField(default=0, validators=[MaxValueValidator(9999)])
    no_gui_group = models.BooleanField(
        "(no) GUI groups",
        default=False,
        help_text="Prevent grouping these members in the interfaces menu section",
    )

    def __str__(self):
        return self.name

    def save(self, *args, **kwargs):
        previous = None
        if self.pk:
            previous = InterfaceGroup.objects.filter(pk=self.pk).values_list("name", flat=True).first()
        with transaction.atomic():
            super().save(*args, **kwargs)
            if previous and previous != self.name:
                # Rule bindings follow the foreign key; addresses name the group as text.
                for rule in Rule.objects.all():
                    changed = False
                    for field in ("source", "destination"):
                        value, hit = _replace_token(getattr(rule, field), previous, self.name, ",")
                        if hit:
                            setattr(rule, field, value)
                            changed = True
                    if changed:
                        rule.save()

    class Meta:
        ordering = ["sequence", "name"]


class Category(ScopedPolicy):
    name = models.CharField(
        max_length=100, unique=True, validators=[RegexValidator(r"^[^,]+$", "Commas are not allowed.")]
    )
    color = models.CharField(
        max_length=6,
        default="137b66",
        validators=[RegexValidator(r"^[0-9a-fA-F]{6}$", "Use six hex digits without #.")],
    )

    def __str__(self):
        return self.name

    class Meta:
        ordering = ["name"]
        verbose_name_plural = "categories"


RULE_NAME_MAX = DESCRIPTION_MAX


class Rule(ScopedPolicy):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField(max_length=RULE_NAME_MAX)
    sequence = models.PositiveIntegerField(default=100, validators=[MinValueValidator(1), MaxValueValidator(999999)])
    interfaces = models.ManyToManyField(
        LogicalInterface, blank=True, related_name="rules", help_text="Choose one or more mapped interfaces."
    )
    interface_groups = models.ManyToManyField(InterfaceGroup, blank=True, related_name="rules")
    floating = models.BooleanField(
        default=False, help_text="With no bindings, applies globally. Multiple bindings are floating in OPNsense."
    )
    categories = models.ManyToManyField(Category, blank=True, related_name="rules")
    origin_interfaces = models.ManyToManyField(LogicalInterface, blank=True, related_name="origin_rules")
    origin_interface_groups = models.ManyToManyField(InterfaceGroup, blank=True, related_name="origin_rules")
    action = models.CharField(
        max_length=10,
        choices=[("pass", "Pass"), ("block", "Block"), ("reject", "Reject"), ("match", "Match")],
        default="pass",
    )
    direction = models.CharField(max_length=4, choices=[("in", "In"), ("out", "Out"), ("any", "Both")], default="in")
    ip_version = models.CharField(
        max_length=6, choices=[("inet", "IPv4"), ("inet6", "IPv6"), ("inet46", "any")], default="inet"
    )
    protocol = models.CharField(max_length=255, default="any")
    source = models.TextField(
        default="any", help_text="Address, alias, any, or @VL10:net / @VL10:ip for a mapped interface."
    )
    source_port = models.CharField(max_length=100, blank=True)
    destination = models.TextField(default="any")
    destination_port = models.CharField(max_length=100, blank=True)
    icmp_types = models.CharField(max_length=500, blank=True, help_text="IPv4 ICMP types; multiple selections allowed.")
    icmp6_types = models.CharField(
        max_length=500, blank=True, help_text="IPv6 ICMP types; multiple selections allowed."
    )
    quick = models.BooleanField(default=True)
    source_not = models.BooleanField(default=False)
    destination_not = models.BooleanField(default=False)
    interface_not = models.BooleanField(default=False)
    origin_not = models.BooleanField(default=False)
    log = models.BooleanField(default=False)
    enabled = models.BooleanField(default=True)
    state_type = models.CharField(
        max_length=10,
        choices=[
            ("keep", "keep state"),
            ("sloppy", "sloppy state"),
            ("modulate", "modulate state"),
            ("synproxy", "synproxy state"),
            ("none", "no state"),
        ],
        default="keep",
    )
    gateway = models.CharField(
        max_length=100,
        blank=True,
        validators=[RegexValidator(r"^[A-Za-z0-9_.-]*$", "Use a gateway or gateway group name.")],
        help_text="Gateway or gateway group name on the firewall; empty uses the routing table.",
    )

    def clean(self):
        from .choices import protocol_choices

        protocols = {p.strip() for p in self.protocol.split(",") if p.strip()}
        if (
            not protocols
            or not protocols <= dict(protocol_choices()).keys()
            or ("any" in protocols and len(protocols) > 1)
        ):
            raise ValidationError("Choose supported protocols; Any cannot be combined with other protocols.")
        if (self.source_port or self.destination_port) and not protocols <= {"TCP", "UDP", "TCP/UDP", "SCTP"}:
            raise ValidationError("Port matching requires TCP, UDP, or TCP/UDP.")
        if "IPv6-ICMP" in protocols and self.ip_version == "inet":
            raise ValidationError("ICMPv6 requires IPv6 or Both as the address family.")
        if "ICMP" in protocols and self.ip_version == "inet6":
            raise ValidationError("IPv4 ICMP requires IPv4 or Both as the address family.")
        if self.icmp_types and "ICMP" not in protocols:
            raise ValidationError("IPv4 ICMP types require the ICMP protocol.")
        if self.icmp6_types and "IPv6-ICMP" not in protocols:
            raise ValidationError("IPv6 ICMP types require the ICMPv6 protocol.")

    def bound_interfaces(self):
        """Logical interfaces the rule is bound to (empty for an unsaved rule)."""
        return list(self.interfaces.all()) if self.pk and not self._state.adding else []

    def __str__(self):
        return self.name

    class Meta:
        ordering = ["sequence", "id"]


class RuleOrigin(models.Model):
    firewall = models.ForeignKey(Firewall, on_delete=models.CASCADE)
    rule = models.ForeignKey(Rule, on_delete=models.CASCADE, related_name="origins")
    remote_uuid = models.CharField(max_length=100)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["firewall", "remote_uuid"], name="one_import_per_device_rule")]


class Snapshot(models.Model):
    firewall = models.ForeignKey(Firewall, on_delete=models.CASCADE, related_name="snapshots")
    created_at = models.DateTimeField(auto_now_add=True)
    data = models.JSONField()
    source = models.CharField(max_length=20, default="import")

    class Meta:
        ordering = ["-created_at", "-id"]

    def __str__(self):
        return f"{self.firewall} at {self.created_at}"


class AuditEvent(models.Model):
    created_at = models.DateTimeField(auto_now_add=True)
    actor = models.CharField(max_length=150)
    action = models.CharField(max_length=100)
    detail = models.TextField(blank=True)

    class Meta:
        ordering = ["-created_at", "-id"]


class LocalAccountState(models.Model):
    user = models.OneToOneField(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="local_account_state")
    must_change_password = models.BooleanField(default=True)


class DNSProfile(ScopedPolicy):
    name = models.CharField(max_length=100, unique=True)
    search_domains = models.TextField(help_text="One DNS search domain per line, in lookup order. Order is preserved.")

    def clean(self):
        import re

        values = [line.strip().rstrip(".") for line in self.search_domains.splitlines() if line.strip()]
        if not values or any(
            len(v) > 253
            or any(not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label) for label in v.split("."))
            for v in values
        ):
            raise ValidationError("Enter valid DNS domains, one per line.")
        if len(set(v.lower() for v in values)) != len(values):
            raise ValidationError("Duplicate search domains are not allowed.")
        self.search_domains = "\n".join(values)

    def __str__(self):
        return self.name


class DeviceInventory(models.Model):
    firewall = models.OneToOneField(Firewall, on_delete=models.CASCADE, related_name="inventory")
    data = models.JSONField(default=dict)
    updated_at = models.DateTimeField(auto_now=True)


class FirmwareJob(models.Model):
    firewall = models.ForeignKey(Firewall, on_delete=models.CASCADE)
    action = models.CharField(max_length=12)
    status = models.CharField(max_length=24, default="queued")
    message = models.TextField(blank=True)
    remote_id = models.CharField(max_length=100, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at", "-pk"]
        permissions = [("install_firmware", "Can initiate firmware updates")]


class VirtualIP(ScopedPolicy):
    name = models.CharField(max_length=100, unique=True)
    interface = models.ForeignKey(LogicalInterface, on_delete=models.PROTECT)
    network = models.CharField(
        max_length=100, help_text="Address with prefix length, e.g. 192.0.2.5/24 (host address is retained)."
    )
    mode = models.CharField(
        max_length=12, choices=[("ipalias", "IP Alias"), ("proxyarp", "Proxy ARP")], default="ipalias"
    )

    def clean(self):
        import ipaddress

        if "/" not in self.network:
            raise ValidationError("Include an explicit prefix length.")
        try:
            interface = ipaddress.ip_interface(self.network)
        except ValueError:
            raise ValidationError("Enter an IP address with a valid prefix length.") from None
        if self.mode == "proxyarp" and interface.version != 4:
            raise ValidationError("Proxy ARP requires IPv4.")

    def __str__(self):
        return self.name


class VirtualIPOrigin(models.Model):
    firewall = models.ForeignKey(Firewall, on_delete=models.CASCADE)
    virtual_ip = models.ForeignKey(VirtualIP, on_delete=models.CASCADE)
    remote_uuid = models.CharField(max_length=100)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["firewall", "remote_uuid"], name="one_virtual_ip_origin")]


class DeviceJob(models.Model):
    """A long-running device write, executed by the `run_jobs` worker instead of a web request."""

    RULES_DEPLOY = "rules.deploy"
    DEFINITIONS_SYNC = "definitions.sync"
    VIP_APPLY = "vip.apply"
    VIP_DELETE = "vip.delete"
    DHCP_SYNC = "dhcp.reservations.sync"
    INTERFACE_ADDRESSES = "interfaces.addresses"
    CADDY_SYNC = "caddy.sync"
    KINDS = [
        (RULES_DEPLOY, "Rule deployment"),
        (DEFINITIONS_SYNC, "Definition synchronization"),
        (VIP_APPLY, "Virtual IP change"),
        (VIP_DELETE, "Virtual IP deletion"),
        (DHCP_SYNC, "DHCP reservation synchronization"),
        (INTERFACE_ADDRESSES, "Interface address change"),
        (CADDY_SYNC, "Caddy synchronization"),
    ]
    QUEUED, RUNNING, SUCCEEDED, FAILED, INTERRUPTED = "queued", "running", "succeeded", "failed", "interrupted"
    STATUSES = [
        (QUEUED, "Queued"),
        (RUNNING, "Running"),
        (SUCCEEDED, "Succeeded"),
        (FAILED, "Failed"),
        (INTERRUPTED, "Interrupted"),
    ]
    ACTIVE = (QUEUED, RUNNING)

    firewall = models.ForeignKey(Firewall, on_delete=models.CASCADE, related_name="jobs")
    kind = models.CharField(max_length=32, choices=KINDS)
    status = models.CharField(max_length=12, choices=STATUSES, default=QUEUED)
    params = models.JSONField(default=dict)
    actor = models.CharField(max_length=150)
    message = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    started_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at", "-pk"]

    @property
    def active(self):
        return self.status in self.ACTIVE

    def __str__(self):
        return f"{self.get_kind_display()} on {self.firewall} ({self.status})"


# --- IP address management ---------------------------------------------------------------------


def validate_address_template(value):
    try:
        check_template(value, prefixed=True)
    except TemplateError as exc:
        raise ValidationError(str(exc)) from None


def validate_range(value):
    try:
        check_range(value)
    except TemplateError as exc:
        raise ValidationError(str(exc)) from None


class InterfaceAddressing(models.Model):
    """The fleet-wide address plan of one logical interface, resolved per site."""

    logical_interface = models.OneToOneField(LogicalInterface, on_delete=models.CASCADE, related_name="addressing")
    ipv4_address = models.CharField(
        "IPv4 address",
        max_length=60,
        blank=True,
        validators=[validate_address_template],
        help_text="The firewall's address and prefix length on this interface, with x for the site part: 10.x.40.1/21.",
    )
    ipv6_address = models.CharField(
        "IPv6 address",
        max_length=80,
        blank=True,
        validators=[validate_address_template],
        help_text="With x for the site part: x:x:x:40::1/64.",
    )
    notes = models.CharField(max_length=200, blank=True)

    def clean(self):
        for field, family in (("ipv4_address", 4), ("ipv6_address", 6)):
            value = getattr(self, field).strip()
            setattr(self, field, value)
            if value and check_template(value, prefixed=True) != family:
                raise ValidationError({field: f"Enter an IPv{family} template."})

    def __str__(self):
        return f"{self.logical_interface} addressing"

    class Meta:
        ordering = ["logical_interface__sort_key", "logical_interface__name"]
        verbose_name = "interface address plan"
        verbose_name_plural = "interface address plans"


class AddressRange(models.Model):
    """A named block inside an interface's subnet, e.g. switches in 10.x.10.10-29."""

    logical_interface = models.ForeignKey(LogicalInterface, on_delete=models.CASCADE, related_name="address_ranges")
    name = models.CharField(max_length=60)
    addresses = models.CharField(
        max_length=120,
        validators=[validate_range],
        help_text="start-end with x for the site part, e.g. 10.x.10.10-29 (a bare number replaces the last part), "
        "or relative to the subnet: +10-+29.",
    )
    description = models.CharField(max_length=200, blank=True)

    def __str__(self):
        return f"{self.logical_interface}: {self.name}"

    class Meta:
        ordering = ["logical_interface__sort_key", "addresses", "name"]
        constraints = [
            models.UniqueConstraint(fields=["logical_interface", "name"], name="one_range_name_per_interface")
        ]


class DnsBase(models.Model):
    """A named per-site DNS value, such as each site's AD DNS servers or its domain suffix."""

    SERVERS, DOMAINS = "servers", "domains"
    name = models.CharField(
        max_length=40,
        unique=True,
        help_text="Used in preference lists, e.g. ad as this.ad, others.ad or Cloud.ad. Letters, digits, - and _.",
    )
    kind = models.CharField(
        "Holds", max_length=10, choices=[(SERVERS, "DNS servers"), (DOMAINS, "Domains")], default=SERVERS
    )
    default = models.CharField(
        "Default value",
        max_length=300,
        blank=True,
        help_text="Used at every site without its own value below. DNS servers: addresses, templates such as "
        "10.x.10.5 (resolved with each site's prefix) or host alias names. Domains: domain names.",
    )
    description = models.CharField(max_length=200, blank=True)

    def clean(self):
        if not BASE_NAME.match(self.name or "") or self.name.lower() in RESERVED_BASES:
            raise ValidationError(
                {"name": "Use letters, digits, - and _, starting with a letter; this, others and router are reserved."}
            )
        if Firewall.objects.filter(name__iexact=self.name).exists():
            raise ValidationError({"name": "A firewall has this name; pick another so references stay unambiguous."})
        aliases = {a.name: a.content for a in Alias.objects.filter(type="host")}
        problems = check_base_value(self.default, self.kind, aliases)
        if problems:
            raise ValidationError({"default": "; ".join(problems) + "."})
        self.default = ", ".join(preference_tokens(self.default))

    def __str__(self):
        return self.name

    class Meta:
        ordering = ["kind", "name"]
        verbose_name = "DNS base"


class DnsBaseValue(models.Model):
    base = models.ForeignKey(DnsBase, on_delete=models.CASCADE, related_name="site_values")
    firewall = models.ForeignKey(Firewall, on_delete=models.CASCADE, related_name="dns_values")
    value = models.CharField(
        max_length=300, help_text="This site's value in order; replaces the default. Write none for no value here."
    )

    def clean(self):
        if self.base_id:
            aliases = {a.name: a.content for a in Alias.objects.filter(type="host")}
            problems = check_base_value(self.value, self.base.kind, aliases)
            if problems:
                raise ValidationError({"value": "; ".join(problems) + "."})
        self.value = ", ".join(preference_tokens(self.value))

    def __str__(self):
        return f"{self.base} at {self.firewall}"

    class Meta:
        ordering = ["firewall__position", "firewall__name"]
        verbose_name = "site value"
        constraints = [models.UniqueConstraint(fields=["base", "firewall"], name="one_dns_value_per_site")]


def dns_lists():
    """All DNS preference lists as the resolver expects them: {lower name: {name, dns_servers, search_domains}}."""
    return {
        p.name.lower(): {"name": p.name, "dns_servers": p.dns_servers, "search_domains": p.search_domains}
        for p in DnsPreference.objects.all()
    }


def dns_bases():
    """All DNS bases as the resolver expects them: {lower name: {name, kind, default, values}}."""
    return {
        base.name.lower(): {
            "name": base.name,
            "kind": base.kind,
            "default": base.default,
            "values": {value.firewall_id: value.value for value in base.site_values.all()},
        }
        for base in DnsBase.objects.prefetch_related("site_values")
    }


class DnsPreference(models.Model):
    """An ordered DNS server and search-domain list, written once and resolved at each site."""

    name = models.CharField(max_length=60, unique=True)
    dns_servers = models.CharField(
        "DNS servers",
        max_length=500,
        blank=True,
        help_text="In order, e.g. this.ad, Cloud.ad, others.ad, router. this.<base> = this site's value of a DNS "
        "base; others.<base> = every other site's, in the fleet order; <base> = this site's, then the others'; "
        "<firewall>.<base> = one site's; router = the firewall on the interface; list:<name> = another list's. "
        "Addresses, templates (10.x.10.5) and host alias names work too. Repeats keep their first position.",
    )
    search_domains = models.CharField(
        "Domain search",
        max_length=500,
        blank=True,
        help_text="In order, e.g. this.corp, others.corp: domain bases with the same this./others./<firewall>. "
        "prefixes, or literal domains.",
    )
    is_default = models.BooleanField(
        "Default", default=False, help_text="New DHCP scopes start with this list. Only one list is the default."
    )
    description = models.CharField(max_length=200, blank=True)

    def clean(self):
        aliases = {a.name: a.content for a in Alias.objects.filter(type="host")}
        names = set(Firewall.objects.values_list("name", flat=True))
        bases = dns_bases()
        lists = dns_lists()
        lists[(self.name or "").lower()] = {
            "name": self.name,
            "dns_servers": self.dns_servers,
            "search_domains": self.search_domains,
        }
        errors = {}
        for field, kind in (("dns_servers", "servers"), ("search_domains", "search")):
            problems = check_preference(getattr(self, field), kind, names, aliases, bases, set(lists), self.name)
            # Lists can include lists; a loop through other lists is reported here too.
            problems += [
                p
                for p in expand_lists(getattr(self, field), kind, lists, ((self.name or "").lower(),))[1]
                if p not in problems and "includes itself" in p
            ]
            if problems:
                errors[field] = "; ".join(problems) + "."
            setattr(self, field, ", ".join(preference_tokens(getattr(self, field))))
        if errors:
            raise ValidationError(errors)

    def save(self, *args, **kwargs):
        with transaction.atomic():
            super().save(*args, **kwargs)
            if self.is_default:
                DnsPreference.objects.exclude(pk=self.pk).filter(is_default=True).update(is_default=False)

    def __str__(self):
        return self.name

    class Meta:
        ordering = ["-is_default", "name"]
        verbose_name = "DNS preference list"


class DhcpScope(ScopedPolicy):
    """DHCPv4 settings for one logical interface, written once and resolved per site."""

    logical_interface = models.ForeignKey(LogicalInterface, on_delete=models.CASCADE, related_name="dhcp_scopes")
    name = models.CharField(max_length=60, unique=True)
    enabled = models.BooleanField(default=True)
    dynamic_range = models.CharField(
        max_length=120,
        blank=True,
        validators=[validate_range],
        help_text="Addresses handed out dynamically, e.g. 10.x.47.0-250 or +1024-+2000. Empty: reservations only.",
    )
    gateway = models.CharField(
        max_length=200,
        blank=True,
        default="0.0.0.0",
        help_text="0.0.0.0 means this firewall's address on the interface. Empty sends no gateway.",
    )
    dns_servers = models.CharField(
        "DNS servers",
        max_length=500,
        blank=True,
        default="router",
        help_text="In order: DNS preference lists (list:<name>), DNS bases (this.ad, others.ad, Cloud.ad), router "
        "(the firewall on the interface, also 0.0.0.0), addresses or templates (10.x.10.5), offsets (+5) or host "
        "aliases. An address that comes up again later is skipped, so its first mention sets its priority. The "
        "domain search list follows the preference lists here, in the same order.",
    )
    ntp_servers = models.CharField("NTP servers", max_length=300, blank=True, help_text="Same notation as DNS.")
    domain_name = models.CharField(max_length=253, blank=True)
    lease_time = models.PositiveIntegerField(
        null=True, blank=True, validators=[MinValueValidator(60)], help_text="Seconds. Empty: the server default."
    )
    description = models.CharField(max_length=200, blank=True)

    def __str__(self):
        return self.name

    class Meta:
        ordering = ["logical_interface__sort_key", "name"]
        verbose_name = "DHCP scope"


class DhcpOption(models.Model):
    scope = models.ForeignKey(DhcpScope, on_delete=models.CASCADE, related_name="options")
    code = models.PositiveSmallIntegerField(validators=[MinValueValidator(1), MaxValueValidator(254)])
    kind = models.CharField("Type", max_length=10, choices=OPTION_TYPES, default="ip")
    value = models.CharField(
        max_length=500,
        help_text="IP types take the same notation as DNS servers. UniFi: the controller address (encoded as "
        "sub-option 1). Hex: bytes such as 01:04:0a:14:0a:05.",
    )
    description = models.CharField(max_length=100, blank=True)

    def clean(self):
        try:
            check_option_value(self.kind, self.value)
        except TemplateError as exc:
            raise ValidationError({"value": str(exc)}) from None

    def __str__(self):
        return f"option {self.code}"

    class Meta:
        ordering = ["code"]
        verbose_name = "DHCP option"
        constraints = [models.UniqueConstraint(fields=["scope", "code"], name="one_dhcp_option_code_per_scope")]


class StaticReservation(models.Model):
    """A fixed address for one device at one site; portable between Dnsmasq and Kea."""

    uid = models.UUIDField(default=uuid.uuid4, unique=True, editable=False)
    firewall = models.ForeignKey(Firewall, on_delete=models.CASCADE, related_name="reservations")
    logical_interface = models.ForeignKey(LogicalInterface, on_delete=models.PROTECT, related_name="reservations")
    ip_address = models.GenericIPAddressField("IP address", protocol="IPv4")
    mac_address = models.CharField("MAC address", max_length=17)
    hostname = models.CharField(max_length=63, blank=True)
    description = models.CharField(max_length=200, blank=True, validators=[MaxLengthValidator(DESCRIPTION_MAX - 20)])
    remote_uuid = models.CharField(
        max_length=100, blank=True, editable=False, help_text="Device reservation this was imported from."
    )

    def clean(self):
        mac = normalize_mac(self.mac_address)
        if not mac:
            raise ValidationError({"mac_address": "Enter a MAC address such as aa:bb:cc:dd:ee:ff."})
        self.mac_address = mac
        if self.hostname and not HOSTNAME.match(self.hostname):
            raise ValidationError({"hostname": "Use letters, digits and hyphens (no dots), up to 63 characters."})
        problem = reservation_subnet_problem(self)
        if problem:
            raise ValidationError({"ip_address": problem})

    def __str__(self):
        return f"{self.hostname or self.mac_address} ({self.ip_address})"

    class Meta:
        ordering = ["firewall__position", "firewall__name", "logical_interface__sort_key", "ip_address"]
        constraints = [
            models.UniqueConstraint(fields=["firewall", "ip_address"], name="one_reservation_per_address"),
            models.UniqueConstraint(
                fields=["firewall", "logical_interface", "mac_address"], name="one_reservation_per_mac"
            ),
        ]


def reservation_subnet_problem(reservation):
    """Why a reservation's address doesn't belong to its interface at its site, or ''."""
    if not reservation.firewall_id or not reservation.logical_interface_id or not reservation.ip_address:
        return ""
    addressing = InterfaceAddressing.objects.filter(logical_interface_id=reservation.logical_interface_id).first()
    if addressing is None or not addressing.ipv4_address:
        return ""  # No address plan to check against.
    planned = interface_plan(addressing, reservation.firewall)[4]
    if not planned or "error" in planned:
        return ""
    address = ipaddress.ip_address(reservation.ip_address)
    if address not in planned["subnet"]:
        return f"{address} is outside {planned['subnet']}, the {reservation.logical_interface} subnet at {reservation.firewall}."
    if address in (planned["subnet"].network_address, planned["subnet"].broadcast_address, planned["router"]):
        return f"{address} is the network, broadcast or firewall address of {planned['subnet']}."
    return ""


# --- Caddy reverse proxy (os-caddy) ------------------------------------------------------------


def _checked(errors, instance, field, check):
    """Normalize a field with `check`, collecting its ValueError under the field's name."""
    try:
        setattr(instance, field, check(getattr(instance, field)))
    except ValueError as exc:
        errors[field] = str(exc)


validate_caddy_path = RegexValidator(r"^/[^\s{}\"]*$", "Start with / and leave out spaces, quotes and braces.")
validate_caddy_text = RegexValidator(r"^[^\"{}\\\r\n]*$", "Leave out quotes, braces, backslashes and line breaks.")
CADDY_PORT = [MinValueValidator(1), MaxValueValidator(65535)]


class CaddyAccessList(models.Model):
    """Client addresses that may (or may not) reach a domain; written where a targeted domain uses it."""

    uid = models.UUIDField(default=uuid.uuid4, unique=True, editable=False)
    name = models.CharField("Access List Name", max_length=100)
    client_ips = models.CharField(
        "Client IP Addresses",
        max_length=2000,
        help_text="Client addresses or networks. Templates such as 10.x.0.0/16 take their x parts from each "
        "firewall's site prefix.",
    )
    invert = models.BooleanField(
        "Invert List", default=False, help_text="Block the listed addresses instead of allowing only them."
    )
    response_code = models.PositiveSmallIntegerField(
        "HTTP Response Code",
        null=True,
        blank=True,
        validators=[MinValueValidator(100), MaxValueValidator(599)],
        help_text="Sent to clients that are not allowed. Empty: the connection is aborted with no response.",
    )
    response_message = models.CharField(
        "HTTP Response Message", max_length=200, blank=True, validators=[validate_caddy_text]
    )
    request_matcher = models.CharField(
        "Request Matcher",
        max_length=10,
        choices=[("client_ip", "client_ip"), ("remote_ip", "remote_ip")],
        default="client_ip",
        help_text="client_ip honors trusted proxy headers; remote_ip is always the connecting address.",
    )
    description = models.CharField(max_length=DESCRIPTION_MAX, blank=True)

    def clean(self):
        errors = {}
        _checked(errors, self, "client_ips", check_networks)
        if errors:
            raise ValidationError(errors)

    @property
    def networks(self):
        return self.client_ips.replace(",", ", ")

    def __str__(self):
        return self.name

    class Meta:
        ordering = ["name", "pk"]
        verbose_name = "Caddy access list"


class CaddyDomain(ScopedPolicy):
    """A domain Caddy serves, with its subdomains and handlers; "Deploy to" picks the firewalls."""

    uid = models.UUIDField(default=uuid.uuid4, unique=True, editable=False)
    enabled = models.BooleanField(default=True)
    disable_tls = models.BooleanField(
        "Protocol",
        default=False,
        choices=[(False, "https://"), (True, "http://")],
        help_text="http:// turns off certificate management; traffic to and from this domain is unencrypted.",
    )
    domain = models.CharField(
        max_length=255,
        help_text="For example nas.example.com, or *.example.com for a wildcard domain with subdomains. A wildcard "
        "needs the DNS-01 Challenge.",
    )
    port = models.PositiveIntegerField(
        null=True,
        blank=True,
        validators=CADDY_PORT,
        help_text="Empty: ports 80 and 443, with HTTP redirected to HTTPS. Allow the ports with a firewall rule.",
    )
    dns_challenge = models.BooleanField(
        "DNS-01 Challenge",
        default=False,
        help_text="Needs a DNS Provider in Caddy's General Settings on the firewall. Only needed for wildcard domains, "
        "or when ports 80 and 443 can't be reached from the internet.",
    )
    access_list = models.ForeignKey(
        CaddyAccessList,
        verbose_name="Access List",
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name="+",
        help_text="Restricts who can reach this domain. Empty: any client.",
    )
    access_log = models.BooleanField(
        "HTTP Access Log", default=False, help_text="Log every request to this domain and its subdomains."
    )
    description = models.CharField(max_length=DESCRIPTION_MAX, blank=True)

    def clean(self):
        errors = {}
        _checked(errors, self, "domain", lambda value: check_domain(value, wildcard=True))
        if self.disable_tls and self.dns_challenge:
            errors["dns_challenge"] = "The DNS-01 Challenge gets a certificate, so it can't be combined with http://."
        if self.pk and not str(self.domain).startswith("*.") and self.subdomains.exists():
            errors.setdefault("domain", "This domain has subdomains, so it must stay a wildcard such as *.example.com.")
        if errors:
            raise ValidationError(errors)

    @property
    def address(self):
        return f"{'http' if self.disable_tls else 'https'}://{self.domain}" + (f":{self.port}" if self.port else "")

    def __str__(self):
        return self.domain + (f":{self.port}" if self.port else "")

    class Meta:
        ordering = ["domain", "port", "pk"]
        verbose_name = "Caddy domain"


class CaddySubdomain(models.Model):
    uid = models.UUIDField(default=uuid.uuid4, unique=True, editable=False)
    parent = models.ForeignKey(
        CaddyDomain,
        verbose_name="Domain",
        on_delete=models.CASCADE,
        related_name="subdomains",
        help_text="The wildcard domain this belongs to. Deployed to the same firewalls.",
    )
    enabled = models.BooleanField(default=True)
    domain = models.CharField("Subdomain", max_length=255, help_text="The full name, for example nas.example.com.")
    access_list = models.ForeignKey(
        CaddyAccessList,
        verbose_name="Access List",
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name="+",
        help_text="Restricts who can reach this subdomain. The domain's own access list doesn't cover it.",
    )
    description = models.CharField(max_length=DESCRIPTION_MAX, blank=True)

    def clean(self):
        errors = {}
        _checked(errors, self, "domain", check_domain)
        if self.parent_id and not errors:
            if not self.parent.domain.startswith("*."):
                errors["parent"] = "Subdomains need a wildcard domain such as *.example.com."
            elif not self.domain.endswith(self.parent.domain[1:]):
                errors["domain"] = f"Enter a name that ends in {self.parent.domain[1:]}."
        if errors:
            raise ValidationError(errors)

    def __str__(self):
        return self.domain

    class Meta:
        ordering = ["domain", "pk"]
        verbose_name = "Caddy subdomain"


class CaddyHandler(models.Model):
    """Where requests for a domain or subdomain (and path) go."""

    uid = models.UUIDField(default=uuid.uuid4, unique=True, editable=False)
    enabled = models.BooleanField(default=True)
    domain = models.ForeignKey(CaddyDomain, on_delete=models.CASCADE, related_name="handlers")
    subdomain = models.ForeignKey(
        CaddySubdomain,
        on_delete=models.CASCADE,
        null=True,
        blank=True,
        related_name="handlers",
        help_text="Choose its wildcard domain as Domain too. Empty: the handler is for the domain itself.",
    )
    handle_type = models.CharField(
        "Handler",
        max_length=12,
        choices=[("handle", "handle"), ("handle_path", "handle_path")],
        default="handle",
        help_text="handle keeps the path in requests; handle_path strips it.",
    )
    path = models.CharField(
        max_length=200,
        blank=True,
        validators=[validate_caddy_path],
        help_text="A pattern such as /* or /example/*. Empty: any path (recommended).",
    )
    access_list = models.ForeignKey(
        CaddyAccessList,
        verbose_name="Access List",
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name="+",
        help_text="Restricts who can use this handler, in addition to the domain's or subdomain's own list.",
    )
    directive = models.CharField(
        max_length=15,
        choices=[("reverse_proxy", "reverse_proxy"), ("redir", "redir")],
        default="reverse_proxy",
        help_text="reverse_proxy forwards requests to the upstream; redir answers with an HTTP redirect to it.",
    )
    upstream_protocol = models.CharField(
        "Protocol", max_length=1, choices=[("0", "http://"), ("1", "https://"), ("2", "h2c://")], default="0"
    )
    upstreams = models.CharField(
        "Upstream Domain",
        max_length=1000,
        help_text="Host names or addresses. Templates such as 10.x.10.5 take their x parts from each firewall's site "
        "prefix. Several upstreams are load balanced; redir only uses the first.",
    )
    upstream_port = models.PositiveIntegerField("Upstream Port", null=True, blank=True, validators=CADDY_PORT)
    upstream_path = models.CharField(
        "Upstream Path",
        max_length=200,
        blank=True,
        validators=[validate_caddy_path],
        help_text="reverse_proxy: a prefix put in front of the request path. redir: the path to redirect to; empty "
        "keeps the requested one.",
    )
    tls_skip_verify = models.BooleanField(
        "TLS Insecure Skip Verify",
        default=False,
        help_text="Only with https://: accept any certificate from the upstream. The connection can then be "
        "intercepted; prefer a certificate Caddy trusts.",
    )
    tls_server_name = models.CharField(
        "TLS Server Name",
        max_length=253,
        blank=True,
        help_text="Only with https://: the name in the upstream's certificate, when it differs from Upstream Domain.",
    )
    description = models.CharField(max_length=DESCRIPTION_MAX, blank=True)

    def clean(self):
        errors = {}
        _checked(errors, self, "upstreams", check_upstreams)
        if self.tls_server_name:
            _checked(errors, self, "tls_server_name", check_upstreams)
            if "," in self.tls_server_name or is_template(self.tls_server_name):
                errors.setdefault("tls_server_name", "Enter one host name or address.")
        if self.subdomain_id and self.domain_id and self.subdomain.parent_id != self.domain_id:
            errors["subdomain"] = f"{self.subdomain} belongs to {self.subdomain.parent}; choose that domain."
        if errors:
            raise ValidationError(errors)

    @property
    def target(self):
        """The upstream as OPNsense shows it, e.g. https://10.x.10.5:8443/app."""
        hosts = self.upstreams.split(",")
        scheme = self.get_upstream_protocol_display()
        port = f":{self.upstream_port}" if self.upstream_port else ""
        return ", ".join(f"{scheme}{f'[{h}]' if ':' in h else h}{port}{self.upstream_path}" for h in hosts)

    def __str__(self):
        return f"{self.subdomain or self.domain}{self.path} → {self.target}"

    class Meta:
        ordering = ["path", "pk"]
        verbose_name = "Caddy handler"


class CaddyOrigin(models.Model):
    """The device entry an imported Caddy object came from, until the first push tags it."""

    firewall = models.ForeignKey(Firewall, on_delete=models.CASCADE, related_name="caddy_origins")
    uid = models.UUIDField(db_index=True)
    remote_uuid = models.CharField(max_length=100)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["firewall", "remote_uuid"], name="one_caddy_origin")]
