"""Pure helpers for Caddy settings: domain names, upstreams and client networks, with site templates.

Upstreams and access-list addresses may be written as templates (10.x.10.5, 10.x.0.0/16); the x parts
come from each firewall's site prefix, as in the address plan (`ipam.resolve_address`).
"""

import ipaddress
import re

from .ipam import TemplateError, check_template, resolve_address, resolve_interface, site_prefix

HOST = re.compile(r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(?:\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$")
_NUMERIC = re.compile(r"^[\d.]+$")
_TEMPLATE4 = re.compile(r"^(?:\d{1,3}|x)(?:\.(?:\d{1,3}|x)){3}$")


def split_list(text):
    """Comma, space or newline separated values, in order, without repeats."""
    return list(dict.fromkeys(v for v in re.split(r"[,\s]+", str(text or "").strip()) if v))


def is_template(value):
    """Whether an address (optionally with a prefix length) has x parts to fill in per site."""
    address = value.strip().lower().split("/", 1)[0]
    if ":" in address:
        return "x" in address.split(":")
    return bool(_TEMPLATE4.match(address)) and "x" in address.split(".")


def is_hostname(value):
    return bool(HOST.match(value)) and not _NUMERIC.match(value)


def check_domain(value, wildcard=False):
    """A lower-case domain name, or ValueError. `wildcard` allows a leading "*."."""
    text = str(value or "").strip().lower()
    name = text[2:] if wildcard and text.startswith("*.") else text
    if not is_hostname(name):
        raise ValueError(
            "Enter a domain name such as nas.example.com" + (" or *.example.com." if wildcard else " (no wildcard).")
        )
    return text


def _network(value):
    """An address or network in the form OPNsense stores; host bits are refused."""
    if "/" in value:
        return str(ipaddress.ip_network(value, strict=True))
    return str(ipaddress.ip_address(value))


def check_upstreams(text):
    """Comma-separated host names, addresses and address templates, or ValueError."""
    values = []
    for value in split_list(text):
        value = value.lower()
        if is_template(value) and "/" not in value:
            check_template(value)
        elif not is_hostname(value):
            try:
                value = str(ipaddress.ip_address(value))
            except ValueError:
                raise ValueError(
                    f"{value} is not a host name, an IP address or a template such as 10.x.10.5. "
                    "Put the port and path in their own fields."
                ) from None
        values.append(value)
    if not values:
        raise ValueError("Enter at least one upstream host name or address.")
    return ",".join(dict.fromkeys(values))


def check_networks(text):
    """Comma-separated addresses, networks and templates, or ValueError."""
    values = []
    for value in split_list(text):
        value = value.lower()
        if is_template(value):
            check_template(value, prefixed="/" in value)
        else:
            try:
                value = _network(value)
            except ValueError:
                raise ValueError(
                    f"{value} is not an IP address or a network without host bits, such as 192.168.1.0/24."
                ) from None
        values.append(value)
    if not values:
        raise ValueError("Enter at least one client address or network.")
    return ",".join(dict.fromkeys(values))


def _site(value, firewall):
    family = 6 if ":" in value else 4
    site = site_prefix(firewall, family)
    if site is None:
        raise TemplateError(f"{value} needs an IPv{family} site prefix, and {firewall.name} has none.")
    return site


def resolve_upstreams(text, firewall):
    values = [str(resolve_address(v, _site(v, firewall))) if is_template(v) else v for v in split_list(text)]
    return ",".join(dict.fromkeys(values))


def resolve_networks(text, firewall):
    values = []
    for value in split_list(text):
        if is_template(value):
            site = _site(value, firewall)
            if "/" in value:
                interface = resolve_interface(value, site)
                if interface.ip != interface.network.network_address:
                    raise TemplateError(f"{value} has host bits at {firewall.name}; write the network address.")
                value = str(interface.network)
            else:
                value = str(resolve_address(value, site))
        values.append(value)
    return canonical_networks(",".join(values))


def canonical_networks(text):
    """The same networks in one order, so the device's order doesn't show as a difference."""
    values = set()
    for value in split_list(text):
        try:
            values.add(_network(value.lower()))
        except ValueError:
            values.add(value.lower())
    return ",".join(sorted(values))
