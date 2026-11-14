"""Which destinations a UDP proxy refuses by default (RFC 9298 sec. 7), and how a caller relaxes it.

RFC 9298 sec. 7: a UDP proxy would let clients "escalate their access privileges ... unless the UDP
proxy disallows UDP proxying requests to vulnerable targets, such as the UDP proxy's own addresses
and localhost, link-local, multicast, and broadcast addresses", and it "can use the
destination_ip_prohibited Proxy Error Type" (RFC 9209 sec. 2.3.5) to say so.

The default list is the special-purpose address blocks, each entry named with its table. Every one
is a policy default a caller can relax; the RFC says "such as" and leaves the list to the proxy.

* RFC 6890 sec. 2.2.2 Tables 1 to 16 (IPv4) and sec. 2.2.3 Tables 17 to 29 (IPv6), read from the
  RFC text on 2026-11-14; erratum 6404 (verified) splits Table 1 into ``0.0.0.0/8`` and
  ``0.0.0.0/32``, and both are inside the one entry here. RFC 8190 changed no prefix this list uses.
  The live IANA registries have moved on from these tables (they carry more-specific entries
  inside ``2001::/23`` such as AS112 and AMT that are globally reachable) and are not pinned in this
  repository, so ``2001::/23`` stays whole, as RFC 6890 footnote [1] has it ("Not usable unless by
  virtue of a more specific reservation"). A deployment that needs one of those relaxes it with
  ``allow``.
* ``fec0::/10``, the deprecated site-local prefix (RFC 3879 sec. 4: its special behaviour "MUST no
  longer be supported" and the prefix "MUST NOT be reassigned"), and ``3fff::/20``, the second
  documentation prefix (RFC 9637 sec. 6; sec. 4 there: documentation prefixes "MUST NOT be used for
  actual traffic"). Neither is in RFC 6890. Both were read from the RFC text on 2026-11-14.
* Multicast: ``224.0.0.0/4`` (RFC 5771 sec. 3, the table runs 224.0.0.0 to 239.255.255.255) and
  ``ff00::/8`` (RFC 4291 sec. 2.7).
* ``64:ff9b:1::/48``, local-use translation (RFC 8215), and ``::/96``, the deprecated IPv4-compatible
  form (RFC 4291 sec. 2.5.5.1).
* Forms that carry an IPv4 address are judged by that address: IPv4-mapped ``::ffff:0:0/96``
  (RFC 4291 sec. 2.5.5.2, Table 20), the well-known NAT64 prefix ``64:ff9b::/96`` (RFC 6052 sec. 2.1,
  Table 19; the address is the low 32 bits) and 6to4 ``2002::/16`` (RFC 3056 sec. 2; the address is
  bits 16 to 47). Without that, ``::ffff:127.0.0.1`` would pass a prefix test written for IPv4.
* An IPv6 scope zone (``fe80::1%eth0``) is always refused: it names a local interface and means
  nothing to a remote proxy's client.

``own`` lists the proxy's own addresses and interfaces: each stays refused even inside an ``allow``
range, and an interface given with a prefix (``10.9.9.7/24``) also refuses its IPv4 directed
broadcast address, which no table can list because it depends on the network.

Names are not judged here: a name is resolved by the caller and each answer goes through
:meth:`DestinationPolicy.filter` (or arrives in a :class:`~h3tunnel.proxy.ProxySession`, which
checks its target), so a name that resolves to ``127.0.0.1`` is refused too.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .proxy import Rejection

__all__ = [
    "DEFAULT_POLICY",
    "IPV4_SPECIAL_USE",
    "IPV6_SPECIAL_USE",
    "OPEN_POLICY",
    "DestinationPolicy",
    "DestinationProhibited",
]

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

# (prefix, name, source). The 2001::/23 entry contains Tables 23, 24 and 26; they stay listed so the
# reason names the table that applies.
IPV4_SPECIAL_USE: tuple[tuple[str, str, str], ...] = (
    ("0.0.0.0/8", "this network (this host on this network)", "RFC 6890 Table 1, erratum 6404"),
    ("10.0.0.0/8", "private-use", "RFC 6890 Table 2"),
    ("100.64.0.0/10", "shared address space", "RFC 6890 Table 3"),
    ("127.0.0.0/8", "loopback", "RFC 6890 Table 4"),
    ("169.254.0.0/16", "link local", "RFC 6890 Table 5"),
    ("172.16.0.0/12", "private-use", "RFC 6890 Table 6"),
    ("192.0.0.0/24", "IETF protocol assignments", "RFC 6890 Table 7 and Table 8 (DS-Lite)"),
    ("192.0.2.0/24", "documentation (TEST-NET-1)", "RFC 6890 Table 9"),
    ("192.88.99.0/24", "6to4 relay anycast", "RFC 6890 Table 10"),
    ("192.168.0.0/16", "private-use", "RFC 6890 Table 11"),
    ("198.18.0.0/15", "benchmarking", "RFC 6890 Table 12"),
    ("198.51.100.0/24", "documentation (TEST-NET-2)", "RFC 6890 Table 13"),
    ("203.0.113.0/24", "documentation (TEST-NET-3)", "RFC 6890 Table 14"),
    ("224.0.0.0/4", "multicast", "RFC 5771 sec. 3"),
    ("240.0.0.0/4", "reserved for future use", "RFC 6890 Table 15"),
    ("255.255.255.255/32", "limited broadcast", "RFC 6890 Table 16, RFC 8190 sec. 2.2"),
)
IPV6_SPECIAL_USE: tuple[tuple[str, str, str], ...] = (
    ("::1/128", "loopback", "RFC 6890 Table 17"),
    ("::/128", "unspecified", "RFC 6890 Table 18"),
    ("::/96", "IPv4-compatible, deprecated", "RFC 4291 sec. 2.5.5.1"),
    ("64:ff9b:1::/48", "local-use IPv4/IPv6 translation", "RFC 8215"),
    ("100::/64", "discard-only", "RFC 6890 Table 21"),
    ("2001::/23", "IETF protocol assignments", "RFC 6890 Table 22"),
    ("2001::/32", "Teredo", "RFC 6890 Table 23"),
    ("2001:2::/48", "benchmarking", "RFC 6890 Table 24"),
    ("2001:db8::/32", "documentation", "RFC 6890 Table 25"),
    ("2001:10::/28", "ORCHID", "RFC 6890 Table 26"),
    ("fc00::/7", "unique-local", "RFC 6890 Table 28"),
    ("fe80::/10", "link-scoped unicast", "RFC 6890 Table 29"),
    ("fec0::/10", "site-local unicast, deprecated", "RFC 3879 sec. 4"),
    ("ff00::/8", "multicast", "RFC 4291 sec. 2.7"),
    ("3fff::/20", "documentation", "RFC 9637 sec. 6"),
)
_V4 = tuple((ipaddress.IPv4Network(p), f"{n} ({s})") for p, n, s in IPV4_SPECIAL_USE)
_V6 = tuple((ipaddress.IPv6Network(p), f"{n} ({s})") for p, n, s in IPV6_SPECIAL_USE)
_MAPPED = ipaddress.IPv6Network("::ffff:0:0/96")
_NAT64 = ipaddress.IPv6Network("64:ff9b::/96")
_SIXTOFOUR = ipaddress.IPv6Network("2002::/16")


class DestinationProhibited(ValueError):  # noqa: N818 - named for RFC 9209's destination_ip_prohibited
    """A destination the policy refuses; ``reason`` names the rule, and the proxy says so.

    Answer the request with :meth:`rejection` (RFC 9298 sec. 7, RFC 9209 sec. 2.3.5).
    """

    def __init__(self, address: str, reason: str) -> None:
        super().__init__(f"{address} is prohibited: {reason}")
        self.address = address
        self.reason = reason

    def rejection(self, identity: str) -> Rejection:
        """The 502 with ``Proxy-Status: <identity>; error=destination_ip_prohibited``."""
        from .proxy import reject_prohibited

        return reject_prohibited(identity)


def _network(value: str | IPNetwork, what: str) -> IPNetwork:
    try:
        return ipaddress.ip_network(value, strict=False)
    except ValueError as error:
        raise ValueError(f"{what}: {value!r} is not a network") from error


def _embedded_v4(address: ipaddress.IPv6Address) -> ipaddress.IPv4Address | None:
    if address in _MAPPED:
        return ipaddress.IPv4Address(int(address) & 0xFFFFFFFF)
    if address in _NAT64:
        return ipaddress.IPv4Address(int(address) & 0xFFFFFFFF)
    if address in _SIXTOFOUR:
        return ipaddress.IPv4Address((int(address) >> 80) & 0xFFFFFFFF)
    return None


class DestinationPolicy:
    """The destinations a proxy refuses: special-use blocks by default, relaxed by the caller.

    ``allow`` names networks that stay reachable although a special-use block covers them (a private
    deployment lists ``10.0.0.0/8``); ``deny`` adds networks to refuse; ``own`` is the proxy's own
    addresses and interfaces, refused whatever ``allow`` says; ``deny_special_use=False`` drops the
    built-in list (the explicit way to turn it off, which :data:`OPEN_POLICY` is). Scope zones are
    refused in every configuration.
    """

    def __init__(
        self,
        *,
        allow: Iterable[str | IPNetwork] = (),
        deny: Iterable[str | IPNetwork] = (),
        own: Iterable[str] = (),
        deny_special_use: bool = True,
    ) -> None:
        self.deny_special_use = deny_special_use
        self._allow = tuple(_network(n, "allow") for n in allow)
        self._deny = tuple(_network(n, "deny") for n in deny)
        own_addresses: list[IPAddress] = []
        for entry in own:
            try:
                interface = ipaddress.ip_interface(entry)
            except ValueError as error:
                raise ValueError(f"own: {entry!r} is not an address or interface") from error
            own_addresses.append(interface.ip)
            if interface.version == 4 and interface.network.prefixlen < 31:
                own_addresses.append(interface.network.broadcast_address)
        self._own = frozenset(own_addresses)

    def _special_use(self, address: IPAddress) -> str | None:
        if isinstance(address, ipaddress.IPv6Address):
            inner = _embedded_v4(address)
            if inner is not None:
                reason = self._special_use(inner)
                return None if reason is None else f"{reason}, carried in {address}"
            for network6, reason in _V6:
                if address in network6:
                    return reason
            return None
        for network4, reason in _V4:
            if address in network4:
                return reason
        return None

    def reason(self, address: str | IPAddress) -> str | None:
        """Why ``address`` is refused, or ``None`` when the policy lets it through.

        ``ValueError`` when ``address`` is not an IP address at all.
        """
        text = str(address)
        try:
            parsed = ipaddress.ip_address(address)
        except ValueError as error:
            raise ValueError(f"{text!r} is not an IP address") from error
        if isinstance(parsed, ipaddress.IPv6Address) and parsed.scope_id is not None:
            return "IPv6 scope zone"
        if parsed in self._own or (
            isinstance(parsed, ipaddress.IPv6Address)
            and (inner := _embedded_v4(parsed)) is not None
            and inner in self._own
        ):
            return "the proxy's own address (RFC 9298 sec. 7)"
        # a caller's deny list sees the IPv4 address inside a mapped, NAT64 or 6to4 form too, as the
        # built-in list and `own` do (round-18 review E finding 2)
        judged: list[IPAddress] = [parsed]
        if isinstance(parsed, ipaddress.IPv6Address):
            embedded = _embedded_v4(parsed)
            if embedded is not None:
                judged.append(embedded)
        for network in self._deny:
            for candidate in judged:
                if candidate.version == network.version and candidate in network:
                    return f"denied network {network}"
        if not self.deny_special_use:
            return None
        reason = self._special_use(parsed)
        if reason is None:
            return None
        for network in self._allow:
            if parsed.version == network.version and parsed in network:
                return None
        return reason

    def check(self, address: str | IPAddress) -> None:
        """Raise :class:`DestinationProhibited` unless the policy lets ``address`` through."""
        reason = self.reason(address)
        if reason is not None:
            raise DestinationProhibited(str(address), reason)

    def filter(self, addresses: Iterable[str | IPAddress]) -> list[str]:
        """The resolved ``addresses`` the policy allows, in order; refuse if none remain.

        A name can resolve to a mix, and a proxy opens a socket to one answer, so the refused ones
        are dropped rather than failing the request; if nothing is left that is the refusal.
        """
        allowed: list[str] = []
        first: DestinationProhibited | None = None
        for address in addresses:
            reason = self.reason(address)
            if reason is None:
                allowed.append(str(address))
            elif first is None:
                first = DestinationProhibited(str(address), reason)
        if allowed:
            return allowed
        if first is None:
            raise DestinationProhibited("-", "no address came back from the resolver")
        raise DestinationProhibited("-", f"every address is refused, the first: {first.reason}")


DEFAULT_POLICY = DestinationPolicy()
OPEN_POLICY = DestinationPolicy(deny_special_use=False)
