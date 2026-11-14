"""CONNECT-IP source address validation (RFC 9484 sec. 7.2 para 2 and sec. 11, BCP 38).

Round-16 review D1 finding 2: ``decode_ip_datagram`` validates nothing and no function checked a
packet's source against the addresses ADDRESS_ASSIGN gave its sender, so a proxy built from the
parts forwarded whatever source address the client wrote.
"""

from __future__ import annotations

import ipaddress
import struct

import pytest

from h3tunnel.connect_ip import AddressEntry, assigned_networks
from h3tunnel.ip_datagram import check_source, packet_source


def ipv4(source: str, destination: str = "198.51.100.9", *, ihl: int = 5, extra: int = 0) -> bytes:
    header = bytearray(ihl * 4)
    header[0] = 0x40 | ihl
    header[8], header[9] = 64, 17
    header[12:16] = ipaddress.IPv4Address(source).packed
    header[16:20] = ipaddress.IPv4Address(destination).packed
    struct.pack_into(">H", header, 2, len(header) + extra)
    return bytes(header) + bytes(extra)


def ipv6(source: str, destination: str = "2001:db8::9", *, extra: int = 0) -> bytes:
    header = bytearray(40)
    header[0] = 0x60
    struct.pack_into(">H", header, 4, extra)
    header[6], header[7] = 17, 64
    header[8:24] = ipaddress.IPv6Address(source).packed
    header[24:40] = ipaddress.IPv6Address(destination).packed
    return bytes(header) + bytes(extra)


def test_packet_source_reads_the_header_and_refuses_what_it_cannot_read():
    assert packet_source(ipv4("192.0.2.7")) == ipaddress.IPv4Address("192.0.2.7")
    assert packet_source(ipv4("192.0.2.7", ihl=6, extra=8)) == ipaddress.IPv4Address("192.0.2.7")
    assert packet_source(ipv6("2001:db8::7")) == ipaddress.IPv6Address("2001:db8::7")
    assert packet_source(b"") is None
    assert packet_source(b"\x45" + bytes(10)) is None  # shorter than the header
    assert packet_source(ipv4("192.0.2.7")[:19]) is None
    assert packet_source(ipv6("2001:db8::7")[:39]) is None
    assert packet_source(b"\x75" + bytes(40)) is None  # neither version 4 nor 6
    short_ihl = bytearray(ipv4("192.0.2.7"))
    short_ihl[0] = 0x44  # IHL 4 is below the 20-octet minimum
    assert packet_source(bytes(short_ihl)) is None
    long_ihl = bytearray(ipv4("192.0.2.7"))
    long_ihl[0] = 0x4F  # IHL 15 claims 60 octets, the packet has 20
    assert packet_source(bytes(long_ihl)) is None


def test_a_source_outside_the_assigned_prefixes_is_refused():
    allowed = [ipaddress.ip_network("192.0.2.0/28"), ipaddress.ip_network("2001:db8:1::/48")]
    assert check_source(ipv4("192.0.2.7"), allowed)
    assert check_source(ipv4("192.0.2.15"), allowed)
    assert not check_source(ipv4("192.0.2.16"), allowed)  # one past the prefix
    assert not check_source(ipv4("8.8.8.8"), allowed)  # spoofed
    assert check_source(ipv6("2001:db8:1:ffff::1"), allowed)
    assert not check_source(ipv6("2001:db8:2::1"), allowed)
    assert not check_source(ipv6("::ffff:192.0.2.7"), allowed)  # a mapped form is not the v4 one
    # nothing assigned means nothing may be sent: fail closed
    assert not check_source(ipv4("192.0.2.7"), [])
    # a packet that cannot be read is not forwarded either
    assert not check_source(b"\x45", allowed)
    assert not check_source(b"", allowed)


def test_assigned_addresses_become_the_allowed_prefixes():
    # RFC 9484 sec. 4.7.1: a prefix length equal to the address length allows one address, a
    # shorter one allows every address inside the prefix
    entries = [
        AddressEntry(0, ipaddress.ip_address("192.0.2.7"), 32),
        AddressEntry(0, ipaddress.ip_address("2001:db8:1::"), 64),
    ]
    networks = assigned_networks(entries)
    assert check_source(ipv4("192.0.2.7"), networks)
    assert not check_source(ipv4("192.0.2.8"), networks)
    assert check_source(ipv6("2001:db8:1:0:aaaa::1"), networks)
    assert not check_source(ipv6("2001:db8:1:1::1"), networks)
    # a removed address (a later ADDRESS_ASSIGN that no longer lists it) stops being allowed
    assert not check_source(ipv4("192.0.2.7"), assigned_networks(entries[1:]))
    assert assigned_networks([]) == []
    with pytest.raises(ValueError, match="prefix"):
        assigned_networks([AddressEntry(0, ipaddress.ip_address("192.0.2.7"), 24)])
