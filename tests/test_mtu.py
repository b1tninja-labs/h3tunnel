"""RFC 9484 sec. 7.2: Initial padding to 1331 octets and the DATAGRAM capacity it buys."""

from __future__ import annotations

import pytest

from h3tunnel.ip_datagram import check_ipv6_link_mtu
from h3tunnel.mtu import (
    INITIAL_MIN_DATAGRAM,
    http_datagram_overhead,
    initial_datagram_size,
    initial_padding,
    max_http_datagram_payload,
    quarter_stream_id_octets,
)
from h3tunnel.varint import MAX_VARINT, encode_varint


def short_header_datagram(payload: int) -> int:
    """The length of a version 1 short-header packet with one DATAGRAM frame, built from bytes.

    Written from the layouts rather than from the sum: RFC 9000 sec. 17.3 (first byte, destination
    connection ID, packet number), RFC 9221 sec. 4 (frame type 0x30 and the data), RFC 9297 sec. 2.1
    (the Quarter Stream ID, here the largest legal value 2^60-1) and RFC 9484 sec. 6 (Context ID 0).
    """
    packet = bytes([0x40]) + bytes(20) + bytes(4)  # fixed bit set, 20 octet DCID, 4 octet number
    frame = bytes([0x30]) + encode_varint((1 << 60) - 1) + encode_varint(0) + bytes(payload)
    return len(packet + frame) + 16  # the AEAD tag


def test_the_rfc9484_overhead_is_51_and_the_padded_initial_is_1331():
    # RFC 9484 sec. 7.2 paragraph 6: 1 + 20 + 4 + 1 + 8 + 1 + 16 = 51, "padding QUIC INITIAL
    # packets to 1331 bytes or more"
    assert http_datagram_overhead() == 51
    assert initial_datagram_size() == 1331 == 1280 + 51
    # and the sum agrees with a packet laid out byte by byte
    assert short_header_datagram(1280) == 1331
    assert short_header_datagram(0) == 51


def test_overhead_follows_the_parts_a_deployment_knows():
    assert (
        http_datagram_overhead(dcid_octets=8, packet_number_octets=2) == 1 + 8 + 2 + 1 + 8 + 1 + 16
    )
    # a request on stream 0 has Quarter Stream ID 0, one octet; a high stream number takes more
    assert quarter_stream_id_octets(0) == 1
    assert quarter_stream_id_octets(4 * 63) == 1
    assert quarter_stream_id_octets(4 * 64) == 2
    assert quarter_stream_id_octets(4 * (1 << 14)) == 4
    assert quarter_stream_id_octets(4 * (1 << 30)) == 8
    assert quarter_stream_id_octets(MAX_VARINT - 3) == 8  # 2^62 - 4, the largest request stream
    tight = http_datagram_overhead(
        dcid_octets=8,
        packet_number_octets=2,
        quarter_stream_id_octets=quarter_stream_id_octets(0),
    )
    assert tight == 1 + 8 + 2 + 1 + 1 + 1 + 16 == 30
    assert initial_datagram_size(overhead=tight) == 1310
    for bad in (
        {"dcid_octets": 21},
        {"dcid_octets": -1},
        {"packet_number_octets": 0},
        {"packet_number_octets": 5},
        {"quarter_stream_id_octets": 3},
        {"context_id_octets": 0},
    ):
        with pytest.raises(ValueError, match="octets"):
            http_datagram_overhead(**bad)
    for bad_stream in (1, 2, 3, -4, 1 << 62):
        with pytest.raises(ValueError, match="multiple of four"):
            quarter_stream_id_octets(bad_stream)


def test_an_initial_is_never_padded_below_the_quic_minimum_of_1200():
    # RFC 9000 sec. 14.1: a client MUST expand a datagram with an Initial to 1200 octets
    assert INITIAL_MIN_DATAGRAM == 1200
    assert initial_datagram_size(payload=0, overhead=0) == 1200
    assert initial_datagram_size(payload=1000) == 1200  # 1051 would be under the minimum
    assert initial_padding(300, target=900) == 900  # a smaller wish is raised to 1200
    assert initial_padding(300, target=0) == 900


def test_initial_padding_brings_a_datagram_to_the_target_and_never_shrinks_it():
    assert initial_padding(1200) == 131  # to 1331
    assert initial_padding(1331) == 0
    assert initial_padding(1500) == 0  # a datagram already past the target gets none
    assert initial_padding(0) == 1331
    assert initial_padding(1000, target=1400) == 400
    for unpadded in (0, 517, 1199, 1330):
        assert unpadded + initial_padding(unpadded) == 1331
    with pytest.raises(ValueError, match="not negative"):
        initial_padding(-1)
    with pytest.raises(ValueError, match="not negative"):
        initial_datagram_size(-1)


def test_the_padded_datagram_leaves_room_for_the_1280_octet_ipv6_minimum():
    # the capacity of a connection whose largest datagram is the padded Initial passes the check
    capacity = max_http_datagram_payload(initial_datagram_size())
    assert capacity == 1280
    check_ipv6_link_mtu(capacity)  # RFC 9484 sec. 7.2 paragraph 8: not below 1280, no abort
    # one octet less of UDP payload and the tunnel must abort the request stream
    with pytest.raises(ValueError, match="below the IPv6 minimum"):
        check_ipv6_link_mtu(max_http_datagram_payload(initial_datagram_size() - 1))
    # the QUIC minimum of 1200 alone leaves 1149, which is why the RFC pads further
    assert max_http_datagram_payload(1200) == 1149
    with pytest.raises(ValueError, match="below the IPv6 minimum"):
        check_ipv6_link_mtu(max_http_datagram_payload(1200))
    assert max_http_datagram_payload(30) == 0  # too small to hold the overhead at all
    with pytest.raises(ValueError, match="not negative"):
        max_http_datagram_payload(-1)
