"""Sizes for the 1280-octet IPv6 tunnel minimum: Initial padding and DATAGRAM capacity (RFC 9484 sec. 7.2).

Pure arithmetic on lengths; no packet is built and no socket opened. RFC 9484 sec. 7.2 paragraph 6
requires an IP proxying endpoint that routes IPv6 to ensure "that they can send HTTP Datagrams with
payloads of at least 1280 bytes", and its first technique, usable only when both endpoints know no
HTTP intermediary is in use, is to pad the QUIC Initial packets of the outer connection. The RFC
counts the per-packet overhead of a QUIC version 1 short-header packet that carries one DATAGRAM
frame (frame type 0x30, which has no length field because the frame fills the packet):

    1  first byte of the packet
    20 destination connection ID, the maximum (RFC 9000 sec. 17.2)
    4  packet number, the maximum length
    1  DATAGRAM frame type
    8  Quarter Stream ID, the maximum length of a variable-length integer
    1  Context ID zero (RFC 9484 sec. 6)
    16 AEAD authentication tag
    -- 51 octets, and 1280 + 51 is the 1331 octets the paragraph names.

``http_datagram_overhead`` reproduces that sum from its parts, so a deployment that knows its
connection ID length, packet number length or stream ID can compute a tighter figure; the defaults
are the RFC's. RFC 9000 sec. 14.1 separately requires a client to expand every UDP datagram that
carries an Initial packet to at least 1200 octets, which the 1331 target already exceeds;
``initial_datagram_size`` keeps the larger of the two so asking for less than the QUIC minimum can
never produce a datagram a server must discard. The size of a UDP datagram is the UDP payload
length, which is what a QUIC packet is: the IP and UDP headers are outside every figure here.

What is not here: the ICMPv6 echo of 1232 octets (paragraph 7), which is the technique to use
"unless endpoints have an out-of-band means of guaranteeing that the previous techniques are
sufficient", and which needs a network.
"""

from __future__ import annotations

from .varint import MAX_VARINT, encode_varint

__all__ = [
    "DEFAULT_DCID_OCTETS",
    "INITIAL_MIN_DATAGRAM",
    "TAG_OCTETS",
    "http_datagram_overhead",
    "initial_datagram_size",
    "initial_padding",
    "max_http_datagram_payload",
    "quarter_stream_id_octets",
]

INITIAL_MIN_DATAGRAM = 1200
"""RFC 9000 sec. 14.1: the least UDP payload of a datagram carrying a client Initial packet."""
DEFAULT_DCID_OCTETS = 20
"""The longest connection ID of QUIC version 1 (RFC 9000 sec. 17.2), the RFC 9484 count's figure."""
TAG_OCTETS = 16
"""The AEAD tag of every QUIC version 1 cipher suite (RFC 9001 sec. 5.3)."""
_MAX_PACKET_NUMBER_OCTETS = 4
_MAX_QUARTER_STREAM_ID_OCTETS = 8
_IPV6_MIN_LINK_MTU = 1280


def quarter_stream_id_octets(stream_id: int) -> int:
    """The octets the Quarter Stream ID of a request stream takes (RFC 9297 sec. 2.1).

    The Quarter Stream ID is the stream ID divided by four, written as a variable-length integer.
    A client request stream is bidirectional and client-initiated, so its ID is a multiple of four.
    """
    if type(stream_id) is not int or not 0 <= stream_id <= MAX_VARINT or stream_id % 4:
        raise ValueError("a request stream ID is a multiple of four below 2**62")
    return len(encode_varint(stream_id // 4))


def http_datagram_overhead(
    *,
    dcid_octets: int = DEFAULT_DCID_OCTETS,
    packet_number_octets: int = _MAX_PACKET_NUMBER_OCTETS,
    quarter_stream_id_octets: int = _MAX_QUARTER_STREAM_ID_OCTETS,
    context_id_octets: int = 1,
) -> int:
    """The octets around the payload of an HTTP Datagram in a version 1 short-header packet.

    The sum of RFC 9484 sec. 7.2 paragraph 6 with its figures as defaults: 51. The connection ID is
    0 to 20 octets, the packet number 1 to 4, the Quarter Stream ID 1, 2, 4 or 8, and the Context ID
    the 1 octet that zero takes. Raises ``ValueError`` outside those ranges.
    """
    if not 0 <= dcid_octets <= DEFAULT_DCID_OCTETS:
        raise ValueError("a QUIC version 1 connection ID is 0 to 20 octets")
    if not 1 <= packet_number_octets <= _MAX_PACKET_NUMBER_OCTETS:
        raise ValueError("a QUIC packet number is 1 to 4 octets")
    if quarter_stream_id_octets not in (1, 2, 4, 8):
        raise ValueError("a Quarter Stream ID is a variable-length integer: 1, 2, 4 or 8 octets")
    if context_id_octets not in (1, 2, 4, 8):
        raise ValueError("a Context ID is a variable-length integer: 1, 2, 4 or 8 octets")
    first_byte, frame_type = 1, 1
    return (
        first_byte
        + dcid_octets
        + packet_number_octets
        + frame_type
        + quarter_stream_id_octets
        + context_id_octets
        + TAG_OCTETS
    )


def initial_datagram_size(payload: int = _IPV6_MIN_LINK_MTU, *, overhead: int | None = None) -> int:
    """The UDP payload size to pad Initial datagrams to so ``payload`` octets fit later.

    ``payload`` is the HTTP Datagram payload the tunnel must carry (1280 for an IPv6 link);
    the result is ``payload`` plus the overhead (the RFC 9484 default of 51, or ``overhead``), and
    never below the 1200 octets of RFC 9000 sec. 14.1.
    """
    if payload < 0:
        raise ValueError("a payload size is not negative")
    extra = http_datagram_overhead() if overhead is None else overhead
    if extra < 0:
        raise ValueError("an overhead is not negative")
    return max(INITIAL_MIN_DATAGRAM, payload + extra)


def initial_padding(unpadded: int, target: int | None = None) -> int:
    """The octets of PADDING to add so a datagram carrying an Initial packet reaches ``target``.

    ``unpadded`` is the UDP payload length of the datagram before padding (the Initial packet
    with its CRYPTO frame, and any coalesced packets); ``target`` defaults to
    :func:`initial_datagram_size`, 1331. The result is zero for a datagram already that long, and
    the padded datagram is never under 1200 octets whatever ``target`` says (RFC 9000 sec. 14.1).
    Where the padding goes, as PADDING frames inside the Initial packet before it is protected or
    by coalescing, is the QUIC layer's (RFC 9000 sec. 14.1).
    """
    if unpadded < 0:
        raise ValueError("a datagram length is not negative")
    wanted = initial_datagram_size() if target is None else max(target, INITIAL_MIN_DATAGRAM)
    return max(0, wanted - unpadded)


def max_http_datagram_payload(max_udp_payload: int, *, overhead: int | None = None) -> int:
    """The largest HTTP Datagram payload a connection can send in a UDP payload of ``max_udp_payload``.

    This is the capacity to hand to ``ip_datagram.check_ipv6_link_mtu`` (RFC 9484 sec. 7.2 paragraph
    8: abort when it is below 1280). It is zero when the packet cannot hold the overhead. The
    QUIC ``max_datagram_frame_size`` transport parameter and the peer's own limit can lower it
    further, and those are the QUIC layer's to apply.
    """
    if max_udp_payload < 0:
        raise ValueError("a UDP payload size is not negative")
    extra = http_datagram_overhead() if overhead is None else overhead
    if extra < 0:
        raise ValueError("an overhead is not negative")
    return max(0, max_udp_payload - extra)
