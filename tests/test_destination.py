"""The destination deny-list of a CONNECT-UDP proxy (RFC 9298 sec. 7) and its relaxations.

Round-16 review D1 finding 2: ``plan_target("127.0.0.1", 80)`` returned a ``Target`` and nothing
anywhere decided what a proxy must not reach. The default list is the RFC 6890 special-purpose
tables (as updated by RFC 8190), RFC 5771 and RFC 4291 multicast, RFC 8215, and the embedded-IPv4
forms of RFC 4291 sec. 2.5.5, RFC 6052 and RFC 3056, each judged by the IPv4 address it carries.
"""

from __future__ import annotations

import pytest

from h3tunnel import proxy
from h3tunnel.destination import (
    DEFAULT_POLICY,
    OPEN_POLICY,
    DestinationPolicy,
    DestinationProhibited,
)
from h3tunnel.proxy import ProxySession, Rejection, Target

PROHIBITED = [
    # RFC 6890 Tables 1 to 16 (IPv4)
    "0.0.0.0",
    "0.1.2.3",
    "10.1.2.3",
    "100.64.0.1",
    "127.0.0.1",
    "127.255.255.254",
    "169.254.169.254",
    "172.16.5.5",
    "172.31.255.255",
    "192.0.0.8",
    "192.0.2.1",
    "192.88.99.1",
    "192.168.1.1",
    "198.18.0.1",
    "198.19.255.255",
    "198.51.100.1",
    "203.0.113.1",
    "240.0.0.1",
    "255.255.255.255",
    # RFC 5771 sec. 3: 224.0.0.0 to 239.255.255.255
    "224.0.0.1",
    "224.0.1.1",
    "239.255.255.250",
    # RFC 6890 Tables 17 to 29 (IPv6), RFC 4291 sec. 2.7 multicast, RFC 8215
    "::1",
    "::",
    "100::1",
    "2001::1",
    "2001:2::1",
    "2001:db8::1",
    "2001:10::1",
    "2002::1",
    "fc00::1",
    "fd12:3456::1",
    "fe80::1",
    "ff02::1",
    "ff0e::1",
    "64:ff9b:1::1",
    # RFC 4291 sec. 2.5.5.1: IPv4-compatible, deprecated
    "::7f00:1",
    # embedded IPv4: IPv4-mapped (RFC 4291 sec. 2.5.5.2), 64:ff9b::/96 (RFC 6052 sec. 2.1),
    # 6to4 (RFC 3056 sec. 2) are judged by the IPv4 address inside
    "::ffff:127.0.0.1",
    "::ffff:10.0.0.1",
    "::ffff:169.254.169.254",
    "64:ff9b::7f00:1",
    "64:ff9b::a00:1",
    "2002:7f00:1::1",
]
ALLOWED = [
    "93.184.216.34",
    "8.8.8.8",
    "1.1.1.1",
    "2606:4700:4700::1111",
    "2a00:1450:4001::200e",
    "::ffff:8.8.8.8",
    "64:ff9b::808:808",
]


def test_the_default_refuses_every_special_use_destination():
    for address in PROHIBITED:
        reason = DEFAULT_POLICY.reason(address)
        assert reason, address
        with pytest.raises(DestinationProhibited) as caught:
            proxy.plan_target(address, 53)
        assert caught.value.reason == reason
    for address in ALLOWED:
        assert DEFAULT_POLICY.reason(address) is None, address
        assert isinstance(proxy.plan_target(address, 53), Target)


def test_a_name_is_not_judged_before_resolution_but_its_answers_are():
    assert proxy.plan_target("localhost", 53) == proxy.NeedResolution("localhost", 53)
    answers = ["127.0.0.1", "10.0.0.5", "93.184.216.34", "::1", "2606:4700:4700::1111"]
    assert DEFAULT_POLICY.filter(answers) == ["93.184.216.34", "2606:4700:4700::1111"]
    with pytest.raises(DestinationProhibited, match="every address"):
        DEFAULT_POLICY.filter(["127.0.0.1", "::1"])
    with pytest.raises(DestinationProhibited, match="no address"):
        DEFAULT_POLICY.filter([])
    # a literal that is not an address is the caller's bug, not a policy answer
    with pytest.raises(ValueError, match="not an IP address"):
        DEFAULT_POLICY.reason("example.com")


def test_the_session_checks_the_target_it_is_given_so_a_resolved_answer_cannot_bypass():
    with pytest.raises(DestinationProhibited):
        ProxySession(Target("127.0.0.1", 53), now=0.0)
    with pytest.raises(DestinationProhibited):
        ProxySession(Target("::ffff:192.168.0.1", 53), now=0.0)
    assert ProxySession(Target("93.184.216.34", 53), now=0.0).target.port == 53
    assert ProxySession(Target("127.0.0.1", 53), now=0.0, policy=OPEN_POLICY).closed is False


def test_the_refusal_builds_the_proxy_status_rejection():
    with pytest.raises(DestinationProhibited) as caught:
        proxy.plan_target("169.254.169.254", 80)
    assert "link" in caught.value.reason.lower()
    rejection = caught.value.rejection("proxy.example")
    assert isinstance(rejection, Rejection)
    assert rejection.status == 502
    assert rejection.proxy_status.endswith("error=destination_ip_prohibited")
    assert rejection == proxy.reject_prohibited("proxy.example")


def test_the_caller_can_relax_the_default():
    private = DestinationPolicy(allow=["10.0.0.0/8", "fd00::/8"])
    assert private.reason("10.1.2.3") is None
    assert private.reason("fd00::5") is None
    assert private.reason("192.168.0.1") is not None  # only what was named
    assert private.reason("127.0.0.1") is not None
    assert isinstance(proxy.plan_target("10.1.2.3", 53, policy=private), Target)
    assert isinstance(proxy.plan_target("127.0.0.1", 53, policy=OPEN_POLICY), Target)
    assert OPEN_POLICY.reason("::1") is None
    with pytest.raises(ValueError, match="not a network"):
        DestinationPolicy(allow=["not a network"])


def test_the_proxys_own_addresses_stay_refused_even_when_a_range_is_allowed():
    # RFC 9298 sec. 7: "the UDP proxy's own addresses"; a /24 interface's broadcast address too
    policy = DestinationPolicy(
        allow=["10.0.0.0/8"], own=["10.1.2.3", "10.9.9.7/24", "2606:4700::7"]
    )
    assert policy.reason("10.1.2.3") is not None
    assert policy.reason("10.9.9.7") is not None
    assert policy.reason("10.9.9.255") is not None  # directed broadcast of the interface network
    assert policy.reason("10.9.9.8") is None
    assert policy.reason("2606:4700::7") is not None
    assert OPEN_POLICY.reason("127.0.0.1") is None
    assert DestinationPolicy(deny_special_use=False, own=["127.0.0.1"]).reason("127.0.0.1")


def test_a_callers_deny_list_sees_the_ipv4_carried_in_a_mapped_nat64_or_6to4_address():
    # round-18 review E finding 2: the built-in list and `own` judged the embedded address, a
    # caller's `deny` did not, so denying 8.8.8.0/24 left ::ffff:8.8.8.8 reachable
    policy = DestinationPolicy(deny=["8.8.8.0/24"])
    for form in ("8.8.8.8", "::ffff:8.8.8.8", "64:ff9b::808:808", "2002:808:808::1"):
        assert policy.reason(form), form
        with pytest.raises(DestinationProhibited):
            policy.check(form)
    for other in ("8.8.4.4", "::ffff:8.8.4.4", "64:ff9b::808:408", "2002:808:408::1"):
        assert policy.reason(other) is None, other
    # a deny of an IPv6 network still works on the address itself
    v6 = DestinationPolicy(deny=["2606:4700::/32"])
    assert v6.reason("2606:4700:4700::1111")
    assert v6.reason("::ffff:8.8.8.8") is None
    # and it holds when the special-use list is off, which is how a deployment runs inside a LAN
    assert DestinationPolicy(deny=["10.5.0.0/16"], deny_special_use=False).reason("::ffff:10.5.1.1")


def test_site_local_and_the_second_documentation_prefix_are_refused_by_default():
    # RFC 3879 sec. 4 deprecates fec0::/10 and says the prefix MUST NOT be reassigned; RFC 9637
    # sec. 6 registers 3fff::/20 as documentation, a bogon that sec. 4 says MUST NOT carry traffic
    for address in ("fec0::1", "fec0:0:0:1::5", "feff:ffff::1", "3fff::1", "3fff:fff:ffff::1"):
        assert DEFAULT_POLICY.reason(address), address
    for address in ("3fff:1000::1", "fe00::1", "2fff:ffff::1", "4000::1"):
        assert DEFAULT_POLICY.reason(address) is None, address
    assert "RFC 3879" in (DEFAULT_POLICY.reason("fec0::1") or "")
    assert "RFC 9637" in (DEFAULT_POLICY.reason("3fff::1") or "")
    assert OPEN_POLICY.reason("fec0::1") is None
    assert DestinationPolicy(allow=["fec0::/10"]).reason("fec0::1") is None


def test_extra_denials_and_zone_identifiers():
    policy = DestinationPolicy(deny=["93.184.216.0/24"])
    assert policy.reason("93.184.216.34") is not None
    assert policy.reason("8.8.8.8") is None
    # a scope zone has no meaning for a remote proxy and is how fe80::1%lo0 passes a prefix test
    assert DEFAULT_POLICY.reason("2606:4700::1%eth0") is not None
    assert OPEN_POLICY.reason("fe80::1%eth0") is not None
