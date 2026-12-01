from src.shadownet.model import EgressRule, Segment, ServiceSpec


def test_segment_fields():
    segment = Segment(
        id="iot",
        cidr="192.168.0.0/24",
        gateway="192.168.0.2",
        role="guest",
        attach="firmware",
    )
    assert segment.id == "iot"
    assert segment.gateway == "192.168.0.2"
    assert segment.attach == "firmware"


def test_service_defaults():
    service = ServiceSpec(
        name="dns",
        listen="10.99.0.53",
        port=53,
        proto="udp",
        kind="dns",
    )
    assert service.records == {}
    assert service.routes == ()


def test_egress_rule_defaults():
    rule = EgressRule(
        id="cloud",
        action="allow",
        host="api.vendor.example",
        port=443,
        scheme="https",
    )
    assert rule.reason == ""
    assert rule.vendor is None
    assert rule.asn is None
