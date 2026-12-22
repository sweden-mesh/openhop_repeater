"""The ``mqtt_brokers.gdpr`` switches: what the node withholds from MQTT.

The vectors are the ones the MeshCore Observer GDPR edition tests its C++
filter with (test/test_mqtt_gdpr_{filter,channel,strip,settings}), so both
implementations give the same verdict on the same packet.
"""

import json
import struct
from unittest.mock import MagicMock

import pytest
from openhop_core.protocol.identity import LocalIdentity

from repeater.data_acquisition import mqtt_gdpr as g
from repeater.data_acquisition.mqtt_gdpr import PacketFacts, parse_settings
from repeater.data_acquisition.mqtt_handler import MeshCoreToMqttPusher, _BrokerConnection

FLOOD, TRANSPORT_DIRECT = 1, 3

# [channel hash][MAC][16 bytes of ciphertext 00..0f]. The MACs are
# HMAC-SHA256(key || 16 zero bytes, ciphertext)[0:2].
CIPHERTEXT = bytes(range(16))
PUBLIC_MSG = bytes.fromhex("11470c") + CIPHERTEXT
WARDRIVING_MSG = bytes.fromhex("811964") + CIPHERTEXT
GDPRTEST_MSG = bytes.fromhex("e87b72") + CIPHERTEXT


def settings(standard=None, extra=None, **switches):
    section = dict(switches)
    if standard is not None:
        section["enable"] = standard
    if extra is not None:
        section.setdefault("extra", {})["enable"] = extra
    return parse_settings(section)


def withholding(*names):
    """Settings in which exactly ``names`` withhold."""
    section = {"extra": {}}
    for name in names:
        group, key = (section["extra"], name[6:]) if name.startswith("extra.") else (section, name)
        group[key] = key == "hash_names"
    return parse_settings(section)


def raw_packet(payload_type, payload, route=FLOOD, path_len=0):
    out = bytearray([(payload_type << 2) | route])
    if route in (0, TRANSPORT_DIRECT):
        out += struct.pack("<HH", 0x1234, 0x5678)
    out.append(path_len)
    hops, size = path_len & 0x3F, (path_len >> 6) + 1
    out += bytes(0xA0 + i for i in range(hops * size))
    out += payload
    return bytes(out)


def record(raw: bytes) -> dict:
    return {
        "origin": "test-node",
        "type": "PACKET",
        "len": str(len(raw)),
        "packet_type": str(raw[0] >> 2 & 0x0F),
        "raw": raw.hex(),
        "SNR": "-7.5",
        "RSSI": "-101",
        "score": "500",
        "hash": "AABBCCDD",
    }


def advert_payload(key: bytes, app_flags: int) -> bytes:
    out = key + bytes(4 + 64) + bytes([app_flags])
    if app_flags & 0x10:
        out += bytes(8)
    return out


def signed_advert(identity: LocalIdentity, app_flags: int) -> bytes:
    key = identity.get_public_key()
    ts = struct.pack("<I", 1700000000)
    app = bytes([app_flags]) + (bytes(8) if app_flags & 0x10 else b"")
    return key + ts + identity.sign(key + ts + app) + app


# --------------------------------------------------------------------
# The verdict table (test_mqtt_gdpr_filter.cpp)
# --------------------------------------------------------------------
def facts(t, **kw):
    return PacketFacts(payload_type=t, **kw)


EVERY_KIND = {
    "req": facts(0),
    "response": facts(1),
    "txt_msg": facts(2),
    "ack": facts(3),
    "chat advert": facts(4, advert_type=1),
    "chat advert + position": facts(4, advert_type=1, advert_has_position=True),
    "sensor advert + position": facts(4, advert_type=4, advert_has_position=True),
    "repeater advert + position": facts(4, advert_type=2, advert_has_position=True),
    "room advert + position": facts(4, advert_type=3, advert_has_position=True),
    "own chat advert + position": facts(
        4, advert_type=1, advert_has_position=True, own_advert=True
    ),
    "public grp_txt": facts(5, channel=g.PUBLIC),
    "public grp_data": facts(6, channel=g.PUBLIC),
    "wardriving grp_txt": facts(5, channel=g.WARDRIVING),
    "hashtag grp_txt": facts(5, channel=g.HASHTAG),
    "private grp_txt": facts(5, channel=g.PRIVATE),
    "private grp_data": facts(6, channel=g.PRIVATE),
    "anon_req": facts(7),
    "path": facts(8),
    "trace": facts(9),
    "multipart": facts(10),
    "multipart ack": facts(10, multipart_type=3),
    "control": facts(11),
    "reserved 12": facts(12),
    "reserved 13": facts(13),
    "reserved 14": facts(14),
    "raw_custom": facts(15),
}


def dropped(s):
    return {label for label, f in EVERY_KIND.items() if not g.decide(f, s).keep}


def test_no_section_keeps_everything_and_strips_nothing():
    for s in (parse_settings(None), parse_settings({}), settings(standard=False, extra=False)):
        assert not s.active
        for f in EVERY_KIND.values():
            assert g.decide(f, s) == g.Decision(keep=True)


@pytest.mark.parametrize(
    "switch, kinds",
    [
        ("forward_public", {"public grp_txt", "public grp_data"}),
        ("forward_hash_channels", {"hashtag grp_txt"}),
        ("forward_private_channels", {"private grp_txt", "private grp_data"}),
        ("forward_positions", {"chat advert + position", "sensor advert + position"}),
        ("forward_direct", {"txt_msg", "anon_req", "ack", "path", "multipart ack"}),
        (
            "forward_unknown",
            {"multipart", "multipart ack", "raw_custom", "reserved 12", "reserved 13"}
            | {"reserved 14"},
        ),
        ("broker_email", set()),
        ("extra.forward_wardriving", {"wardriving grp_txt"}),
        ("extra.forward_companion_adverts", {"chat advert", "chat advert + position"}),
        ("extra.forward_telemetry", {"req", "response"}),
        ("extra.forward_trace", {"trace"}),
        ("extra.forward_discovery", {"control"}),
        # A trace cannot lose its path or SNRs without changing its hash.
        ("extra.forward_path", {"trace"}),
        ("extra.forward_signal", {"trace"}),
        ("extra.hash_names", set()),
    ],
)
def test_each_switch_drops_only_its_kinds(switch, kinds):
    assert dropped(withholding(switch)) == kinds


def test_strip_flags_follow_their_switches():
    f = EVERY_KIND["public grp_txt"]
    assert g.decide(f, withholding("extra.forward_path")) == g.Decision(True, True, False)
    assert g.decide(f, withholding("extra.forward_signal")) == g.Decision(True, False, True)
    standard = g.decide(f, settings(standard=True))
    assert not standard.strip_path and not standard.strip_signal
    assert g.decide(EVERY_KIND["path"], settings(extra=True)) == g.Decision(True, True, True)


def test_enable_then_one_kind_back_on():
    enabled = settings(standard=True)
    assert dropped(enabled) == {
        "public grp_txt", "public grp_data", "hashtag grp_txt", "private grp_txt",
        "private grp_data", "chat advert + position", "sensor advert + position", "txt_msg",
        "anon_req", "ack", "path", "multipart", "multipart ack", "raw_custom", "reserved 12",
        "reserved 13", "reserved 14",
    }  # fmt: skip
    public_back = settings(standard=True, forward_public=True)
    assert dropped(public_back) == dropped(enabled) - {"public grp_txt", "public grp_data"}
    # The extra group was never touched by the main switch.
    assert "wardriving grp_txt" not in dropped(public_back)
    assert "trace" not in dropped(public_back)


def test_extra_group_is_independent_and_both_are_the_union():
    extra = settings(extra=True)
    assert dropped(extra) == {
        "wardriving grp_txt", "chat advert", "chat advert + position", "req", "response",
        "trace", "control",
    }  # fmt: skip
    both = settings(standard=True, extra=True)
    assert dropped(both) == dropped(settings(standard=True)) | dropped(extra)


def test_unclassified_channel_packet_counts_as_private():
    assert dropped(withholding("forward_private_channels")) >= {"private grp_txt"}
    assert not g.decide(facts(5), withholding("forward_private_channels")).keep
    assert g.decide(facts(5), withholding("forward_public")).keep


# --------------------------------------------------------------------
# Settings (test_mqtt_gdpr_settings.cpp)
# --------------------------------------------------------------------
def test_group_states_and_status_object():
    assert g.status_object(parse_settings(None)) is None
    s = settings(standard=True, forward_public=True)
    status = g.status_object(s)
    assert status["gdpr"] == "partial" and status["extra"] == "off"
    assert status["forward_public"] == "on" and status["forward_direct"] == "off"
    assert status["broker_email"] == "off" and status["extra.hash_names"] == "off"
    assert list(status) == ["gdpr", "extra", *g.ALL_SWITCHES]
    full = g.status_object(settings(standard=True, extra=True))
    assert full["gdpr"] == "on" and full["extra"] == "on" and full["extra.hash_names"] == "on"
    assert full["extra.forward_path"] == "off"


def test_switch_values_accept_booleans_and_on_off():
    assert settings(forward_public="off").withholds("forward_public")
    assert not settings(forward_public="on").withholds("forward_public")
    assert settings(extra=False).withheld == frozenset()
    assert parse_settings({"extra": {"hash_names": "on"}}).withholds("extra.hash_names")


@pytest.mark.parametrize(
    "section",
    [
        "yes",
        {"forward_publc": False},
        {"forward_public": 0},
        {"extra": {"forward_path": "maybe"}},
        {"extra": ["forward_path"]},
        {"extra": {"channels": ["#a"]}},
        {"channels": ["#" + "x" * 23]},
        {"channels": ["#a b"]},
        {"channels": [f"#c{i}" for i in range(9)]},
    ],
)
def test_unreadable_settings_withhold_everything(section):
    assert parse_settings(section) == g.WITHHOLD_ALL


def test_channel_list():
    assert g.parse_channels("#wardriving, test ,#test-se,test") == (
        "#wardriving",
        "#test",
        "#test-se",
    )
    assert g.parse_channels("none") == ()
    assert g.parse_channels(None) == ()
    names = [f"#{i}" + "x" * 21 for i in range(8)]  # eight names of 23 characters
    assert g.parse_channels(names) == tuple(names)


# --------------------------------------------------------------------
# Channels (test_mqtt_gdpr_channel.cpp)
# --------------------------------------------------------------------
def test_hashtag_keys_are_sha256_of_the_name():
    key = g.hashtag_key("#test-jkg")
    assert key.hex() == "6738858a342255208e78f50eb27e6f84"
    assert g.channel_hash(key) == 0x98
    assert g.channel_hash(g.hashtag_key("#gdprtest")) == 0xE8
    assert g.WARDRIVING_KEY == g.hashtag_key("#wardriving")
    assert g.channel_hash(g.WARDRIVING_KEY) == 0x81
    assert g.channel_hash(g.PUBLIC_KEY) == 0x11


def test_channel_matches_on_hash_and_mac():
    assert g.channel_matches(g.PUBLIC_KEY, PUBLIC_MSG)
    assert not g.channel_matches(g.WARDRIVING_KEY, PUBLIC_MSG)
    assert not g.channel_matches(g.PUBLIC_KEY, bytes.fromhex("11470d") + CIPHERTEXT)
    assert not g.channel_matches(g.PUBLIC_KEY, bytes.fromhex("12470c") + CIPHERTEXT)
    assert not g.channel_matches(g.PUBLIC_KEY, PUBLIC_MSG[:-1])  # not whole blocks
    # A valid MAC over ciphertext that is not whole blocks is still no match.
    assert not g.channel_matches(g.PUBLIC_KEY, bytes.fromhex("11f62e") + CIPHERTEXT[:-1])
    assert not g.channel_matches(g.PUBLIC_KEY, PUBLIC_MSG[:3])
    assert not g.channel_matches(g.PUBLIC_KEY, b"")


def test_classifies_public_wardriving_listed_and_private():
    listed = (g.hashtag_key("#other"), g.hashtag_key("#gdprtest"))
    assert g.classify_channel(PUBLIC_MSG) == g.PUBLIC
    assert g.classify_channel(WARDRIVING_MSG) == g.WARDRIVING
    assert g.classify_channel(GDPRTEST_MSG, listed) == g.HASHTAG
    # An unlisted hashtag channel cannot be told from a private one.
    assert g.classify_channel(GDPRTEST_MSG) == g.PRIVATE
    # Listing #wardriving does not move it out from under its own switch.
    assert g.classify_channel(WARDRIVING_MSG, (g.WARDRIVING_KEY,)) == g.WARDRIVING


def verdict(s, raw, own=None):
    return g.filter_packet(record(raw), s, own) is not None


def test_channel_packets_end_to_end():
    s = settings(forward_public=False, channels=["gdprtest"])
    assert not verdict(s, raw_packet(5, PUBLIC_MSG))
    assert verdict(s, raw_packet(6, GDPRTEST_MSG))
    s = settings(forward_hash_channels=False, channels=["#gdprtest"])
    assert not verdict(s, raw_packet(6, GDPRTEST_MSG))
    assert verdict(s, raw_packet(5, PUBLIC_MSG))
    # Not listed: the same packet is private.
    s = settings(forward_private_channels=False)
    assert not verdict(s, raw_packet(6, GDPRTEST_MSG))
    assert verdict(s, raw_packet(5, PUBLIC_MSG))
    assert verdict(s, raw_packet(5, WARDRIVING_MSG))
    s = parse_settings({"channels": ["#wardriving"], "extra": {"forward_wardriving": False}})
    assert not verdict(s, raw_packet(5, WARDRIVING_MSG))
    assert verdict(s, raw_packet(5, GDPRTEST_MSG))
    # No channel switch set: no MAC is checked.
    f = g.facts_for(_parsed(raw_packet(5, PUBLIC_MSG)), withholding("forward_direct"), None)
    assert f.channel == g.NONE


def _parsed(raw):
    from openhop_core.protocol.packet import Packet

    p = Packet()
    p.read_from(raw)
    return p


def test_adverts_end_to_end():
    s = settings(forward_positions=False)
    assert not verdict(s, raw_packet(4, advert_payload(b"\x01" * 32, 0x80 | 0x10 | 1)))
    assert not verdict(s, raw_packet(4, advert_payload(b"\x01" * 32, 0x80 | 0x10 | 4)))
    assert verdict(s, raw_packet(4, advert_payload(b"\x02" * 32, 0x80 | 0x10 | 2)))
    assert verdict(s, raw_packet(4, advert_payload(b"\x01" * 32, 0x80 | 1)))
    s = parse_settings({"extra": {"forward_companion_adverts": False}})
    assert not verdict(s, raw_packet(4, advert_payload(b"\x01" * 32, 0x80 | 1)))
    assert verdict(s, raw_packet(4, advert_payload(b"\x01" * 32, 0x80 | 4)))
    # Cut off before its app data: no kind or position to go on.
    s = settings(forward_positions=False)
    assert verdict(s, raw_packet(4, b"\x01" * 100))


def test_own_advert_is_kept_only_when_signed():
    me = LocalIdentity(seed=bytes([0x5A]) * 32)
    key = me.get_public_key()
    everything = settings(standard=True, extra=True)
    own = signed_advert(me, 0x80 | 0x10 | 1)
    assert verdict(everything, raw_packet(4, own), own=key)
    assert not verdict(everything, raw_packet(4, own), own=None)
    # The key is public: an advert that only carries it, unsigned, is withheld.
    forged = advert_payload(key, 0x80 | 0x10 | 1)
    assert not verdict(settings(forward_positions=False), raw_packet(4, forged), own=key)
    tampered = own[:-1] + bytes([own[-1] ^ 1])  # the position, after signing
    assert not verdict(settings(forward_positions=False), raw_packet(4, tampered), own=key)


def test_multipart_ack_follows_forward_direct():
    multi_ack = raw_packet(10, bytes([0x23, 1, 2, 3, 4]))
    assert not verdict(settings(forward_direct=False), multi_ack)
    assert verdict(settings(forward_direct=False), raw_packet(10, bytes([0x22, 1, 2])))
    assert not verdict(settings(forward_unknown=False), raw_packet(10, bytes([0x22, 1, 2])))


def test_unparseable_raw_is_withheld_when_a_switch_is_set():
    assert g.filter_packet({"raw": "zz"}, settings(forward_public=False), None) is None
    assert g.filter_packet({"raw": "zz"}, parse_settings(None), None) == {"raw": "zz"}


# --------------------------------------------------------------------
# Stripping (test_mqtt_gdpr_strip.cpp)
# --------------------------------------------------------------------
SOME_PAYLOAD = bytes((i * 7) & 0xFF for i in range(40))


def _hash(raw):
    return _parsed(raw).get_packet_hash_hex()


def test_flood_path_is_cut_from_raw_and_len_but_not_the_hash():
    raw = raw_packet(5, SOME_PAYLOAD, path_len=3)
    assert len(raw) == 2 + 3 + 40
    out = g.filter_packet(record(raw), withholding("extra.forward_path"), None)
    stripped = bytes.fromhex(out["raw"])
    assert stripped == raw_packet(5, SOME_PAYLOAD, path_len=0)
    assert out["len"] == "42"
    assert _hash(stripped) == _hash(raw)
    assert out["hash"] == "AABBCCDD"
    assert out["SNR"] == "-7.5"


def test_direct_path_with_transport_codes_and_two_byte_hashes():
    raw = raw_packet(2, SOME_PAYLOAD, route=TRANSPORT_DIRECT, path_len=0x42)
    assert len(raw) == 1 + 4 + 1 + 4 + 40
    out = g.filter_packet(record(raw), withholding("extra.forward_path"), None)
    stripped = bytes.fromhex(out["raw"])
    assert len(stripped) == 1 + 4 + 1 + 40 and out["len"] == "46"
    assert stripped[5] == 0
    assert stripped[:5] == raw[:5]
    assert _hash(stripped) == _hash(raw)


def test_no_path_is_a_no_op_and_case_is_kept():
    raw = raw_packet(4, SOME_PAYLOAD)
    rec = record(raw)
    rec["raw"] = rec["raw"].upper()
    out = g.filter_packet(rec, withholding("extra.forward_path"), None)
    assert out["raw"] == rec["raw"] and out["len"] == str(len(raw))


def test_signal_strip_omits_snr_rssi_and_score():
    raw = raw_packet(5, SOME_PAYLOAD, path_len=1)
    out = g.filter_packet(record(raw), withholding("extra.forward_signal"), None)
    assert not {"SNR", "RSSI", "score"} & set(out)
    assert out["raw"] == raw.hex() and out["hash"] == "AABBCCDD"


def test_hashed_origin_is_the_key_prefix():
    key = bytes(0xF4 - i for i in range(32)).hex().upper()
    assert g.hashed_origin(key) == "F4F3F2F1F0EF"
    assert key.startswith(g.hashed_origin(key))
    assert g.hashed_origin("") == ""


# --------------------------------------------------------------------
# The decoded advert topic of custom ``format: mqtt`` brokers
# --------------------------------------------------------------------
def test_advert_records_follow_the_advert_verdicts():
    chat = {"contact_type": "Chat Node", "latitude": 57.7, "longitude": 14.1, "rssi": -90}
    repeater = {**chat, "contact_type": "Repeater"}
    s = settings(forward_positions=False)
    assert g.filter_advert_record(chat, s) is None
    assert g.filter_advert_record({**chat, "latitude": None, "longitude": None}, s)
    assert g.filter_advert_record(repeater, s) == repeater
    s = parse_settings({"extra": {"forward_companion_adverts": False, "forward_signal": False}})
    assert g.filter_advert_record({**chat, "latitude": None}, s) is None
    assert "rssi" not in g.filter_advert_record(repeater, s)
    assert g.filter_advert_record(chat, parse_settings(None)) is chat


# --------------------------------------------------------------------
# Through the pusher
# --------------------------------------------------------------------
class _FakeIdentity:
    def __init__(self, identity):
        self._identity = identity

    def get_public_key(self):
        return self._identity.get_public_key()

    def sign(self, message):
        return self._identity.sign(message)


def _pusher(gdpr=None, fmt="letsmesh"):
    broker = {
        "name": "b",
        "enabled": True,
        "host": "broker.example",
        "port": 1883,
        "transport": "tcp",
        "format": fmt,
        "audience": "broker.example",
        "use_jwt_auth": False,
        "tls": {"enabled": False, "insecure": False},
    }
    mqtt_brokers = {"iata_code": "LAX", "status_interval": 0, "brokers": [broker]}
    if gdpr is not None:
        mqtt_brokers["gdpr"] = gdpr
    config = {
        "repeater": {"node_name": "Kitchen node"},
        "radio": {"frequency": 869618000, "bandwidth": 62500, "spreading_factor": 8},
        "mqtt_brokers": mqtt_brokers,
    }
    identity = LocalIdentity(seed=bytes([0x5A]) * 32)
    pusher = MeshCoreToMqttPusher(local_identity=_FakeIdentity(identity), config=config)
    conn = pusher.connections[0]
    captured = []
    conn._running = True
    conn.is_connected = lambda: True
    conn.neighbors_enabled = True

    def publish(topic, payload, retain=False, qos=0):
        captured.append((topic, json.loads(payload)))
        return MagicMock(rc=0)

    conn.publish = publish
    return pusher, captured


def test_pusher_without_gdpr_publishes_as_before():
    pusher, captured = _pusher()
    pusher.publish_packet(record(raw_packet(2, SOME_PAYLOAD, path_len=2)))
    pusher.publish_status()
    (_, packet), (_, status) = captured
    assert packet["origin"] == "test-node" and packet["SNR"] == "-7.5"
    assert packet["len"] == "44"
    assert "gdpr" not in status and status["origin"] == "Kitchen node"


def test_pusher_withholds_strips_and_reports():
    pusher, captured = _pusher(
        {"forward_direct": False, "extra": {"hash_names": True, "forward_path": False}}
    )
    pusher.publish_packet(record(raw_packet(2, SOME_PAYLOAD)))
    assert captured == []
    pusher.publish_packet(record(raw_packet(5, SOME_PAYLOAD, path_len=2)))
    pusher.publish_status()
    pusher.publish_neighbors({"origin": "Kitchen node", "neighbors": []})
    (_, packet), (_, status), (_, neighbors) = captured
    prefix = pusher.public_key[:12]
    assert packet["origin"] == status["origin"] == neighbors["origin"] == prefix
    assert packet["len"] == "42"
    assert status["gdpr"]["forward_direct"] == "off"
    assert status["gdpr"]["extra.hash_names"] == "on"
    assert status["gdpr"]["gdpr"] == "partial" and status["gdpr"]["extra"] == "partial"


def test_pusher_filters_the_advert_topic_of_custom_brokers():
    pusher, captured = _pusher({"forward_positions": False}, fmt="mqtt")
    pusher.publish_mqtt({"contact_type": "Chat Node", "latitude": 1.0}, "advert")
    pusher.publish_mqtt({"contact_type": "Repeater", "latitude": 1.0}, "advert")
    assert [p["contact_type"] for _, p in captured] == ["Repeater"]


def _jwt_claims(conn):
    import base64

    conn._tls_verified = True
    body = conn._generate_jwt().split(".")[1]
    return json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))


@pytest.mark.parametrize("withhold", [False, True])
def test_broker_email_off_drops_only_the_email_claim(withhold):
    pusher, _ = _pusher({"broker_email": not withhold})
    conn: _BrokerConnection = pusher.connections[0]
    conn.tls = {"enabled": True}
    conn.email, conn.owner = "me@example.org", "AB" * 32
    claims = _jwt_claims(conn)
    assert claims["owner"] == "AB" * 32
    assert ("email" in claims) is not withhold
    if not withhold:
        assert claims["email"] == "me@example.org"
