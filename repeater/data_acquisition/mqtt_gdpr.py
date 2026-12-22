"""Personal-data switches for what the node forwards to MQTT (``mqtt_brokers.gdpr``).

An observer forwards every packet it hears. Much of that is personal data: who
talks to whom, readable channel messages, a companion's position, the relay path
and signal values. These switches let the owner withhold each kind on its own.

Every switch defaults to forwarding, so a config without a ``gdpr`` section
publishes exactly what it did before. Only MQTT is affected; the radio hears,
relays and answers as before.

A kind that lives in the payload (message text, an advert's position) is dropped
whole, never edited: editing would break the advert signature and give the packet
a hash no other observer reports. Only data outside the hash is stripped in place:
the relay path, the signal values and the observer's own name (``origin``).

The switch names and verdicts are the same as the MeshCore Observer GDPR edition
(``set gdpr.<name>``), so a mixed fleet behaves the same way.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
from dataclasses import dataclass, field

logger = logging.getLogger("MQTTGdpr")

# Standard group, set by ``enable``. A ``forward_*`` switch and ``broker_email``
# withhold when false.
STANDARD = (
    "forward_public",
    "forward_hash_channels",
    "forward_private_channels",
    "forward_positions",
    "forward_direct",
    "forward_unknown",
    "broker_email",
)
# Extra group, set by ``extra.enable``. ``hash_names`` withholds when true.
EXTRA = (
    "forward_wardriving",
    "hash_names",
    "forward_path",
    "forward_signal",
    "forward_companion_adverts",
    "forward_telemetry",
    "forward_trace",
    "forward_discovery",
)
_WITHHOLD_WHEN_TRUE = {"hash_names"}

MAX_CHANNELS = 8
_CHANNEL_NAME_MAX = 23  # including the leading '#'

# Payload types (openhop_core.protocol.utils.PAYLOAD_TYPES) and advert kinds.
REQ, RESPONSE, TXT_MSG, ACK, ADVERT, GRP_TXT, GRP_DATA = 0, 1, 2, 3, 4, 5, 6
ANON_REQ, PATH, TRACE, MULTIPART, CONTROL = 7, 8, 9, 10, 11
ADV_CHAT, ADV_SENSOR = 1, 4
_ADV_HAS_LOCATION = 0x10
_PUB_KEY_SIZE, _TIMESTAMP_SIZE, _SIGNATURE_SIZE = 32, 4, 64
_MAC_SIZE, _BLOCK_SIZE = 2, 16

# Channel classes of a GRP_TXT / GRP_DATA packet.
NONE, PUBLIC, WARDRIVING, HASHTAG, PRIVATE = "none", "public", "wardriving", "hashtag", "private"


def hashtag_key(name: str) -> bytes:
    """The 16-byte key of a hashtag channel: sha256("#name")[0:16]."""
    return hashlib.sha256(name.encode("utf-8")).digest()[:16]


# Public's key is published (base64 izOH6cXN6mrJ5e26oRXNcg==); #wardriving is derived.
PUBLIC_KEY = bytes.fromhex("8b3387e9c5cdea6ac9e5edbaa115cd72")
WARDRIVING_KEY = hashtag_key("#wardriving")


def channel_hash(key: bytes) -> int:
    """The packet's 1-byte channel hash: the first byte of sha256(key)."""
    return hashlib.sha256(key).digest()[0]


def channel_matches(key: bytes, payload: bytes) -> bool:
    """True when ``[channel hash][MAC][ciphertext]`` carries this key's hash and MAC.

    The MAC is HMAC-SHA256 under the key zero-padded to 32 bytes, truncated to 2
    bytes, as MeshCore checks it on receive. The ciphertext must be whole blocks.
    """
    if len(payload) <= 1 + _MAC_SIZE or payload[0] != channel_hash(key):
        return False
    ciphertext = bytes(payload[1 + _MAC_SIZE :])
    if len(ciphertext) % _BLOCK_SIZE:
        return False
    secret = key.ljust(32, b"\x00")
    expected = hmac.new(secret, ciphertext, hashlib.sha256).digest()[:_MAC_SIZE]
    return hmac.compare_digest(bytes(payload[1 : 1 + _MAC_SIZE]), expected)


def classify_channel(payload: bytes, listed: tuple[bytes, ...] = ()) -> str:
    """Which key a channel packet verifies under. An unknown key counts as private."""
    if channel_matches(PUBLIC_KEY, payload):
        return PUBLIC
    # Before the listed names, so #wardriving follows its own switch even if listed.
    if channel_matches(WARDRIVING_KEY, payload):
        return WARDRIVING
    if any(channel_matches(key, payload) for key in listed):
        return HASHTAG
    return PRIVATE


def parse_channels(value) -> tuple[str, ...]:
    """``channels`` as a list (or comma-separated string) of hashtag names.

    The '#' may be left out; each name is at most 23 characters including it; a
    repeated name is kept once; at most 8 names. Raises ValueError otherwise.
    """
    if value is None:
        return ()
    if isinstance(value, str):
        value = [] if value.strip() in ("", "none") else value.split(",")
    if not isinstance(value, (list, tuple)):
        raise TypeError("gdpr.channels must be a list of names")
    names = []
    for entry in value:
        if not isinstance(entry, str):
            raise TypeError(f"gdpr.channels: not a name: {entry!r}")
        name = entry.strip()
        if not name.startswith("#"):
            name = "#" + name
        body = name[1:]
        if (
            len(name) < 2
            or len(name) > _CHANNEL_NAME_MAX
            or any(c <= " " or c > "~" or c in ",#" for c in body)
        ):
            raise ValueError(f"gdpr.channels: invalid name {entry!r}")
        if name not in names:
            names.append(name)
    if len(names) > MAX_CHANNELS:
        raise ValueError(f"gdpr.channels holds at most {MAX_CHANNELS} names")
    return tuple(names)


@dataclass(frozen=True)
class GdprSettings:
    """The switches in force. ``withheld`` holds the names of withholding switches,
    extra ones as ``extra.<name>``, as the status message reports them."""

    withheld: frozenset = frozenset()
    channels: tuple[str, ...] = ()
    listed_keys: tuple[bytes, ...] = field(default=(), compare=False)

    def withholds(self, name: str) -> bool:
        return name in self.withheld

    @property
    def active(self) -> bool:
        return bool(self.withheld)


ALL_SWITCHES = STANDARD + tuple(f"extra.{name}" for name in EXTRA)
WITHHOLD_ALL = GdprSettings(withheld=frozenset(ALL_SWITCHES))


def _switch_value(value, where: str) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.strip().lower() in ("on", "off", "true", "false"):
        return value.strip().lower() in ("on", "true")
    raise ValueError(f"{where} must be true/false or on/off, not {value!r}")


def _group(section: dict, names: tuple, prefix: str, where: str, others=()) -> set:
    unknown = set(section) - set(names) - {"enable", *others}
    if unknown:
        raise ValueError(f"unknown {where} setting(s): {', '.join(sorted(unknown))}")
    # ``enable`` sets defaults for the group; any switch can then be set on its own.
    enabled = _switch_value(section.get("enable", False), f"{where}.enable")
    withheld = set()
    for name in names:
        if name in section:
            on = _switch_value(section[name], f"{where}.{name}")
            withhold = on if name in _WITHHOLD_WHEN_TRUE else not on
        else:
            withhold = enabled
        if withhold:
            withheld.add(prefix + name)
    return withheld


def parse_settings(section) -> GdprSettings:
    """Settings from the ``mqtt_brokers.gdpr`` section.

    No section forwards everything. A section that cannot be read withholds
    everything, as the firmware does when its saved settings cannot be read: an
    owner who asked for privacy must not get the opposite by a typo.
    """
    if section is None:
        return GdprSettings()
    try:
        if not isinstance(section, dict):
            raise TypeError("gdpr must be a mapping")
        extra = section.get("extra") or {}
        if not isinstance(extra, dict):
            raise TypeError("gdpr.extra must be a mapping")
        withheld = _group(section, STANDARD, "", "gdpr", others=("channels", "extra"))
        withheld |= _group(extra, EXTRA, "extra.", "gdpr.extra")
        channels = parse_channels(section.get("channels"))
    except (TypeError, ValueError) as exc:
        logger.error(f"Unreadable gdpr settings, withholding every kind from MQTT: {exc}")
        return WITHHOLD_ALL
    return GdprSettings(
        withheld=frozenset(withheld),
        channels=channels,
        listed_keys=tuple(hashtag_key(name) for name in channels),
    )


def group_state(settings: GdprSettings, extra: bool) -> str:
    """``on`` when the whole group withholds, ``off`` when none of it does."""
    names = [f"extra.{n}" for n in EXTRA] if extra else list(STANDARD)
    count = sum(1 for n in names if settings.withholds(n))
    if count == 0:
        return "off"
    return "on" if count == len(names) else "partial"


def status_object(settings: GdprSettings) -> dict | None:
    """The ``gdpr`` object of the status message, or None when nothing is withheld.

    Both group states, then every switch in its own sense: ``on`` for a
    ``forward_*`` switch means forwarded, ``on`` for ``hash_names`` means replaced.
    """
    if not settings.active:
        return None
    out = {"gdpr": group_state(settings, False), "extra": group_state(settings, True)}
    for name in ALL_SWITCHES:
        withheld = settings.withholds(name)
        on = withheld if name.split(".")[-1] in _WITHHOLD_WHEN_TRUE else not withheld
        out[name] = "on" if on else "off"
    return out


def hashed_origin(public_key_hex: str) -> str:
    """``extra.hash_names``: the first 6 bytes of the node key, 12 upper-case hex
    characters, the same digits that start ``origin_id``."""
    return public_key_hex[:12].upper() if len(public_key_hex) >= 12 else ""


# --------------------------------------------------------------------
# One packet
# --------------------------------------------------------------------
@dataclass
class PacketFacts:
    payload_type: int
    channel: str = NONE  # GRP_TXT and GRP_DATA only
    advert_type: int = 0
    advert_has_position: bool = False
    own_advert: bool = False  # signed by this node's key
    multipart_type: int = 0


@dataclass
class Decision:
    keep: bool
    strip_path: bool = False
    strip_signal: bool = False


def _channel_withheld(channel: str, s: GdprSettings) -> bool:
    if channel == PUBLIC:
        return s.withholds("forward_public")
    if channel == WARDRIVING:
        return s.withholds("extra.forward_wardriving")
    if channel == HASHTAG:
        return s.withholds("forward_hash_channels")
    return s.withholds("forward_private_channels")  # matched by no known key


def _payload_withheld(f: PacketFacts, s: GdprSettings) -> bool:
    t = f.payload_type
    if t in (GRP_TXT, GRP_DATA):
        return _channel_withheld(f.channel, s)
    if t == ADVERT:
        # The node's own advert always goes out.
        if f.own_advert:
            return False
        if f.advert_type == ADV_CHAT and s.withholds("extra.forward_companion_adverts"):
            return True
        return (
            f.advert_has_position
            and s.withholds("forward_positions")
            and f.advert_type in (ADV_CHAT, ADV_SENSOR)
        )
    if t in (TXT_MSG, ANON_REQ, ACK, PATH):
        # PATH is the return leg of a direct exchange, often with its ACK inside.
        return s.withholds("forward_direct")
    if t in (REQ, RESPONSE):
        # Telemetry travels encrypted inside these and cannot be told apart.
        return s.withholds("extra.forward_telemetry")
    if t == TRACE:
        # A trace's path is one SNR per hop and path_len is part of its hash:
        # it cannot be stripped, only dropped.
        return any(
            s.withholds(n)
            for n in ("extra.forward_trace", "extra.forward_path", "extra.forward_signal")
        )
    if t == CONTROL:
        return s.withholds("extra.forward_discovery")
    if t == MULTIPART:
        # An acknowledgement in parts is still one.
        if f.multipart_type == ACK and s.withholds("forward_direct"):
            return True
        return s.withholds("forward_unknown")
    # RAW_CUSTOM and the reserved 12-14: no documented layout.
    return s.withholds("forward_unknown")


def decide(facts: PacketFacts, settings: GdprSettings) -> Decision:
    if not settings.active:
        return Decision(keep=True)
    if _payload_withheld(facts, settings):
        return Decision(keep=False)
    return Decision(
        keep=True,
        strip_path=settings.withholds("extra.forward_path"),
        strip_signal=settings.withholds("extra.forward_signal"),
    )


_CHANNEL_SWITCHES = (
    "forward_public",
    "forward_hash_channels",
    "forward_private_channels",
    "extra.forward_wardriving",
)


def _advert_signed(payload: bytes) -> bool:
    from openhop_core.protocol.identity import Identity

    sig_at = _PUB_KEY_SIZE + _TIMESTAMP_SIZE
    if len(payload) < sig_at + _SIGNATURE_SIZE:
        return False
    signature = bytes(payload[sig_at : sig_at + _SIGNATURE_SIZE])
    message = bytes(payload[:sig_at]) + bytes(payload[sig_at + _SIGNATURE_SIZE :])
    try:
        return Identity(bytes(payload[:_PUB_KEY_SIZE])).verify(message, signature)
    except (TypeError, ValueError):
        return False


def facts_for(packet, settings: GdprSettings, own_public_key: bytes | None) -> PacketFacts:
    """Facts of a parsed ``openhop_core`` Packet. The channel MAC checks run only
    when a channel switch is set."""
    payload = bytes(packet.payload[: packet.payload_len])
    facts = PacketFacts(payload_type=packet.get_payload_type())
    if facts.payload_type in (GRP_TXT, GRP_DATA):
        if any(settings.withholds(n) for n in _CHANNEL_SWITCHES):
            facts.channel = classify_channel(payload, settings.listed_keys)
    elif facts.payload_type == ADVERT:
        flags_at = _PUB_KEY_SIZE + _TIMESTAMP_SIZE + _SIGNATURE_SIZE
        if len(payload) > flags_at:
            facts.advert_type = payload[flags_at] & 0x0F
            facts.advert_has_position = bool(payload[flags_at] & _ADV_HAS_LOCATION)
        # The key is public: only a signed advert is this node's own.
        facts.own_advert = (
            own_public_key is not None
            and len(payload) >= _PUB_KEY_SIZE
            and payload[:_PUB_KEY_SIZE] == own_public_key
            and _advert_signed(payload)
        )
    elif facts.payload_type == MULTIPART and payload:
        facts.multipart_type = payload[0] & 0x0F
    return facts


def strip_path(packet) -> bytes:
    """The packet's wire bytes with no relay path (path_len 0).

    The hash does not cover the path, except a TRACE's, which decide() drops.
    """
    packet.path_len = 0
    packet.path = bytearray()
    return packet.write_to()


def filter_packet(
    payload: dict, settings: GdprSettings, own_public_key: bytes | None
) -> dict | None:
    """The packet message as it may be published, or None to withhold it.

    ``payload`` is a PacketRecord dict (``raw`` hex, ``len``, ``SNR``, ``RSSI``,
    ``score``). A packet whose raw bytes cannot be parsed is withheld: its kind
    cannot be judged.
    """
    if not settings.active:
        return payload
    from openhop_core.protocol.packet import Packet

    packet = Packet()
    try:
        packet.read_from(bytes.fromhex(str(payload.get("raw", ""))))
    except (ValueError, IndexError) as exc:
        logger.debug(f"Withheld a packet whose raw bytes do not parse: {exc}")
        return None
    decision = decide(facts_for(packet, settings, own_public_key), settings)
    if not decision.keep:
        return None
    out = dict(payload)
    if decision.strip_path:
        raw = strip_path(packet)
        original = str(payload["raw"])
        out["raw"] = raw.hex() if original == original.lower() else raw.hex().upper()
        out["len"] = str(len(raw))
    if decision.strip_signal:
        for key in ("SNR", "RSSI", "score"):
            out.pop(key, None)
    return out


def filter_advert_record(record: dict, settings: GdprSettings) -> dict | None:
    """The decoded ``advert`` record (custom ``format: mqtt`` brokers), or None.

    The same verdicts as for an ADVERT packet: a companion's or sensor's advert
    with a position under ``forward_positions``, any companion advert under
    ``extra.forward_companion_adverts``, and ``rssi``/``snr`` under
    ``extra.forward_signal``.
    """
    if not settings.active:
        return record
    kind = str(record.get("contact_type", "")).lower()
    advert_type = ADV_CHAT if "chat" in kind else ADV_SENSOR if "sensor" in kind else 0
    has_position = record.get("latitude") is not None or record.get("longitude") is not None
    facts = PacketFacts(
        payload_type=ADVERT, advert_type=advert_type, advert_has_position=has_position
    )
    decision = decide(facts, settings)
    if not decision.keep:
        return None
    if decision.strip_signal:
        record = {k: v for k, v in record.items() if k not in ("rssi", "snr")}
    return record
