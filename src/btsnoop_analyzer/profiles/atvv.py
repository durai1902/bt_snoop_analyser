"""Heuristic recognition of Google "ATV Voice over BLE" (ATVV) traffic.

Everything reported here is inferred from message patterns and must be labelled
as such. This module runs in the single indexing pass and only records which
packets belong to each session (no payload copies); profiles/atvv_frames.py
rebuilds and checks the frames, and profiles/atvv_audio.py decodes them, on demand.
"""
from array import array
from dataclasses import dataclass, field

TX = {0x0A: "GET_CAPS", 0x0C: "MIC_OPEN", 0x0D: "MIC_CLOSE"}
CONTROL = {0x00: "AUDIO_STOP", 0x04: "AUDIO_START", 0x08: "START_SEARCH", 0x0A: "AUDIO_SYNC",
           0x0B: "CAPS_RESPONSE", 0x0C: "MIC_OPEN_ERROR"}
SAMPLE_RATES = {0x0001: 8000, 0x0002: 16000}  # ADPCM codec -> Hz
DEFAULT_RATE = 8000


def codec_names(mask: int) -> str:
    names = [f"ADPCM {rate // 1000} kHz" for bit, rate in SAMPLE_RATES.items() if mask & bit]
    if unknown := mask & ~sum(SAMPLE_RATES):
        names.append(f"unknown 0x{unknown:04X}")
    return ", ".join(names) or "none"


def capability_fields(value: bytes) -> list[tuple[str, str, str]]:
    """(field, meaning, raw hex) rows of a GET_CAPS write or CAPS_RESPONSE notification.

    Multi-byte values are big endian. Only the v0.4 layout is decoded; after the
    version, other layouts are shown as raw bytes rather than guessed.
    """
    if not value or value[0] not in (0x0A, 0x0B):
        return []
    name = "GET_CAPS" if value[0] == 0x0A else "CAPS_RESPONSE"
    rows = [("message", name, value[:1].hex())]
    version = int.from_bytes(value[1:3], "big")
    rows.append(("version", f"{version >> 8}.{version & 0xFF}", value[1:3].hex(" ")))
    layout = [("supported codecs", codec_names)]
    if value[0] == 0x0B:
        layout += [("bytes per frame", str), ("bytes per characteristic", str)]
    position = 3
    if version == 0x0004:
        for field_name, text in layout:
            raw = value[position:position + 2]
            if len(raw) < 2:
                break
            rows.append((field_name, text(int.from_bytes(raw, "big")), raw.hex(" ")))
            position += 2
    if rest := value[position:]:
        rows.append(("not decoded", "-", rest.hex(" ")))
    return rows


@dataclass
class Session:
    start: int
    stop: int | None = None
    notifications: int = 0
    bytes: int = 0
    duration: float | None = None
    started_at: int = 0  # timestamp
    codec: int | None = None  # from the last MIC_OPEN; None if none was seen
    sample_rate: int | None = DEFAULT_RATE  # None for an unknown codec
    packets: array = field(default_factory=lambda: array("L"))  # audio notifications
    controls: array = field(default_factory=lambda: array("L"))  # control and TX messages
    syncs: list = field(default_factory=list)  # (packet, AUDIO_SYNC frame number)
    frame_size: int | None = None  # CAPS_RESPONSE values in force at AUDIO_START
    chunk_size: int | None = None


@dataclass
class Voice:
    tx: int  # attribute handles
    control: int
    audio: int | None = None
    version: int = 0  # 0x0004 is v0.4, 0x0100 is v1.0
    frame_size: int | None = None
    chunk_size: int | None = None  # declared bytes per notification
    codec: int | None = None  # latest MIC_OPEN
    supported: int | None = None  # codec mask of the latest v0.4 CAPS_RESPONSE
    caps_packet: int | None = None
    # (MIC_OPEN packet, CAPS_RESPONSE packet, requested codec, advertised mask)
    codec_conflicts: list = field(default_factory=list)
    sessions: list = field(default_factory=list)
    messages: dict = field(default_factory=dict)  # packet -> text
    oddities: list = field(default_factory=list)  # (packet, what), see AtvvDetector

    @property
    def streaming(self):
        """The session in progress, or None."""
        if self.sessions and self.sessions[-1].stop is None:
            return self.sessions[-1]
        return None

    def capabilities(self, i, value):
        """Remember what a CAPS_RESPONSE advertises; only the v0.4 layout is understood."""
        v04 = len(value) >= 5 and value[1:3] == b"\x00\x04"
        self.supported = int.from_bytes(value[3:5], "big") if v04 else None
        self.caps_packet = i
        if v04 and len(value) >= 9:
            self.frame_size = int.from_bytes(value[5:7], "big")
            self.chunk_size = int.from_bytes(value[7:9], "big")

    @property
    def version_text(self) -> str:
        return f"{self.version >> 8}.{self.version & 0xFF}"


class AtvvDetector:
    def __init__(self):
        self.voices: dict[int, Voice] = {}  # connection number
        self._candidate: dict[int, tuple] = {}  # connection -> (tx handle, packet)

    def write(self, i, number, handle, value):
        """A write from the local client to the peer server."""
        voice = self.voices.get(number)
        if voice is None:
            if len(value) in (5, 6) and value[0] == 0x0A:  # v0.4, v1.0
                self._candidate[number] = (handle, i)
        elif handle == voice.tx and value and value[0] in TX:
            voice.messages[i] = TX[value[0]]
            if voice.streaming:
                voice.streaming.controls.append(i)
            elif value[0] == 0x0D:
                voice.oddities.append((i, "MIC_CLOSE"))
            if value[0] == 0x0C and len(value) >= 3:
                voice.codec = int.from_bytes(value[1:3], "big")
                if voice.supported is not None and voice.codec & ~voice.supported:
                    voice.codec_conflicts.append(
                        (i, voice.caps_packet, voice.codec, voice.supported))

    def notification(self, i, number, handle, value, timestamp):
        voice = self.voices.get(number)
        if voice is None:
            if number in self._candidate and len(value) == 9 and value[0] == 0x0B:
                tx, request = self._candidate[number]
                voice = self.voices[number] = Voice(tx, handle)
                voice.version = int.from_bytes(value[1:3], "big")
                voice.frame_size = int.from_bytes(value[5:7], "big")
                voice.chunk_size = int.from_bytes(value[7:9], "big")
                voice.messages[request] = TX[0x0A]
                voice.messages[i] = CONTROL[0x0B]
                voice.capabilities(i, value)
            return
        session = voice.streaming
        if handle == voice.control and value:
            text = CONTROL.get(value[0], f"control 0x{value[0]:02X}")
            if value[0] == 0x0B:
                voice.capabilities(i, value)
            if value[0] == 0x04:  # a start without a stop begins a new session too
                if session:
                    voice.oddities.append((i, "AUDIO_START while streaming"))
                rate = DEFAULT_RATE if voice.codec is None else SAMPLE_RATES.get(voice.codec)
                session = Session(i, started_at=timestamp, codec=voice.codec, sample_rate=rate,
                                  frame_size=voice.frame_size, chunk_size=voice.chunk_size)
                voice.sessions.append(session)
            elif value[0] == 0x0A and len(value) >= 3:
                number = int.from_bytes(value[1:3], "big")
                text += f", frame 0x{number:04X}"
                if session:
                    session.syncs.append((i, number))
            voice.messages[i] = text
            if session:
                session.controls.append(i)
            if value[0] == 0x00:
                if session:
                    session.stop = i
                    session.duration = (timestamp - session.started_at) / 1e6
                else:
                    voice.oddities.append((i, "AUDIO_STOP"))
        elif session:
            # the last piece of a frame may be tiny, so size only matters for discovery
            if voice.audio is None and len(value) > 8:
                voice.audio = handle
            if handle == voice.audio:
                session.notifications += 1
                session.bytes += len(value)
                session.packets.append(i)
        elif handle == voice.audio:
            voice.oddities.append((i, "audio outside a session"))

    def role(self, number, handle) -> str:
        voice = self.voices.get(number)
        if voice:
            for name, h in (("TX", voice.tx), ("Control", voice.control), ("Audio", voice.audio)):
                if h == handle:
                    return f"ATVV {name} (inferred)"
        return ""
