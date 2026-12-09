"""Rule-based troubleshooting.

Every finding states what kind of evidence it rests on:
  Protocol error    the captured traffic breaks a specification rule
  Reported failure  a device or controller itself reported a failure status
  Heuristic         an observation that may or may not indicate a problem
Findings describe what was seen; they do not claim a root cause.
"""
from collections import defaultdict
from dataclasses import dataclass, field

from ..decoders import att, hci, l2cap, smp
from ..decoders.hci_names import LE_SUBEVENTS, error_name, event_name, opcode_name
from ..profiles import atvv, atvv_frames
from .identity import NOT_TRACKED
from . import session

ERROR, WARNING, INFO = "Error", "Warning", "Info"
PROTOCOL_ERROR, FAILURE, HEURISTIC = "Protocol error", "Reported failure", "Heuristic"
CATEGORIES = {"Connection": "Connection Issues", "Pairing": "Pairing Issues",
              "GATT": "GATT Issues", "Protocol": "Protocol Errors", "Timing": "Timing Anomalies", "Voice": "Voice Issues",
              "Devices": "Device Findings"}

ATT_TIMEOUT = 30.0  # Core Vol 3 Part F 3.3.3
SMP_TIMEOUT = 30.0
SLOW_ATT = 1.0
SLOW_COMMAND = 1.0
RECONNECT_WINDOW, RECONNECT_COUNT = 60.0, 3
SHORT_CONNECTION = 2.0
REPEAT_WINDOW, REPEAT_COUNT = 2.0, 5
NORMAL_DISCONNECT = (0x13, 0x16)
DISCOVERY_REQUESTS = (0x04, 0x06, 0x08, 0x10)
MAX_RELATED = 1000


@dataclass
class Issue:
    category: str
    severity: str
    kind: str
    title: str
    packet: int  # index of the first packet concerned
    description: str
    evidence: list
    steps: list
    handle: int | None = None
    connection: int | None = None
    related: list = field(default_factory=list)


class Detector:
    def __init__(self, capture):
        self.capture = capture
        self.a = capture.analysis
        self.issues: list[Issue] = []

    def add(self, category, severity, kind, title, packets, description, evidence, steps,
            connection=None):
        packets = sorted(set(packets))
        handle = None
        if connection is not None:
            handle = self.a.tracker.connections[connection].handle
        self.issues.append(Issue(category, severity, kind, title, packets[0], description,
                                 evidence, steps, handle, connection, packets[:MAX_RELATED]))

    def at(self, i):
        return f"packet {i + 1} at {self.capture.relative(i):.3f} s"

    def connection_of(self, i):
        number = self.a.connection[i]
        return number if number >= 0 else None

    def run(self):
        if len(self.capture):
            for rule in (self.connections, self.commands, self.pairing, self.transactions,
                         self.att_errors, self.repeats, self.voice_codecs, self.voice_frames, self.identity, self.malformed, self.unknown, self.drops,
                         self.clock):
                rule()
        order = {ERROR: 0, WARNING: 1, INFO: 2}
        self.issues.sort(key=lambda x: (order[x.severity], x.packet))
        return self.issues

    # -- connections -------------------------------------------------------
    def connections(self):
        tracker = self.a.tracker
        for event in tracker.failed:
            self.add("Connection", ERROR, FAILURE, "Connection attempt failed", [event.packet],
                     event.text, [self.at(event.packet)],
                     ["Check that the peer is powered, in range and connectable",
                      "Compare the connection parameters and address type with the advertisement"])
        by_peer = defaultdict(list)
        for c in tracker.connections:
            if c.start is not None and c.peer:
                by_peer[c.peer].append(c)
            if c.end is None:
                continue
            if c.reason_code not in NORMAL_DISCONNECT:
                self.add("Connection", WARNING, FAILURE, "Unexpected disconnection", [c.end],
                         f"The link to {c.peer or 'the peer'} ended with {c.reason}.",
                         [self.at(c.end), f"reason {c.reason}"],
                         ["Check range, interference and the supervision timeout",
                          "Capture the peer side or an air trace for the same moment"],
                         c.number)
            if c.start is not None:
                lasted = self.capture.relative(c.end) - self.capture.relative(c.start)
                if lasted < SHORT_CONNECTION:
                    self.add("Connection", WARNING, HEURISTIC, "Very short connection",
                             [c.start, c.end], f"The link lasted {lasted:.3f} s.",
                             [f"connected {self.at(c.start)}", f"ended {self.at(c.end)}, {c.reason}"],
                             ["Look for security or GATT failures just before the disconnection"],
                             c.number)
        for peer, links in by_peer.items():
            times = [self.capture.relative(c.start) for c in links]
            for n in range(len(links) - RECONNECT_COUNT + 1):
                if times[n + RECONNECT_COUNT - 1] - times[n] <= RECONNECT_WINDOW:
                    self.add("Connection", WARNING, HEURISTIC, "Repeated reconnections",
                             [c.start for c in links],
                             f"{len(links)} connections to {peer}; at least {RECONNECT_COUNT} "
                             f"within {RECONNECT_WINDOW:.0f} s.",
                             [f"connected {self.at(c.start)}" for c in links[:20]],
                             ["Check each disconnection reason", "Check bonding information on "
                              "both sides"], links[0].number)
                    break

    # -- device identity ---------------------------------------------------
    def identity(self):
        """A device that reports different identity values at different times."""
        for device in self.a.tracker.devices.values():
            evidence, packets = [], []
            for group, facts in device.identity.groups():
                if group in NOT_TRACKED:
                    continue
                for fact in facts:
                    values = device.identity.history(fact.name, group)
                    if len(values) > 1:
                        shown = [("(value not shown)" if fact.name == "serial number" else v.value)
                                 + f" ({self.at(v.packet)})" for v in values]
                        evidence.append(f"{fact.name}: " + " -> ".join(shown))
                        packets += [v.packet for v in values]
            if evidence:
                self.add("Devices", INFO, HEURISTIC, "Device identity changed", packets,
                         f"{device.address} reported different identity values on different "
                         "occasions. Older values are kept next to the newest.", evidence,
                         ["Check whether the device was updated or replaced between the "
                          "connections", "Compare the addresses: another unit may use the same "
                          "address"])

    def commands(self):
        capture, pending = self.capture, {}
        wanted = sorted([*capture.by_type.get(hci.COMMAND, ()),
                         *capture.by_code.get((hci.EVENT, 0x0E), ()),
                         *capture.by_code.get((hci.EVENT, 0x0F), ()),
                         *capture.by_code.get((hci.EVENT, 0x10), ())])
        for i in wanted:
            body = capture.body(i)
            if capture.types[i] == hci.COMMAND:
                if len(body) >= 2:
                    pending.setdefault(int.from_bytes(body[:2], "little"), []).append(i)
                continue
            code = body[0]
            if code == 0x10:
                self.add("Protocol", ERROR, FAILURE, "Controller hardware error", [i],
                         "The controller reported a Hardware Error event.", [self.at(i)],
                         ["Check controller firmware logs and reset behaviour"])
                continue
            if len(body) < (5 if code == 0x0E else 6):
                continue
            start = 3 if code == 0x0E else 4
            opcode = int.from_bytes(body[start:start + 2], "little")
            if code == 0x0E:
                status = body[5] if len(body) > 5 and opcode >> 10 != 0x3F else 0
            else:
                status = body[2]
            queue = pending.get(opcode)
            command = queue.pop(0) if queue else None
            if status:
                self.add("Protocol", WARNING, FAILURE,
                         f"HCI command failed: {opcode_name(opcode)}",
                         [i] if command is None else [command, i],
                         f"The controller answered with {error_name(status)} (0x{status:02X}).",
                         [self.at(i)], ["Check the command parameters and the controller state"],
                         self.connection_of(command) if command is not None else None)
            if command is not None:
                delay = capture.relative(i) - capture.relative(command)
                if delay > SLOW_COMMAND:
                    self.add("Timing", WARNING, HEURISTIC, "Slow HCI command response",
                             [command, i], f"{opcode_name(opcode)} took {delay:.3f} s.",
                             [self.at(command), self.at(i)], ["Check controller load"])
        for opcode, queue in pending.items():
            for i in queue:
                if opcode and capture.duration - capture.relative(i) > SLOW_COMMAND:
                    self.add("Protocol", WARNING, HEURISTIC,
                             f"HCI command without response: {opcode_name(opcode)}", [i],
                             "No Command Complete or Command Status was captured.", [self.at(i)],
                             ["Check for a controller hang or an incomplete log"])

    # -- security ----------------------------------------------------------
    def pairing(self):
        failures = [(e.packet, e.text) for e in self.a.tracker.events
                    if (e.category == "Encryption" and e.text.startswith("Encryption failed"))
                    or (e.category == "Authentication" and e.text.startswith("Authentication: ")
                        and not e.text.endswith("Success"))]
        for i, text in failures:
            self.add("Pairing", ERROR, FAILURE, "Authentication or encryption failure", [i],
                     text, [self.at(i)],
                     ["Remove the bond on both devices and pair again",
                      "Check that both sides still hold the same key"], self.connection_of(i))
        sequences = defaultdict(list)
        for i, number, _ in self.a.smp_events:
            sequences[number].append(i)
        for number, packets in sequences.items():
            opcodes = {self.a.opcode[i] for i in packets}
            failed = [i for i in packets if self.a.opcode[i] == 0x05]
            for i in failed:
                pdu = self.a.payload(i)
                reason = smp.REASONS.get(pdu[1] if len(pdu) > 1 else 0, "Reserved")
                self.add("Pairing", ERROR, FAILURE, f"Pairing failed: {reason}", packets,
                         f"A Pairing Failed message was sent in packet {i + 1}.",
                         [self.at(i), f"reason {reason}"],
                         ["Compare IO capabilities and authentication requirements",
                          "Check the user confirmation or passkey step"], number)
            connection = self.a.tracker.connections[number]
            quiet = self.capture.duration - self.capture.relative(packets[-1])
            if 0x01 in opcodes and not failed and not connection.encrypted and (
                    connection.end is not None or quiet > SMP_TIMEOUT):
                self.add("Pairing", WARNING, HEURISTIC, "Pairing did not reach encryption",
                         packets, "Pairing was requested but encryption was never reported on.",
                         [f"last SMP message {self.at(packets[-1])}"],
                         ["Check that the capture includes all HCI events",
                          "Check which side stopped responding"], number)

    # -- ATT / GATT --------------------------------------------------------
    def transactions(self):
        slow = defaultdict(list)
        for t in self.a.gatt.transactions:
            if t.response is None:
                self._unanswered(t)
            elif t.delay > SLOW_ATT:
                slow[t.connection].append(t)
        for number, found in slow.items():
            worst = max(found, key=lambda t: t.delay)
            evidence = [f"{att.opcode_name(t.opcode)} {self.at(t.request)}: {t.delay:.3f} s"
                        for t in found[:20]]
            note = ""
            connection = self.a.tracker.connections[number]
            timing = [x for x in connection.timing if x[0] < worst.request]
            if timing:
                _, interval, latency, _ = timing[-1]
                window = (latency + 1) * interval / 1000
                evidence.append(f"interval {interval:g} ms with peripheral latency {latency} "
                                f"allows {window:.3f} s between listening events")
                if window * 2 >= worst.delay:
                    note = " The delays are consistent with the negotiated peripheral latency."
            self.add("Timing", WARNING, HEURISTIC,
                     f"Slow ATT responses ({len(found)})",
                     [p for t in found for p in (t.request, t.response)],
                     f"{len(found)} responses took more than {SLOW_ATT:g} s, the slowest "
                     f"{worst.delay:.3f} s.{note}", evidence,
                     ["If latency matters, reduce peripheral latency for this connection",
                      "Check whether the peer is busy streaming or writing flash"], number)
        for earlier, later, number in self.a.gatt.overlaps:
            self.add("GATT", ERROR, PROTOCOL_ERROR, "Request sent while another was outstanding",
                     [earlier, later],
                     "ATT allows one outstanding request (or indication) at a time.",
                     [self.at(earlier), self.at(later)],
                     ["Serialise GATT operations in the sending stack",
                      "Check whether the response is missing from the log"], number)
        for i in self.a.gatt.orphans:
            number = self.connection_of(i)
            partial = number is not None and self.a.tracker.connections[number].start is None
            self.add("GATT", INFO if partial else WARNING, HEURISTIC,
                     "Response without a matching request", [i],
                     f"{att.opcode_name(self.a.opcode[i])} has no captured request."
                     + (" The capture began mid-connection." if partial else ""),
                     [self.at(i)], ["Start capturing before the connection is made"], number)
        self._mtu()

    def _unanswered(self, t):
        connection = self.a.tracker.connections[t.connection]
        end = (self.capture.relative(connection.end) if connection.end is not None
               else self.capture.duration)
        waited = end - self.capture.relative(t.request)
        indication = t.opcode == 0x1D
        what = "Indication not confirmed" if indication else (
            f"No response to {att.opcode_name(t.opcode)}")
        evidence = [self.at(t.request), f"{waited:.1f} s of the link observed afterwards"]
        if t.handle >= 0:
            evidence.append(f"attribute handle 0x{t.handle:04X}")
        steps = ["Check the receiving stack handles this message",
                 "Confirm that the log is not filtering or dropping packets"]
        if waited > ATT_TIMEOUT:
            self.add("GATT", ERROR, PROTOCOL_ERROR, what, [t.request],
                     f"No reply within the {ATT_TIMEOUT:.0f} s ATT transaction timeout. Either "
                     "the receiver did not send it or the log is missing it.", evidence, steps,
                     t.connection)
        else:
            self.add("GATT", INFO, HEURISTIC, what, [t.request],
                     "The link or the capture ended before the ATT timeout expired.", evidence,
                     steps, t.connection)

    def _mtu(self):
        requested = {}
        for t in self.a.gatt.transactions:
            if t.opcode == 0x02 and t.response is not None and not t.error:
                ask = int.from_bytes(self.a.payload(t.request)[1:3], "little")
                got = int.from_bytes(self.a.payload(t.response)[1:3], "little")
                if ask > 23 and got <= 23:
                    requested[t.connection] = (t, ask, got)
        for number, (t, ask, got) in requested.items():
            self.add("GATT", INFO, HEURISTIC, "MTU stayed at the minimum",
                     [t.request, t.response],
                     f"An MTU of {ask} was requested and {got} was answered.",
                     [self.at(t.request), self.at(t.response)],
                     ["If throughput matters, check the MTU supported by the responder"], number)

    def att_errors(self):
        found = defaultdict(list)
        for i in self.a.by_opcode.get((session.ATT, 0x01), ()):
            pdu = self.a.payload(i)
            if len(pdu) >= 5:
                found[self.a.connection[i], pdu[1], pdu[4]].append(i)
        for (number, request, code), packets in found.items():
            normal = code == 0x0A and request in DISCOVERY_REQUESTS
            self.add("GATT", INFO if normal else WARNING, FAILURE,
                     f"ATT error: {att.error_name(code)} ({len(packets)})", packets,
                     f"{att.opcode_name(request)} was refused."
                     + (" This is the usual answer when a search finds nothing." if normal else ""),
                     [f"{self.at(i)}, handle 0x{att.handle_of(self.a.payload(i)):04X}"
                      for i in packets[:20]],
                     ["Check the handle, permissions and the required security level"],
                     number if number >= 0 else None)

    def repeats(self):
        seen = defaultdict(list)
        for opcode in (0x0A, 0x12):
            for i in self.a.by_opcode.get((session.ATT, opcode), ()):
                seen[self.a.connection[i], self.a.payload(i)].append(i)
        for (number, pdu), packets in seen.items():
            for n in range(len(packets) - REPEAT_COUNT + 1):
                last = packets[n + REPEAT_COUNT - 1]
                if self.capture.relative(last) - self.capture.relative(packets[n]) <= REPEAT_WINDOW:
                    self.add("GATT", WARNING, HEURISTIC, "Same operation repeated rapidly",
                             packets, f"{att.opcode_name(pdu[0])} with identical content was sent "
                             f"{len(packets)} times, {REPEAT_COUNT} of them within "
                             f"{REPEAT_WINDOW:g} s.", [self.at(i) for i in packets[:20]],
                             ["Check for a retry loop in the application"], number)
                    break

    # -- voice -------------------------------------------------------------
    def voice_codecs(self):
        for number, voice in self.a.voice.voices.items():
            groups = defaultdict(list)
            for mic_open, caps, codec, supported in voice.codec_conflicts:
                groups[codec, supported].append((mic_open, caps))
            for (codec, supported), found in groups.items():
                asked, offered = atvv.codec_names(codec), atvv.codec_names(supported)
                basis = ("confirmed by discovery" if self.a.voice_confirmed(number)
                         else "inferred from message patterns")
                self.add("Voice", WARNING, HEURISTIC,
                         f"Voice sampling rate conflict ({len(found)})",
                         [p for pair in found for p in pair],
                         f"MIC_OPEN asked for {asked}, but CAPS_RESPONSE advertised only "
                         f"{offered}. The voice service is {basis}. Playback follows MIC_OPEN.",
                         [f"CAPS_RESPONSE {self.at(found[0][1])}: {offered}"]
                         + [f"MIC_OPEN {self.at(i)}: {asked}" for i, _ in found[:20]],
                         ["Check the codec list the remote reports in CAPS_RESPONSE",
                          "Check how the host chooses the codec for MIC_OPEN",
                          "Play a session: a wrong rate sounds twice too fast or too slow"],
                         number)

    def _voice_add(self, severity, kind, title, packets, description, evidence, number,
                   steps=("Compare with an air trace or a log from the remote",
                          "Repeat the capture to see whether it recurs")):
        basis = ("confirmed by discovery" if self.a.voice_confirmed(number)
                 else "not confirmed by discovery")
        self.add("Voice", severity, kind, title, packets,
                 f"{description} Inferred from ATVV message patterns (service {basis}).",
                 evidence[:20], list(steps), number)

    def voice_frames(self):
        for number, voice in sorted(self.a.voice.voices.items()):
            noted = False
            for n, s in enumerate(voice.sessions):
                report = atvv_frames.assemble(self.capture, voice, s)
                if report.error:
                    continue
                self._voice_session(number, n + 1, s, report)
                mtu = self.a.tracker.connections[number].mtu
                if not noted and mtu and report.chunk_size < mtu - 3 and s.packets:
                    noted = True
                    self._voice_add(
                        INFO, HEURISTIC, "Voice notifications smaller than the ATT MTU allows",
                        [s.packets[0]],
                        f"Notifications use bytes_per_char from CAPS_RESPONSE "
                        f"({report.chunk_size} bytes), although the ATT MTU of {mtu} allows "
                        f"{mtu - 3}. This is not an error.", [self.at(s.packets[0])], number,
                        ("No action needed unless throughput matters",))
            odd = defaultdict(list)
            for i, what in voice.oddities:
                odd[what].append(i)
            for what, packets in odd.items():
                title = ("Voice audio outside a session" if what == "audio outside a session"
                         else "Control message with no active stream" if what.startswith("MIC")
                         or what == "AUDIO_STOP" else None)
                if title:
                    self._voice_add(
                        WARNING, HEURISTIC, f"{title}: {what} ({len(packets)})", packets,
                        f"{what} was seen while no voice stream was active.",
                        [self.at(i) for i in packets], number)

    def _voice_session(self, number, ordinal, s, report):
        def add(severity, kind, name, found, description):
            """found: (packet or packets, evidence line) for each occurrence."""
            if not found:
                return
            packets = [p for where, _ in found
                       for p in (where if isinstance(where, list) else [where])]
            self._voice_add(severity, kind, f"{name} ({len(found)}), session {ordinal}",
                            packets, description,
                            [text for _, text in found], number)

        def frames(status):
            return report.with_status(status)

        truncated = frames(atvv_frames.TRUNCATED)
        if truncated:
            details = [self._truncation(report, f) for f in truncated[:20]]
            add(ERROR, PROTOCOL_ERROR, "Truncated voice frames",
                [(f.packets, details[k] if k < 20 else "") for k, f in enumerate(truncated)],
                f"{details[0]} BLE link-layer retransmission makes loss over the air unlikely, "
                "so the data was probably not queued by the remote, but the controller or the "
                "snoop log can also lose it.")
        add(ERROR, PROTOCOL_ERROR, "Missing voice frames",
            [(f.packets[0], f"{f.gap} frame(s) before 0x{f.seq:04X}, {self.at(f.packets[0])}")
             for f in report.frames if f.gap],
            f"{report.missing_frames} frame(s) in the sequence were not received by the host."
            + (f" AUDIO_SYNC confirms it: {report.sync_gaps[0][1]}." if report.sync_gaps else ""))
        add(ERROR, PROTOCOL_ERROR, "Voice data without frame header",
            [(f.packets, f"{len(f.packets)} piece(s), {f.received} bytes, "
                         f"{self.at(f.packets[0])}") for f in frames(atvv_frames.ORPHAN)],
            "Audio data arrived whose frame header was not received by the host.")
        add(ERROR, PROTOCOL_ERROR, "Oversized voice frame",
            [(f.packets, f"frame 0x{f.seq:04X}: {f.received} of {report.frame_size} bytes, "
                         f"{self.at(f.packets[0])}") for f in frames(atvv_frames.OVERSIZED)],
            "More data than the declared frame size arrived before the next header.")
        add(ERROR, PROTOCOL_ERROR, "Unexpected voice notification size",
            [(i, f"{length} bytes, {why}, {self.at(i)}") for i, length, why in report.odd_sizes],
            f"Notification sizes should follow a {report.frame_size}-byte frame sent in "
            f"pieces of {report.chunk_size}.")
        add(ERROR, PROTOCOL_ERROR, "Duplicate / out-of-order voice sequence",
            [(i, f"{text}, {self.at(i)}") for i, text in report.sequence_errors],
            "Frame sequence numbers did not increase.")
        add(ERROR, PROTOCOL_ERROR, "Invalid voice frame header",
            [(f.packets, f"frame 0x{f.seq:04X}: step index {f.step}, {self.at(f.packets[0])}")
             for f in frames(atvv_frames.BAD_HEADER)],
            "A frame header holds a step index above 88.")
        add(ERROR, PROTOCOL_ERROR, "AUDIO_SYNC does not match frame sequence",
            [(i, f"{text}, {self.at(i)}") for i, text in report.sync_mismatches],
            "AUDIO_SYNC should name the sequence number of the next frame header.")
        add(WARNING, HEURISTIC, "Voice payload inconsistent with next frame state",
            [(f.packets, f"frame 0x{f.seq:04X}, {self.at(f.packets[0])}")
             for f in report.inconsistent],
            "Decoding a complete frame did not end in the state of the next header; its bytes "
            "may be corrupted.")
        if report.unrecognised:
            add(WARNING, HEURISTIC, "ADPCM variant not recognised",
                [(s.start, f"best match {report.continuity:.0%}, {self.at(s.start)}")],
                "Neither known decoder variant follows the frame headers, so the payload was "
                "not checked and the session is not played.")
        for kind, name, text in (
                ("stall", "Voice stream stall", "behind"),
                ("backlog", "Voice backlog", "ahead of")):
            found = [e for e in report.episodes if e.kind == kind]
            add(WARNING, HEURISTIC, name,
                [(e.packet, f"peak {e.peak:.0f} ms from {self.at(e.packet)}") for e in found],
                f"Frames arrived {text} the nominal frame rate."
                + (f" Total session drift {report.drift_ms:+.0f} ms."
                   if report.drift_ms is not None else ""))
        if s.stop is None:
            add(WARNING, HEURISTIC, "Voice session without AUDIO_STOP",
                [(s.start, f"AUDIO_START {self.at(s.start)}")],
                "No AUDIO_STOP was received by the host for this session.")

    def _truncation(self, report, frame):
        following = next((f for f in report.frames[frame.index + 1:]
                          if f.status != atvv_frames.ORPHAN), None)
        last = frame.packets[-1]
        stop = following.packets[0] if following else None
        drops = self.capture.reader.drops
        end = stop if stop is not None else last
        dropped = drops[end] - (drops[frame.packets[0] - 1] if frame.packets[0] else 0)
        tail = report.frame_size - (report.pieces_per_frame - 1) * report.chunk_size
        what = (f"the last piece ({tail} bytes) was"
                if frame.problem_text.startswith("frame truncated: tail")
                else f"{frame.missing} bytes were")
        until = (f"before frame 0x{following.seq:04X} at packet {stop + 1}" if following
                 else "before the session ended")
        sequence = ("" if following is None else
                    " Sequence continues without a gap." if following.seq == (frame.seq + 1) & 0xFFFF
                    else " The sequence does not continue directly.")
        samples = frame.missing * 2
        lost = (f" ({samples * 1000 / report.sample_rate:g} ms at "
                f"{report.sample_rate / 1000:g} kHz)" if report.sample_rate else "")
        between = ("-" if stop is None else "none" if stop == last + 1
                   else f"{stop - last - 1} (packets {last + 2}-{stop})")
        return (f"Frame seq 0x{frame.seq:04X} (packets {frame.packets[0] + 1}-{last + 1}): "
                f"{frame.received} of {report.frame_size} bytes; {what} not received by the "
                f"host {until}.{sequence} Audio lost: {samples} samples{lost}. "
                f"Record drops in range: {dropped}. Packets between: {between}.")

    # -- container and structure -------------------------------------------
    def _structural_errors(self):
        a = self.a
        found = [(error.record - 1, error.message) for error in self.capture.reader.errors
                 if error.record <= len(self.capture)]
        found += a.malformed
        found += [(i, message) for i, messages in a.errors.items() for message in messages]
        for kind in (session.ATT, session.SMP, session.SIGNALING):
            for i in a.pdus.get(kind, ()):
                if kind == session.ATT and a.opcode[i] == 0x1B and a.attribute[i] >= 0:
                    continue  # well-formed notification; skip decoding the bulk of a log
                pdu = a.pdu(i)
                found += [(i, message) for message in l2cap.decode(pdu, 0)[1]]
        return found

    def malformed(self):
        groups = defaultdict(list)
        for i, message in self._structural_errors():
            groups[message.split(":")[0].split(" at ")[0]].append((i, message))
        for title, found in groups.items():
            self.add("Protocol", ERROR, PROTOCOL_ERROR,
                     f"Malformed data: {title} ({len(found)})", [i for i, _ in found],
                     "Lengths or structure are inconsistent.",
                     [f"{self.at(i)}: {message}" for i, message in found[:20]],
                     ["Inspect the bytes in the Packets tab",
                      "Check that the log was not truncated when it was copied"])

    def unknown(self):
        found = defaultdict(list)
        for (kind, code), packets in self.capture.by_code.items():
            if kind == hci.EVENT:
                name = event_name(code)
                if name.startswith("Unknown") and not (code > 0xFF and code & 0xFF in LE_SUBEVENTS):
                    found[name] += packets
            elif code >> 10 != 0x3F and opcode_name(code).startswith("Unknown"):
                found[opcode_name(code)] += packets
        for (kind, code), packets in self.a.by_opcode.items():
            names = {session.ATT: att.OPCODES, session.SMP: smp.CODES,
                     session.SIGNALING: l2cap.SIGNALS}[kind]
            if code not in names:
                label = {session.ATT: "ATT", session.SMP: "SMP", session.SIGNALING: "signaling"}
                found[f"Unknown {label[kind]} code 0x{code:02X}"] += packets
        for name, packets in found.items():
            self.add("Protocol", INFO, HEURISTIC, f"{name} ({len(packets)})", packets,
                     "This analyzer does not recognise the structure. It may be valid but newer "
                     "than the decoder, or vendor specific.", [self.at(min(packets))],
                     ["Check the code against the Bluetooth Core Specification"])

    def drops(self):
        drops = self.capture.reader.drops
        increases = [i for i in range(1, len(drops)) if drops[i] > drops[i - 1]]
        if len(drops) and drops[0]:
            increases.insert(0, 0)
        if increases:
            self.add("Protocol", WARNING, HEURISTIC, "The capture reports dropped packets",
                     increases, f"The cumulative drop counter reached {max(drops)}. Other "
                     "findings may result from missing packets.",
                     [self.at(i) for i in increases[:20]], ["Repeat the capture"])

    def clock(self):
        timeline = self.capture.timeline
        if timeline.invalid:
            self.add("Protocol", WARNING, HEURISTIC,
                     f"Records with invalid timestamps ({len(timeline.invalid)})",
                     timeline.invalid, "Their times are zero or impossible, as in a damaged or "
                     "unfinished file. Each is placed at the time of the record before it.",
                     [self.at(i) for i in timeline.invalid[:20]],
                     ["Collect the log again if the damaged part matters"])
        if timeline.jumps:
            self.add("Timing", INFO, HEURISTIC, f"Capture clock changed ({len(timeline.jumps)})",
                     [i for i, _ in timeline.jumps],
                     "The wall clock stepped, typically when a device sets its time after "
                     "booting. The step is left out of relative times and durations.",
                     [f"packet {i + 1}: {step / 1e6:+.1f} s" for i, step in timeline.jumps[:20]],
                     ["Use relative times to compare events across the step"])


def detect(capture) -> list[Issue]:
    return Detector(capture).run()


