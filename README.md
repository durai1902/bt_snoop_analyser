# BT Snoop Analyzer

A desktop analyzer for Bluetooth HCI snoop logs (BTSnoop format), organised as a
protocol tree with context panels, in the style of DVB Inspector.

## Install and run

Requires Python 3.12 or later.

    python3 -m venv .venv
    .venv/bin/pip install -r requirements.txt
    .venv/bin/python main.py [capture.bin]

On Debian or Ubuntu, Qt also needs `sudo apt install libxcb-cursor0`.

Without a window:

    .venv/bin/python main.py --check capture.bin    # summary and detected issues

## Getting a capture

On Android, enable *Developer options → Bluetooth HCI snoop log*, toggle Bluetooth off
and on, reproduce the problem, then collect the log from a bug report.

To get service and characteristic names, start logging **before** the devices pair:
remove the bond, start the log, then pair. Without GATT discovery in the log, attribute
handles cannot be mapped to UUIDs.

## The views

| Tab | Use |
|---|---|
| Tree | Capture, HCI, devices, connections, protocols, GATT, events, statistics and issues. Select a node for details; double-click a row to open the packet |
| BitRate View | Traffic over time. Wheel to zoom; tick *Select range* to list the packets of a period. Event markers below are clickable |
| Bar View | Distributions. Click a bar to list its packets |
| Grid View | Sortable statistical tables. Double-click a row to list its packets |
| Packets | Packet list, decoded fields and hex dump, with the display filter and search |

Shortcuts: `Ctrl+O` open, `Ctrl+E` export, `Ctrl+I` issues, `Ctrl+L` filter,
`Ctrl+F` search, `F3` / `Shift+F3` next and previous.

Filter syntax: [docs/FILTER_SYNTAX.md](docs/FILTER_SYNTAX.md), also under Help.

## Reconnections and timestamps

- A bonded device need not repeat service discovery. Names learned on an earlier
  encrypted connection are reused and marked "(carried over)", unless the devices pair
  again or the server indicates Service Changed.
- Relative times and durations ignore records with impossible timestamps, and skip wall
  clock steps (more than a day forward or a minute back). Both are listed as findings.

## Device identity

*Tree → Devices → address* shows who a device says it is. The child nodes appear only
when there is data: **PnP ID**, **Device Information**, **Controller Version**,
**Advertising** and **EIR Device ID**. Every value ends with a tag in square brackets:
where it came from, how sure the tool is, the attribute handle (GATT only) and the
1-based packet number, for example `[GATT 0x2A50 · confirmed · handle 0x000C · packet 633]`.

| Source | What it gives |
|---|---|
| PnP ID (GATT 0x2A50) | vendor ID source, vendor ID, product ID and product version, from Read, Read Blob, Read By Type and Read Multiple responses and from notifications |
| Device Information (GATT) | manufacturer name, model, serial, hardware, firmware and software revision, System ID (identifier and OUI) |
| Remote / Local Version | LMP or HCI version, company and subversion from the version events. The company is the **controller** maker and is never mixed with the PnP vendor ID |
| Advertising | appearance (with its category) and the company IDs in manufacturer data, from legacy and extended reports. The local name is the device name |
| EIR Device ID | the Device ID record of a BR/EDR Extended Inquiry Result |

The basis says how a value was recognised:

- **confirmed**: discovery in this capture shows the handle's UUID.
- **carried over**: the UUID comes from an earlier connection's attribute database.
- **inferred**: PnP ID only. The handle is unknown, and a Read Response from the peer is
  exactly 7 bytes with source byte 1 or 2. A handle known to be another characteristic is
  never inferred, nor is anything from a notification or a Read By Type response. Device
  Information strings are never inferred.
- no basis: the HCI event itself is authoritative (versions, advertising, EIR).

Inferred and carried-over values are shown in italics with an explanation in the tooltip.
Product version `0xJJMN` is shown as `JJ.M.N` followed by the raw value; the vendor ID is
shown as hex, with a name only when the built-in company table has one (Bluetooth SIG
source only; there is no USB vendor table). LMP and HCI version numbers are shown with
the Bluetooth version, `12 (Bluetooth 5.3)`; unknown numbers stay bare.

Select a group for a table of every value with its source and basis; older values of a
field that changed between connections are marked "earlier", the leaf shows the newest and
"(changed, 2 values)", and Issue Analysis adds an Info finding "Device identity changed".
Select a value for the fact above the decoded fields and hex dump of its packet, with the
value's bytes highlighted; double-click to open the packet in the Packets tab. The Devices
table has Vendor ID, Product ID, Version and PnP Source columns. In the Packets tab a
response carrying a PnP ID has a decoded "PnP ID" group and an Information column text.

Filters: `device.vendor_id` and `device.product_id` select every packet of the connections
whose peer has that identity (the newest value). *File → Export → Device identity* writes
CSV or JSON, and the HTML report has a Device identity table. These include serial numbers,
like device names. The issue exports do not.

Limits: only values read from the **peer's** GATT server are used. SDP is not supported,
so SDP PnP Information records are not read. Appearance categories are a short built-in
list, and a category not in it is shown as the raw value.

## Capture from a device

*File → Capture from device…* (`Ctrl+D`) fetches the snoop log of an Android device over
adb. Enter an IP address (port 5555 unless given), a host name, a serial number or the model
name of a connected device.

1. **Start capture** (optional) turns on full snoop logging and restarts Bluetooth, which
   begins a new log. Connected remotes disconnect briefly.
2. Reproduce the problem.
3. **Get log** saves the log to a file you choose and opens it.

Needs `adb` on the PATH, debugging enabled on the device and a build that allows
`adb root` (userdebug or eng); production builds do not let adb read the log. Only the
current log is fetched, not `btsnoop_hci.log.last`. The file can contain link keys and voice.

## Issue analysis

Each finding says what it rests on:

- **Protocol error:** the captured traffic breaks a specification rule.
- **Reported failure:** a device or controller reported a failure status itself.
- **Heuristic:** an observation that may or may not be a problem.

Findings do not claim a root cause. Missing packets in a log can produce them too.
Thresholds are constants at the top of `src/btsnoop_analyzer/analysis/issues.py`.

## Voice audio

*Tree → GATT Analysis → Voice* also has **GET_CAPS** and **CAPS_RESPONSE** nodes. They list
the version, supported codecs and, for the response, bytes per frame and per
characteristic (v0.4 layout only; other bytes are shown as not decoded). If MIC_OPEN asks
for a sampling rate that CAPS_RESPONSE did not advertise, Issue Analysis reports a
*Voice sampling rate conflict*.

### Voice frame checks

Frames are rebuilt from the audio notifications using the sizes in CAPS_RESPONSE. Each
frame starts at its own header, so one lost piece never shifts the frames after it.
*Issue Analysis → Voice Issues* reports, per session:

| Class | Findings |
|---|---|
| Protocol error | truncated, missing or oversized frames; data without a frame header; unexpected notification size; duplicate or out-of-order sequence; invalid header; AUDIO_SYNC not matching the sequence |
| Heuristic | payload inconsistent with the next frame's state; decoder variant not recognised; stream stall or backlog; no AUDIO_STOP; control message or audio with no active stream |
| Info | notifications smaller than the ATT MTU allows |

"Not received by the host" does not say where data was lost: the remote, the controller
or the snoop log can each be the cause.

*Audio Sessions → Session n → Frames* lists every frame, with a *Problems only* toggle. The
session table shows truncated and missing counts, lost audio, drift and status; the
Packets tab names each frame piece; BitRate View has a *Voice issues* lane; and filters
such as `atvv.status == truncated` select the affected packets.

**Decoder variants.** Remotes round the ADPCM step difference in one of two ways, `shift`
or `multiply`. The variant is chosen per session by checking which one ends each frame in
the state the next header declares.

**Limits.** v0.4 only. Payload corruption is only checked between complete, consecutive
frames, and a few bad frames in a very short session can make the variant "not
recognised", which also disables playback of that session. Playback fills truncated and
missing audio with silence (shaded on the waveform); after a piece lost from the middle
of a frame the rest of that frame decodes wrongly. Stalls are measured against the first
frame's arrival.

For ATV voice remotes, *Tree → GATT Analysis → Voice (ATVV, inferred) → Audio Sessions*
plays each voice session, shows its waveform and saves it as 16-bit mono WAV.
*File → Export → Voice sessions (WAV)* writes one file per session into a folder.
The stream is recognised from message patterns and labelled "inferred", or "confirmed by
discovery" when the log shows the ATV Voice UUIDs on those handles.

| ATVV | Support |
|---|---|
| v0.4, ADPCM 8 or 16 kHz | Decoded |
| v1.0 and other versions | Listed, marked "not decodable". The framing differs and has not been verified |

- If no MIC_OPEN is in the log, 8 kHz is assumed and the panel says so.
- Missing frames (sequence gaps) become silence, so timing stays right. A frame with a
  lost piece plays the bytes that arrived, followed by silence, and is reported as
  truncated; a partial frame at the end is reported too.
- The capture must include the capability exchange at the start of the connection,
  otherwise the voice service is not recognised at all.

**WAV files are recordings and can contain speech.** They are never part of packet
exports or reports.

## Export and sensitive data

*File → Export* writes an HTML analysis or issue report, packets (CSV or JSON; all,
listed or selected), statistics and issues.

Packet exports **mask keys by default**: LE long term keys and identity keys, BR/EDR
link keys, PINs and out-of-band data, and SMP confirm, random and key values.
Masked bytes are written as zero. *Mask attribute values* also removes ATT payloads,
which can contain audio or typed text.

Not masked:

- Vendor-specific commands and events (their contents are unknown).
- Device addresses and names.
- Attribute values, unless you tick the option.
- Anything shown inside the application itself.

HTML reports contain summaries only, with no packet bytes.

## Limits

- Encrypted application payloads are not decrypted.
- SCO and ISO are decoded to their headers only. SDP, RFCOMM and audio profiles are
  named from their L2CAP channel but not decoded (SDP is not supported).
- UUID names are a curated subset of the Bluetooth SIG assigned numbers
  (`decoders/uuids.py`).
- ATV voice remote recognition is inferred from message patterns and labelled so.
- Playback needs Qt Multimedia and an audio output device; without them WAV saving still works.
- SMP, GATT discovery, fragmentation and disconnection are tested with synthetic
  data; SCO, ISO and BR/EDR have not been tested against real captures.

## Development

    .venv/bin/python -m pytest

Regression tests use `test_data/btsnoop_hci.bin` and are skipped if it is absent.
Captures contain keys and possibly audio, so `.gitignore` excludes them.

Layout under `src/btsnoop_analyzer/`: `core` (reader, packet index), `decoders`,
`analysis`, `filters`, `exporters`, `profiles`, and `gui`. Nothing outside `gui`
imports Qt.

## Packaging

    .venv/bin/pip install "pyinstaller>=6"
    .venv/bin/pyinstaller --noconfirm packaging/btsnoop_analyzer.spec

The result is the folder `dist/BTSnoopAnalyzer/`; distribute the whole folder.
PyInstaller cannot cross-compile, so run the same commands on Windows (using
`.venv\Scripts\`) for a Windows build. The Windows build has not been tested.
