# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

BT Snoop Analyzer: a PySide6 desktop analyzer for BTSnoop HCI logs. It is deliberately a hierarchical, DVB Inspector style tool, not a Wireshark clone. See `README.md` for user-facing behaviour.

## Commands

```bash
.venv/bin/pip install -r requirements.txt
.venv/bin/python main.py [capture.bin]            # GUI
.venv/bin/python main.py --check capture.bin      # headless summary and issues
.venv/bin/python -m pytest                        # all tests
.venv/bin/python -m pytest tests/test_filters.py::test_filters   # one test
.venv/bin/pyinstaller --noconfirm packaging/btsnoop_analyzer.spec   # needs pyinstaller>=6
```

No linter or formatter is configured. Lines are kept to about 100 characters.

`pyproject.toml` puts `src` on the pytest path. GUI tests set `QT_QPA_PLATFORM=offscreen` themselves; for screenshots, drive `MainWindow` offscreen and call `grab().save(...)`, waiting until `window.capture` is set and `window._thread` is None.

## Architecture

Code is in `src/btsnoop_analyzer/`. Nothing outside `gui/` imports Qt.

**One indexing pass.** `core/capture.py:Capture` memory-maps the file through `core/reader.py` and walks it once, feeding every packet to `analysis/session.py:Analysis`. That pass does L2CAP reassembly and drives the connection tracker, GATT analyzer, SMP events and the voice-remote detector (`profiles/atvv.py`).

**Columns, not objects.** Per-packet facts are parallel `array`s (`capture.types/codes/handles`, `analysis.kind/cid/opcode/attribute/connection`). Filters and statistics read them as NumPy arrays, and captures of a million packets must stay usable, so avoid per-packet Python loops on the GUI thread. A new per-packet column must be appended for *every* packet in `Analysis.feed`.

**Decoding is on demand.** `Capture.decode(i)` is cached and returns a tree of `decoders/field.py:Field`, which drives the protocol tree, hex highlighting and JSON export. A PDU rebuilt from several ACL packets belongs to the *last* fragment; its fields have `reassembled=True` and offsets into `Decoded.reassembled`, not into the record. Decoders never raise on bad input: they record errors (random-input tests enforce this).

**Voice audio.** The indexing pass (`profiles/atvv.py`) only records which packets belong to each ATVV session. `profiles/atvv_frames.py` rebuilds and checks frames on demand (cached in `capture.voice_reports`); issues, filters, the Packets tab and the GUI all read that report. Never cut frames out of the concatenated notifications. `profiles/adpcm.py` has two decoder variants, chosen per session from the frame headers. `profiles/atvv_audio.py` decodes from copied bytes (so a worker thread never touches the mmap). Only v0.4 is decoded; anything unverified must be reported as not decodable, never played. WAV output is recorded speech: it needs a warning and stays out of packet exports and reports.

**Device identity.** `analysis/identity.py` defines `Fact` and `Identity` (one per `Device`). Facts
come from three places, none of them a second pass over packets: `ConnectionTracker` (version
events, advertising and EIR, which need no basis), `GattAnalyzer.feed` (it only records the
attribute values it sees as `Read`s), and `Analysis.finalize` (`_identify` turns the `Read`s into
facts once discovery and carry-over are final, because the basis depends on them). A fact
carries its source tag, basis and packet; never show or export an identity value without them.
`Analysis.identity_facts[packet]` lets decoding and the Information column describe the packet
a value came from, whether or not the value was new.

**Identity rules.**
- Packet indices are 0-based internally and 1-based wherever shown to a user.
- HCI handles get reused, so state is keyed by `Connection.number`, not by handle.
- Both ends of a link can be GATT servers with separate handle spaces, so attribute databases are keyed by `(connection number, "peer" | "local")`.
- LE Meta events use the code `0x3E00 | subevent`.
- Show connections with `tracker.label(number)`, never the bare handle, where two could be confused.
- Do time arithmetic with `capture.timeline.elapsed`. `reader.timestamps` is only for showing wall-clock time: it can hold zeros, garbage and clock steps.

**Loading and the GUI.** The loader thread in `gui/main_window.py` builds the `Capture`, then attaches `capture.issues` and a warmed `capture.statistics`. Tree branches are built by the `gui/*_nodes.py` modules, each node carrying a `Listing`, `Rows` or `Packets` object from `gui/content.py`. Bar View, Grid View, the Statistics branch and the CSV export all derive from the groups in `analysis/statistics.py`, so their totals agree.

## Invariants

- **Redaction:** `exporters/redaction.py` has its own explicit list of messages that carry secrets, because decoders do not flag all of them (BR/EDR keys, PINs). A new secret-bearing message must be added there and to `secret_traffic()` in `tests/test_exporters.py`. All exported values are derived from the masked copy of the bytes.
- **Untrusted text:** device names come from the air. HTML output escapes everything; CSV goes through `csv_exporter.safe`.
- **Honesty of results:** anything inferred from traffic patterns is labelled "inferred", and names reused from an earlier connection "carried over". Each issue is classed as protocol error, reported failure or heuristic, and does not claim a root cause.
- **Identity basis:** only the PnP ID may be "inferred" (unknown handle, Read Response from the
  peer, 7 bytes, source byte 1 or 2); strings and System ID need a known handle. The controller
  company and the PnP vendor ID are different things and are never merged. Names come only from
  the company table in `decoders/hci_names.py`: extend it from a supplied list, not from memory.
- **Dynamic tree:** protocol branches with no data are not shown.
- **No sample-specific values in the application:** counts and addresses from the sample belong only in `tests/test_regression_sample.py` and other sample tests.
- **Filter syntax** lives in `filters/syntax.py`; `docs/FILTER_SYNTAX.md` is a copy of it, so update both. Documented examples are compile-tested.

## Test data

`test_data/btsnoop_hci.bin` is a real capture containing link keys and probably voice audio. It is gitignored: do not publish or quote its key material. Tests that need it are skipped when it is absent.

The sample has one LE connection and no SMP, GATT discovery, fragmentation or disconnection. Cover those with synthetic traffic from `tests/traffic.py` and `conftest.build`. SCO, ISO and BR/EDR have never been checked against real data.
