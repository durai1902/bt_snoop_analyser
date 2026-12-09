# Changes

## 2026-12-09

### What changed
- A1: a capture with zero packets now counts as open. Export and Issue analysis work on it, and
  opening another file closes it.
- A2: LE and Enhanced Credit Based L2CAP channels are named from the response, so data on both
  channel IDs shows the channel's protocol (for example OTS or EATT) instead of "L2CAP". A
  refused response names nothing.
- A3: the README no longer says a frame with a lost piece is dropped. It plays the bytes that
  arrived, then silence.
- A4: the Frames panel status says "(confirmed by discovery)" or "(inferred)" like the Voice node.
- B: devices show their identity, each value with its source, basis and packet. PnP ID, Device
  Information strings, System ID, controller versions (with the Bluetooth version name),
  advertising appearance and manufacturer company, and the EIR Device ID are collected.
  Extended advertising reports are now read and decoded. A changed value keeps both values and
  adds an Info finding. New filters `device.vendor_id` and `device.product_id`, and a device
  identity export.

### Where to see it in the app
- Tree -> Devices -> (device) -> PnP ID, Device Information, Controller Version, Advertising,
  EIR Device ID. Select a group for the table, a value for its packet and highlighted bytes;
  double-click a value to open the packet.
- Tree -> Devices (the node itself): new columns Vendor ID, Product ID, Version, PnP Source.
- Packets tab: PnP ID group in the decoded fields and in the Information column; Appearance and
  Manufacturer Specific Data in advertising reports.
- Tree -> Issue Analysis -> Device Findings: "Device identity changed".
- File -> Export -> Device identity (CSV or JSON); the HTML report has a Device identity table.
- Analysis -> Display filter: `device.vendor_id == 0x057A`.
- A1: File -> Export, Analysis -> Issue analysis. A2: the Protocol column of channel traffic.
  A4: the status bar on Tree -> ... -> Session -> Frames.

### Files changed
- analysis/identity.py (new): Fact, Identity, parsing of values and the basis rules.
- analysis/connections.py: version, advertising (legacy and extended) and EIR facts; extended
  report counter; facts held until the peer is known.
- analysis/gatt.py: records the attribute values it sees (Read Blob pieces joined).
- analysis/session.py: finalize builds identity facts; LE and Enhanced credit based channels (A2).
- analysis/issues.py: "Device identity changed" finding, category Devices.
- core/capture.py: decoded identity fields and the PnP ID text in the Information column.
- decoders/hci.py, hci_params.py: extended reports, EIR, Appearance and manufacturer data fields.
- decoders/hci_names.py: company table moved here from connections.py.
- decoders/l2cap.py: layouts for credit based connection signals.
- filters/engine.py, filters/syntax.py, docs/FILTER_SYNTAX.md: the two device filters and an example.
- exporters/identity_export.py (new), html_report.py: identity export and report table.
- gui/identity_panel.py (new): fact above its decoded packet.
- gui/packet_details.py: the fields and hex dump are now a reusable PacketDetail.
- gui/protocol_nodes.py, tree_view.py, content.py: identity nodes, muted style, new columns.
- gui/export_dialog.py: "Device identity" export.
- gui/main_window.py: `is None` checks (A1).
- README.md, CLAUDE.md: device identity, A3, SDP limit.
- tests/test_identity.py, tests/test_gui_identity.py (new); test_fixes.py, test_regression_sample.py,
  traffic.py: new tests and builders.

### Tests
- New: tests/test_identity.py (19 tests; one runs 10 times), tests/test_gui_identity.py (5, including
  changed and carried-over leaves, group table history and tag formats), sample and anycon identity
  regression tests (anycon also checks the Information column and decoded PnP ID group), plus A1 and
  A2 tests in test_fixes.py (3).
- Final result: 185 passed, 0 skipped (both reference captures present).
- `--check`: no output line changed for either capture (sample: 17463 records, 6 findings;
  anycon: 27287 records, 9 findings). Identity is not printed by `--check`.

### Decisions and limits
- Basis is decided at the end of the pass, because discovery or carry-over can come after a read.
  A repeated identical value adds no fact but is shown as "also in packet N".
- Only reads from the peer's GATT server are used. Values from the local server are ignored.
- Read Multiple is split only for one handle, or fixed-size characteristics plus at most one
  string. Read Multiple Variable is not used.
- Enhanced Credit Based responses with result 0x0004 (some refused) name the accepted channels.
- Several manufacturer companies in advertising are kept as separate values, not as a change.
  Advertising changes never raise the finding. The filters use the newest value.
- The identity finding shows no serial number value. The identity export, the HTML report and the
  tree show serial numbers (they hold device names); the issue exports never do.
- Appearance categories 0 to 16 were checked against appearance_values.yaml in the Bluetooth SIG's
  public repository (all 17 names match). Categories above 16 show the raw value. No vendor names
  were added; the company table is unchanged.
- "Device identity" is a new export instead of a table in the statistics export, whose columns do not fit.
- SDP is not supported, so SDP PnP Information records are not read. The EIR local name is not used.
- Hardware not tested: the device-capture feature from before is still unverified on real hardware.
