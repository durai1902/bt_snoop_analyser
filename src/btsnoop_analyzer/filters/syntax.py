"""User documentation for the display filter, shown in Help and docs/FILTER_SYNTAX.md."""

SYNTAX = """\
COMPARISON   field OPERATOR value
OPERATORS    ==  !=  <  <=  >  >=  contains
COMBINE      a && b    a || b    !a    ( ... )      (also: and, or, not)
SHORTHAND    a protocol name alone:  att    smp    l2cap

FIELDS
  hci.type             command, event, acl, sco, iso
  hci.opcode           command opcode, e.g. 0x2019
  hci.event            event code, e.g. 0x0E
  hci.le_subevent      LE Meta subevent, e.g. 0x0A
  hci.handle           connection handle, e.g. 0x0200
  l2cap.cid            channel id, e.g. 0x0004
  att.opcode           e.g. 0x1B
  att.handle           attribute handle, e.g. 0x0035
  att.uuid             resolved UUID name or inferred role (== or contains)
  smp.code             e.g. 0x05
  device.address       XX:XX:XX:XX:XX:XX (== or !=)
  device.vendor_id     vendor ID of the connection's peer, from its PnP ID or EIR Device ID
  device.product_id    product ID of the peer, likewise; e.g. 0x00B8
  protocol             HCI, L2CAP, ATT, GATT, SMP, SDP, RFCOMM, AVDTP ...
  direction            in, out
  frame.number         packet number
  frame.len            record length in bytes
  frame.time_relative  seconds from the first record
  frame.time           "14:31:00" or "2026-08-26 14:31:00.5" (UTC)
  info                 text of the Information column (contains, ==)
  data                 packet bytes: data contains "0c 00 02"
  atvv.seq             voice frame sequence number (inferred), e.g. 0x0039
  atvv.piece           position of the notification in its frame, from 1
  atvv.frame_pieces    notifications received for the frame
  atvv.status          ok, truncated, missing, orphan, oversized, bad_header,
                       inconsistent, stall (== or !=); "missing" selects the
                       header that follows a gap

NOTES
  A comparison is false for packets that do not have the field, so
  "att.opcode != 0x1B" lists the other ATT packets. To list everything that is
  not a notification, use "!(att.opcode == 0x1B)".
  protocol == L2CAP includes ATT, SMP and other L2CAP payloads.
  Text comparisons ignore case.

EXAMPLES
  hci.type == command
  att.opcode == 0x1B && att.handle == 0x0035
  hci.handle == 0x0200 && direction == out
  frame.time_relative >= 33 && frame.time_relative < 40
  protocol == GATT && !(att.opcode == 0x1B)
  atvv.status == truncated
  device.vendor_id == 0x057A && att.opcode == 0x1B
"""
