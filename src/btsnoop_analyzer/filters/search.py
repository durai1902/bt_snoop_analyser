"""Find next/previous within a packet list."""


def matcher(capture, text):
    """"hex:0c 00" searches packet bytes; anything else searches the visible text."""
    if text.lower().startswith("hex:"):
        wanted = bytes.fromhex(text[4:].replace(":", " "))
        return lambda i: wanted in capture.data(i)
    needle = text.lower()
    return lambda i: needle in " ".join(
        (capture.info(i), capture.protocol(i), *capture.endpoints(i))).lower()


def find(packets, start_row, step, match):
    """Row of the next match after start_row in direction step (+1/-1), wrapping; else -1."""
    count = len(packets)
    for n in range(1, count + 1):
        row = (start_row + step * n) % count
        if match(packets[row]):
            return row
    return -1
