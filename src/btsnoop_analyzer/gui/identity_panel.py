"""Right panel for one identity value: the fact, then the packet it was read from."""
from PySide6.QtWidgets import QPlainTextEdit, QSplitter, QVBoxLayout, QWidget
from PySide6.QtCore import Qt

from .common import mono_font
from .packet_details import PacketDetail


def fact_lines(fact, changes=1):
    lines = [("field", f"{fact.group}: {fact.name}"), ("value", fact.value),
             ("raw", fact.raw or "-"), ("source", fact.source),
             ("basis", fact.basis or "event is authoritative"),
             ("handle", "-" if fact.handle is None else f"0x{fact.handle:04X}"),
             ("packet", str(fact.packet + 1) + (
                 f" (also in {', '.join(str(n + 1) for n in fact.repeats[:8])})"
                 if fact.repeats else ""))]
    if changes > 1:
        lines.append(("changed", f"{changes} different values were seen"))
    if note := fact.note():
        lines.append(("note", note))
    return [f"{name:<8}{text}" for name, text in lines]


class IdentityPanel(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.text = QPlainTextEdit()
        self.text.setReadOnly(True)
        self.text.setFont(mono_font())
        self.detail = PacketDetail()
        splitter = QSplitter(Qt.Orientation.Vertical)
        splitter.addWidget(self.text)
        splitter.addWidget(self.detail)
        splitter.setSizes([170, 500])
        QVBoxLayout(self).addWidget(splitter)
        self.layout().setContentsMargins(0, 0, 0, 0)

    def set_fact(self, capture, content):
        fact = content.fact
        self.text.setPlainText("\n".join(fact_lines(fact, content.changes)))
        self.detail.show_packet(capture, fact.packet)
        self.detail.select(fact.target)
