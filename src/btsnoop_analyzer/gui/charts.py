"""Shared pyqtgraph settings: light surface, recessive axes, validated reference hues."""
import pyqtgraph as pg

BLUE, ORANGE = "#257de0", "#f47230"
INK, TOTAL = "#222222", "#c4c4c4"


def plot_widget(axis_items=None):
    widget = pg.PlotWidget(background="w", axisItems=axis_items)
    for name in ("left", "bottom"):
        axis = widget.getAxis(name)
        axis.setPen(pg.mkPen("#bbbbbb"))
        axis.setTextPen(pg.mkPen(INK))
        axis.enableAutoSIPrefix(False)
    widget.hideButtons()
    return widget
