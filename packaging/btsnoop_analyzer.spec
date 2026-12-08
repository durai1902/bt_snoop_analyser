# PyInstaller build: pyinstaller --noconfirm packaging/btsnoop_analyzer.spec
from pathlib import Path

root = Path(SPECPATH).parent

a = Analysis(
    [str(root / "main.py")],
    pathex=[str(root / "src")],
    excludes=["pytest", "tkinter", "matplotlib", "scipy", "pandas", "pyqtgraph.examples",
              "PySide6.QtWebEngineCore", "PySide6.QtWebEngineWidgets", "PySide6.QtQml",
              "PySide6.QtQuick", "PySide6.Qt3DCore"],
)
pyz = PYZ(a.pure)
exe = EXE(pyz, a.scripts, exclude_binaries=True, name="BTSnoopAnalyzer", console=False)
COLLECT(exe, a.binaries, a.datas, name="BTSnoopAnalyzer")
