import sys

from .. import __version__

USAGE = """usage: btsnoop-analyzer [capture]
       btsnoop-analyzer --check capture    print a summary without opening a window
       btsnoop-analyzer --version"""


def check(path) -> int:
    from ..analysis.issues import detect
    from ..core.capture import Capture

    try:
        capture = Capture(path)
    except Exception as exc:
        print(f"{path}: {exc}", file=sys.stderr)
        return 1
    print(f"records {len(capture)}  duration {capture.duration:.3f} s  "
          f"connections {len(capture.analysis.tracker.connections)}  "
          f"record errors {len(capture.reader.errors)}")
    for issue in detect(capture):
        print(f"{issue.severity:7} {issue.kind:16} packet {issue.packet + 1}: {issue.title}")
    return 0


def run(argv) -> int:
    arguments = argv[1:]
    if arguments[:1] == ["--version"]:
        print(__version__)
        return 0
    if arguments[:1] in (["--help"], ["-h"]):
        print(USAGE)
        return 0
    if arguments[:1] == ["--check"]:
        if len(arguments) != 2:
            print(USAGE, file=sys.stderr)
            return 2
        return check(arguments[1])

    from PySide6.QtWidgets import QApplication

    from .main_window import MainWindow

    app = QApplication(argv)
    app.setApplicationName("BT Snoop Analyzer")
    app.setStyle("Fusion")
    window = MainWindow()
    window.show()
    if len(argv) > 1:
        window.open_file(argv[1])
    return app.exec()


def main() -> None:
    sys.exit(run(sys.argv))
