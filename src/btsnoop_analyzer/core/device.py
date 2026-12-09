"""Fetch the Bluetooth HCI snoop log of an Android device with adb.

Every adb call is an argument list (no local shell) with a timeout, and the only
device-side commands are the constants below.
"""
import os
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

LOG = "/data/misc/bluetooth/logs/btsnoop_hci.log"
MODE_PROPERTY = "persist.bluetooth.btsnooplogmode"
PORT = 5555
TIMEOUT = 30
PULL_TIMEOUT = 300
RESTART_PAUSE = 3.0  # seconds for the Bluetooth stack to stop before starting again


class DeviceError(Exception):
    pass


@dataclass
class Device:
    serial: str
    state: str  # "device" when usable; "offline", "unauthorized", ...
    model: str = ""
    names: tuple = ()  # everything the device can be called by


def _run(arguments, timeout=TIMEOUT) -> str:
    adb = shutil.which("adb")
    if not adb:
        raise DeviceError("adb was not found. Install Android platform-tools and put adb on "
                          "the PATH.")
    try:
        done = subprocess.run([adb, *arguments], capture_output=True, text=True,
                              errors="replace", timeout=timeout)
    except subprocess.TimeoutExpired:
        command = arguments[2] if arguments[0] == "-s" else arguments[0]
        raise DeviceError(f"adb {command} did not answer within {timeout} s. Check that the "
                          "device is on and reachable.") from None
    except OSError as exc:
        raise DeviceError(f"Cannot run adb: {exc}") from None
    if done.returncode:
        raise DeviceError((done.stderr or done.stdout).strip() or "adb failed")
    return done.stdout.strip()


def parse_devices(text) -> list[Device]:
    """The output of `adb devices -l`."""
    found = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 2 or line.startswith(("List of devices", "*")):
            continue
        tags = dict(p.split(":", 1) for p in parts[2:] if ":" in p)
        names = (parts[0], *(tags[k] for k in ("model", "device", "product") if k in tags))
        found.append(Device(parts[0], parts[1], tags.get("model", ""), names))
    return found


class Adb:
    def __init__(self, run=_run, sleep=time.sleep):
        self.run, self.sleep = run, sleep

    def devices(self) -> list[Device]:
        return parse_devices(self.run(["devices", "-l"]))

    def _match(self, target):
        wanted = target.lower()
        found = [d for d in self.devices()
                 if wanted in (n.lower() for n in d.names) or d.serial.lower() == f"{wanted}:{PORT}"]
        if len(found) > 1:
            exact = [d for d in found if d.serial.lower() == wanted]
            if not exact:
                raise DeviceError(f"Several devices are called '{target}': "
                                  f"{', '.join(d.serial for d in found)}")
            found = exact
        return found[0] if found else None

    def resolve(self, target: str) -> Device:
        """A connected device from an IP address, host name, serial or model name."""
        target = target.strip()
        if not target or target.startswith("-") or any(c.isspace() for c in target):
            raise DeviceError("Enter an IP address, host name, serial number or model name")
        device = self._match(target)
        if device and device.state == "offline" and ":" in device.serial:
            self.run(["disconnect", device.serial])
            device, target = None, device.serial
        if device is None:
            address = target if ":" in target else f"{target}:{PORT}"
            answer = self.run(["connect", address])
            device = self._match(address)
            if device is None:
                raise DeviceError(f"No device found for '{target}'. {answer}")
        if device.state != "device":
            hint = (" Accept the debugging prompt on the device." if device.state == "unauthorized"
                    else "")
            raise DeviceError(f"{device.serial} is {device.state}.{hint}")
        return device

    def shell(self, device, *command):
        return self.run(["-s", device.serial, "shell", *command])

    def root(self, device) -> bool:
        """Restart adbd as root. False on builds that do not allow it."""
        try:
            answer = self.run(["-s", device.serial, "root"])
        except DeviceError:
            return False
        if "cannot run as root" in answer:
            return False
        if "restarting" in answer:
            self.sleep(1)
            if ":" in device.serial:  # the network connection dropped with adbd
                self.run(["connect", device.serial])
            self.run(["-s", device.serial, "wait-for-device"])
        return True

    def snoop_mode(self, device) -> str:
        return self.shell(device, "getprop", MODE_PROPERTY) or "not set"

    def start(self, target: str) -> Device:
        """Turn full snoop logging on and restart Bluetooth, which starts a new log."""
        device = self.resolve(target)
        self.root(device)
        self.shell(device, "setprop", MODE_PROPERTY, "full")
        if (mode := self.snoop_mode(device)) != "full":
            raise DeviceError(f"Could not enable full snoop logging (mode is {mode}). Turn on "
                              "'Bluetooth HCI snoop log' in the device's developer options.")
        self.shell(device, "svc", "bluetooth", "disable")
        self.sleep(RESTART_PAUSE)
        self.shell(device, "svc", "bluetooth", "enable")
        return device

    def fetch(self, target: str, destination) -> str:
        """Copy the current snoop log to `destination`; returns a note about it, or ""."""
        device = self.resolve(target)
        rooted = self.root(device)
        mode = self.snoop_mode(device)
        destination = Path(destination)
        partial = destination.with_name(destination.name + ".part")
        try:
            try:
                self.run(["-s", device.serial, "pull", LOG, str(partial)], PULL_TIMEOUT)
            except DeviceError as exc:
                reason = ("" if rooted else " This build does not allow adb root, which is "
                          "needed to read the log.")
                if mode != "full":
                    reason += f" Snoop logging mode is {mode}."
                raise DeviceError(f"Cannot read {LOG}: {exc}.{reason}") from None
            if not partial.exists() or partial.stat().st_size <= 16:
                raise DeviceError("The snoop log on the device is empty")
            os.replace(partial, destination)
        finally:
            partial.unlink(missing_ok=True)
        if mode == "full":
            return ""
        return f"Snoop logging mode is {mode}: the log can be old or have packets cut short."
