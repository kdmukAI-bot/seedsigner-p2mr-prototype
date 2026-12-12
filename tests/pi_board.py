"""
tests/board.py for a Raspberry Pi Zero W: runs the prototype's app that
scripts/deploy_pi.sh put on the board, over ssh, with the same scripted button presses.
The unsigned psbt goes in as UR text through the app's own QR decoder, the app draws its
real screens on the Pi's display, and the frames of its signed QR code come back. The app
that the board runs at startup is stopped meanwhile and started again at the end.

    .venv/bin/python tests/pi_board.py HOST UNSIGNED SIGNED [TYPE] [T | R]

TYPE is the signature type to choose when the psbt offers several: one of
p2mr.wallet.SIGNATURE_TYPES, such as shrincs, p521_secp256k1, or hashcover_shrincs.

tests/regtest.py takes pi:HOST in place of a serial port. P2MR_GPU and P2MR_GPU_TEST_FAIL
pass through to the board (native/pi/xs_gpu.c), and the log has the GPU's timings.
"""
import atexit
import os
import re
import subprocess
import sys

from board import ROOT, from_ur, to_ur

DEST = "/mnt/data/seedsigner/src"

# Runs on the board. @NAMES@ are filled in below. The same as board.py's, on CPython.
ON_PI = r'''
import faulthandler, signal, sys, time, traceback

# kill -USR1 on the board writes where every thread is to this file, even when they are
# all stuck
faulthandler.register(signal.SIGUSR1, open("/mnt/data/seedsigner/pi_board_stacks.txt", "w"), all_threads=True)

MNEMONIC = @MNEMONIC@
PARTS = @PARTS@
CHOICE = @CHOICE@
NETWORK = @NETWORK@
PRESSES = @PRESSES@

def ms():
    return int(time.monotonic() * 1000)

class Stop(BaseException):
    pass

import seedsigner.gui.lvgl_screen_runner as runner
from seedsigner.controller import Controller
from seedsigner.models.settings import SettingsConstants as SC
from seedsigner.models.seed import Seed
from seedsigner.models.decode_qr import DecodeQR
from seedsigner.views.view import Destination
from seedsigner.views import p2mr_views
from p2mr import _native_ctypes

controller = Controller.get_instance()
runner.ensure_lvgl_runtime()
real = runner._lv
started = ms()
frames = []

class Scripted:
    """The native screen module, with the button presses coming from a script."""
    screen = None
    title = ""
    shown_at = 0
    count = 0
    status_screens = 0
    first_frame = None

    def __getattr__(self, name):
        func = getattr(real, name)
        if not name.endswith("_screen"):
            return func
        def show(*args):
            now = ms()
            text = ""
            if args and isinstance(args[0], dict):
                text = args[0].get("text") or args[0].get("title") or ""
                if not text and args[0].get("top_nav"):
                    text = args[0]["top_nav"].get("title")
            # ascii(), as the ESP32-P4's log escapes letters outside of ASCII
            print("#SCREEN", now - started, name, ascii(text), flush=True)
            Scripted.screen, Scripted.title, Scripted.shown_at = name, text, now
            if name == "qr_display_screen":
                # An animated code holds its first frame until the brightness tip goes
                # away
                first = args[0]["qr_data"]
                Scripted.first_frame = first if isinstance(first, str) else bytes(first).decode()
                # It never passes through qr_display_set_frame, and an animated code's first
                # part is needed to decode it for certain
                frames.append(Scripted.first_frame.encode())
            return func(*args)
        return show

    def qr_display_set_frame(self, data):
        frames.append(bytes(data))
        return real.qr_display_set_frame(data)

    def poll_for_result(self):
        try:
            return self.next_result()
        except Exception:
            traceback.print_exc()
            raise Stop("the test script failed")

    def next_result(self):
        if self.screen == "opening_splash_screen":
            return real.poll_for_result()
        waited = ms() - self.shown_at
        if self.screen == "qr_display_screen":
            fields = self.first_frame.split("/")
            total = int(fields[1].split("-")[1]) if len(fields) == 3 else 1
            if waited > 90000:
                raise Stop("the QR code did not finish")
            if (total > 1 and len(frames) < total + 2) or waited < 6000:
                return None
            raise Stop("finished")
        if waited < 700:
            return None
        Scripted.count += 1
        if not PARTS:
            if not PRESSES:
                raise Stop("finished")
            return ("button_selected", PRESSES.pop(0), "")
        if self.screen == "button_list_screen" and self.title == "Sign With":
            # The signature choice, when the psbt offers more than one
            return ("button_selected", controller.psbt_parser.signature_types.index(CHOICE), "")
        if self.screen == "large_icon_status_screen":
            # The approval, then (only if the fee is too low) "Sign anyway"
            Scripted.status_screens += 1
            if self.status_screens > 2:
                raise Stop("unexpected screen")
            return ("button_selected", 1 if self.status_screens == 2 else 0, "")
        if self.count > 20:
            raise Stop("too many screens")
        return ("button_selected", 0, "")

runner._lv = Scripted()
try:
    controller.settings.set_value(SC.SETTING__P2MR, SC.OPTION__ENABLED)
    controller.settings.set_value(SC.SETTING__NETWORK, NETWORK)
    controller.storage.seeds.clear()
    controller.storage.set_pending_seed(Seed(MNEMONIC.split()))
    controller.storage.finalize_pending_seed()
    if not PARTS:
        start = Destination(p2mr_views.P2MRWalletView, view_args=dict(seed=controller.storage.seeds[0]))
    else:
        decoder = DecodeQR()
        for part in PARTS:
            decoder.add_data(part)
        assert decoder.is_complete and decoder.is_psbt
        controller.psbt = decoder.get_psbt()
        controller.psbt_parser = controller.psbt_seed = None
        assert p2mr_views.is_p2mr_psbt(controller.psbt)
        start = Destination(p2mr_views.P2MRSelectSeedView)
    controller.start(initial_destination=start)
except Stop as e:
    print("#STOP", e)
finally:
    runner._lv = real

# 0: no SHRINCS signature or the ARM alone, 1: the GPU, 2: the GPU failed and the ARM
# finished
print("#INFO last SHRINCS signature: gpu=%d" % _native_ctypes._lib.p2mr_gpu_last())
print("#INFO QR frames shown: %d" % len(frames))
for frame in frames:
    print("#FRAME", frame.decode())
'''


class PiBoard:
    """board.Board's run_app() for a Raspberry Pi Zero W, at ssh host `host`."""

    def __init__(self, host):
        self.host = host
        self.stopped_app = False

    def ssh(self, command, **kwargs):
        return subprocess.run(["ssh", self.host, command], text=True, **kwargs)

    def run_app(self, mnemonic, psbt=None, choice=None, network="T", presses=(), screenshot_dir=None):
        """
        Signs psbt. With presses instead, opens the seed's "P2MR wallet" menu and presses
        those buttons. Returns the QR frames that the board showed, and a log.
        """
        if screenshot_dir:
            raise ValueError("no screenshots from the Raspberry Pi Zero W")
        values = {
            "MNEMONIC": mnemonic, "PARTS": to_ur(psbt) if psbt else [], "CHOICE": choice, "NETWORK": network,
            "PRESSES": list(presses),
        }
        code = re.sub("@([A-Z]+)@", lambda m: repr(values[m.group(1)]), ON_PI)
        if not self.stopped_app:
            # The app owns the display and the buttons
            self.ssh("seedsigner stop", check=True, capture_output=True)
            atexit.register(self.ssh, "seedsigner start", capture_output=True)
            self.stopped_app = True
        env = " ".join(f"{name}={os.environ[name]}" for name in ("P2MR_GPU", "P2MR_GPU_TEST_FAIL") if name in os.environ)
        result = self.ssh(
            f"cd {DEST} && P2MR_GPU_STATS=1 {env} python3 -u -", input=code, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, timeout=400,
        )
        out = result.stdout
        os.makedirs(os.path.join(ROOT, "build", "device"), exist_ok=True)
        with open(os.path.join(ROOT, "build", "device", "last-pi-run.txt"), "w") as f:
            f.write(out)
        log = [line for line in out.split("\n") if not line.startswith("#FRAME")]
        return re.findall(r"#FRAME (\S+)", out), log


def main():
    host, unsigned, signed, choice = sys.argv[1:5]
    network = (sys.argv[5:] or ["T"])[0]
    with open(unsigned, "rb") as f:
        psbt = f.read()
    frames, log = PiBoard(host).run_app("abandon " * 11 + "about", psbt, choice, network)
    print("\n".join(log))
    data = from_ur(frames)
    with open(signed, "wb") as f:
        f.write(data)


if __name__ == "__main__":
    main()
