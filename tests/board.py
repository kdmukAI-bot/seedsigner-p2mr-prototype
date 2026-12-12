"""
Runs the prototype's app on a real board over its serial console: the unsigned psbt goes in
as UR text through the app's own QR decoder, the app draws its real screens, and the frames
of its signed QR code come back. Button presses are scripted, because nothing here can
touch the screen. The camera is the one part of the flow that this leaves out.

    .venv/bin/python tests/board.py PORT UNSIGNED_PSBT SIGNED_PSBT [TYPE] [SCREENSHOT_DIR]

TYPE is the signature type to choose when the psbt offers several: one of
p2mr.wallet.SIGNATURE_TYPES, such as shrincs, p521_secp256k1, or hashcover_shrincs.

See the README for the paths it needs.
"""
import base64
import os
import re
import struct
import sys
import time

import serial

ROOT = os.path.realpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.path[:0] = [os.path.join(ROOT, "app", "src")]

from seedsigner.helpers.ur2.ur import UR  # noqa: E402
from seedsigner.helpers.ur2.ur_decoder import URDecoder  # noqa: E402
from seedsigner.helpers.ur2.ur_encoder import UREncoder  # noqa: E402

BOARD = "WAVESHARE_ESP32_P4_WIFI6_TOUCH_LCD_43"
ELF = os.path.join(ROOT, "build", "firmware", "build", BOARD, "micropython.elf")

# Runs on the board. @NAMES@ are filled in below.
ON_BOARD = r'''
import gc, sys, time
import machine, micropython
from binascii import b2a_base64

MNEMONIC = @MNEMONIC@
PARTS = @PARTS@
CHOICE = @CHOICE@
NETWORK = @NETWORK@
SCREENSHOTS = @SCREENSHOTS@
PRESSES = @PRESSES@
PANEL = @PANEL@

class Stop(BaseException):
    pass

@micropython.viper
def run_lengths(src: int, count: int, out, limit: int) -> int:
    # Pairs of 16-bit numbers: how many pixels, and their color. The firmware's deflate
    # module can only decompress.
    pixels = ptr16(src)
    pairs = ptr16(out)
    n = 0
    i = 0
    while i < count and n * 2 < limit:
        color = pixels[i]
        start = i
        while i < count and i - start < 65535 and pixels[i] == color:
            i += 1
        pairs[n] = i - start
        pairs[n + 1] = color
        n += 2
    return n * 2

def screenshot(name):
    if not SCREENSHOTS:
        return
    panel = machine.mem32[PANEL]
    words = [machine.mem32[panel + 4 * i] & 0xffffffff for i in range(24)]
    at = words.index(480)
    assert words[at + 1] == 800
    fbs, current = words[at - 3:at], (words[at - 4] >> 8) & 0xff
    out = bytearray(200000)
    data = memoryview(out)[:run_lengths(fbs[current], 480 * 800, out, len(out) - 4)]
    print("#SHOT", name)
    for i in range(0, len(data), 600):
        print("#B", b2a_base64(data[i:i + 600]).decode().strip())
    print("#END")

import seedsigner.gui.lvgl_screen_runner as runner
from seedsigner.controller import Controller
from seedsigner.models.settings import SettingsConstants as SC
from seedsigner.models.seed import Seed
from seedsigner.models.decode_qr import DecodeQR
from seedsigner.views.view import Destination
from seedsigner.views import p2mr_views

controller = Controller.get_instance()
runner.ensure_lvgl_runtime()
real = runner._lv
started = time.ticks_ms()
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
            now = time.ticks_ms()
            text = ""
            if args and isinstance(args[0], dict):
                text = args[0].get("text") or args[0].get("title") or ""
                if not text and args[0].get("top_nav"):
                    text = args[0]["top_nav"].get("title")
            print("#SCREEN", time.ticks_diff(now, started), name, repr(text))
            Scripted.screen, Scripted.title, Scripted.shown_at = name, text, now
            if name == "qr_display_screen":
                # An animated code holds its first frame until the brightness tip goes away
                first = args[0]["qr_data"]
                Scripted.first_frame = first if isinstance(first, str) else bytes(first).decode()
                # It never passes through qr_display_set_frame, and an animated code's first
                # part is needed to decode it for certain
                frames.append(Scripted.first_frame.encode())
            result = func(*args)
            if name == "loading_spinner_screen":
                # Never polled, so the screenshots of signing are taken here
                self.signing_shot("signing-start")
            return result
        return show

    def signing_shot(self, name):
        """The screen once the LVGL task has drawn the latest step or percentage. Only when
        taking screenshots, since the wait slows signing down."""
        if SCREENSHOTS:
            time.sleep_ms(400)
            screenshot(name)

    def loading_spinner_set_step(self, step):
        real.loading_spinner_set_step(step)
        self.signing_shot("signing-step-%d" % step)

    def loading_spinner_set_progress(self, percent):
        real.loading_spinner_set_progress(percent)
        if percent == 40:
            self.signing_shot("signing-40")

    def qr_display_set_frame(self, data):
        frames.append(bytes(data))
        return real.qr_display_set_frame(data)

    def poll_for_result(self):
        try:
            return self.next_result()
        except Exception as e:
            sys.print_exception(e)
            raise Stop("the test script failed")

    def next_result(self):
        if self.screen == "opening_splash_screen":
            return real.poll_for_result()
        waited = time.ticks_diff(time.ticks_ms(), self.shown_at)
        if self.screen == "qr_display_screen":
            fields = self.first_frame.split("/")
            total = int(fields[1].split("-")[1]) if len(fields) == 3 else 1
            if waited > 90000:
                raise Stop("the QR code did not finish")
            if (total > 1 and len(frames) < total + 2) or waited < 6000:
                return None
            screenshot("qr")
            raise Stop("finished")
        if waited < 700:
            return None
        Scripted.count += 1
        screenshot("%02d-%s" % (self.count, self.screen))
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

    gc.collect()
    print("#INFO python heap free before: %d" % gc.mem_free())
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

import esp32
for task in esp32.idf_task_info()[1]:
    if task[1] == "mp_task":
        print("#INFO stack never used: %d bytes" % task[5])
gc.collect()
print("#INFO python heap free after: %d" % gc.mem_free())
print("#INFO QR frames shown: %d" % len(frames))
for frame in frames:
    print("#FRAME", frame.decode())
'''


def panel_address():
    """Where the firmware keeps its display handle, from the build's symbol table."""
    with open(ELF, "rb") as f:
        data = f.read()
    shoff, = struct.unpack_from("<I", data, 32)
    shentsize, shnum = struct.unpack_from("<HH", data, 46)
    sections = [struct.unpack_from("<10I", data, shoff + i * shentsize) for i in range(shnum)]
    for section in sections:
        if section[1] != 2:  # SHT_SYMTAB
            continue
        strings = sections[section[6]][4]
        for at in range(section[4], section[4] + section[5], 16):
            name, value = struct.unpack_from("<II", data, at)
            if data.startswith(b"panel_handle\0", strings + name):
                return value
    raise RuntimeError("no panel_handle in " + ELF)


def to_ur(psbt, max_fragment_len=90, rounds=1):
    """
    The frames of an animated QR code. After the first round, each frame mixes several parts
    of the psbt, which makes up for missed ones. SeedSigner never stops making new ones.
    """
    size = len(psbt)
    header = b"\x58" + bytes([size]) if size < 256 else b"\x59" + size.to_bytes(2, "big")
    if size < 24:
        raise ValueError("not a psbt")
    encoder = UREncoder(UR("crypto-psbt", bytearray(header + psbt)), max_fragment_len)
    if encoder.is_single_part():
        return [encoder.next_part().upper()]
    return [encoder.next_part().upper() for _ in range(rounds * encoder.fountain_encoder.seq_len())]


def from_ur(frames):
    decoder = URDecoder()
    for frame in frames:
        decoder.receive_part(frame.lower())
        if decoder.is_complete():
            break
    if not decoder.is_success():
        raise RuntimeError("the frames do not add up to a whole message")
    cbor = bytes(decoder.result_message().cbor)
    return cbor[{0x58: 2, 0x59: 3}[cbor[0]]:]


class Board:
    def __init__(self, port):
        self.serial = serial.Serial(port, 115200, timeout=0.1)

    def _until(self, token, seconds):
        data = b""
        end = time.monotonic() + seconds
        while token not in data:
            if time.monotonic() > end:
                raise TimeoutError(data[-2000:].decode("utf-8", "replace"))
            data += self.serial.read(4096)
        return data

    def reset(self):
        """The hard reset that esptool does, then a wait for the app to start."""
        self.serial.dtr = False
        self.serial.rts = True
        time.sleep(0.2)
        self.serial.reset_input_buffer()
        self.serial.rts = False
        self._until(b"calling start()", 20)
        time.sleep(3)

    def execute(self, code, seconds):
        self.serial.write(b"\r\x03\x03")
        time.sleep(0.5)
        self.serial.reset_input_buffer()
        self.serial.write(b"\x01")
        self._until(b"raw REPL; CTRL-B to exit\r\n>", 5)
        data = code.encode()
        # The console has no flow control, so don't outrun it
        for i in range(0, len(data), 256):
            self.serial.write(data[i:i + 256])
            time.sleep(0.03)
        self.serial.write(b"\x04")
        out = self._until(b"\x04>", seconds)
        self.serial.write(b"\x02")
        return out.decode("utf-8", "replace").replace("\r", "")

    def run_app(self, mnemonic, psbt=None, choice=None, network="T", presses=(), screenshot_dir=None):
        """
        Signs psbt. With presses instead, opens the seed's "P2MR wallet" menu and presses
        those buttons. Returns the QR frames that the board showed, and a log.
        """
        values = {
            "MNEMONIC": mnemonic, "PARTS": to_ur(psbt) if psbt else [], "CHOICE": choice, "NETWORK": network,
            "SCREENSHOTS": bool(screenshot_dir), "PRESSES": list(presses),
            "PANEL": panel_address() if screenshot_dir else 0,
        }
        code = re.sub("@([A-Z]+)@", lambda m: repr(values[m.group(1)]), ON_BOARD)
        self.reset()
        out = self.execute(code, 400)
        os.makedirs(os.path.join(ROOT, "build", "device"), exist_ok=True)
        with open(os.path.join(ROOT, "build", "device", "last-run.txt"), "w") as f:
            f.write(out)
        if screenshot_dir:
            save_screenshots(out, screenshot_dir)
        log = [line for line in out.split("\n") if not line.startswith(("#B ", "#END", "#FRAME", "#SHOT"))]
        return re.findall(r"#FRAME (\S+)", out), log


def save_screenshots(out, directory):
    from PIL import Image
    os.makedirs(directory, exist_ok=True)
    for name, body in re.findall(r"#SHOT (\S+)\n(.*?)#END", out, re.S):
        data = b"".join(base64.b64decode(line[3:]) for line in body.split("\n") if line.startswith("#B "))
        pairs = struct.unpack("<%dH" % (len(data) // 2), data)
        raw = b"".join(struct.pack("<H", color) * count for count, color in zip(pairs[::2], pairs[1::2]))
        raw = raw.ljust(480 * 800 * 2, b"\0")  # Cut short if it did not fit
        image = Image.frombytes("RGB", (480, 800), raw, "raw", "BGR;16")
        # The panel is mounted upright, and the app uses it on its side
        image.transpose(Image.Transpose.ROTATE_270).save(os.path.join(directory, name + ".png"))


def main():
    port, unsigned, signed, choice = sys.argv[1:5]
    with open(unsigned, "rb") as f:
        psbt = f.read()
    frames, log = Board(port).run_app("abandon " * 11 + "about", psbt, choice, screenshot_dir=(sys.argv[5:] or [None])[0])
    print("\n".join(log))
    data = from_ur(frames)
    with open(signed, "wb") as f:
        f.write(data)


if __name__ == "__main__":
    main()
