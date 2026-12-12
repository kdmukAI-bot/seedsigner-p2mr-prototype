"""
Times P-521 public key, signing, and verification on the board (and, where the firmware
has them, the keypair and signing with it), on each of several boots. Each boot times them
with a still screen (a progress bar that never moves), then with the still text screen the
app shows while it signs with P-521 (firmware from 2026-12-11 on; skipped on older
builds), and then with the animated spinner it showed before. Prints the median and the
fastest of REPS runs, the display task's core, and a hash of the outputs, which must not
change between builds.

    .venv/bin/python scripts/time_p521.py PORT BOOTS [REPS]
"""
import os
import sys

R = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(R, "tests"), R]
from board import Board

ON_BOARD = '''
import esp32, gc, time, hashlib
from binascii import hexlify
import seedsigner.gui.lvgl_screen_runner as runner
from seedsigner.controller import Controller
controller = Controller.get_instance()
runner.ensure_lvgl_runtime()
from p2mr import native

REPS = @REPS@

def tasks():
    try:
        total, rows = esp32.idf_task_info()
        return total, dict((r[0], r) for r in rows)
    except Exception as e:
        return 0, {}

def lvgl_core():
    total, rows = tasks()
    for row in rows.values():
        if row[1] == "taskLVGL":
            return row[6]
    return "?"

def run(name, func):
    gc.collect()
    times = []
    total0, before = tasks()
    for _ in range(REPS):
        t = time.ticks_us()
        r = func()
        times.append(time.ticks_diff(time.ticks_us(), t) / 1000)
    total1, after = tasks()
    used = []
    for key, row in after.items():
        spent = row[4] - (before[key][4] if key in before else 0)
        if total1 > total0 and spent * 100 > (total1 - total0) * 3:
            used.append("%s(c%s) %d%%" % (row[1], row[6], spent * 100 // (total1 - total0)))
    times.sort()
    print("#INFO %-7s %-6s median %7.1f ms  min %7.1f ms " % (
        SCREEN, name, times[len(times) // 2], times[0]), ", ".join(used))
    return r

seckey = native.p521_seckey(bytes(range(128)))
msg = bytes(range(32))
aux = bytes(range(100, 132))
out = hashlib.sha256()
for SCREEN, progress, animate in (("still", 0, True), ("text", None, False),
                                   ("spinner", None, True)):
    try:
        runner.run_loading_screen("Timing...", progress=progress, animate=animate)
    except TypeError:
        continue  # an app from before the animate option
    time.sleep_ms(300)
    pub = run("pubkey", lambda: native.p521_pubkey(seckey))
    sig = run("sign", lambda: native.p521_sign(seckey, msg, aux))
    ok = run("verify", lambda: native.p521_verify(pub, msg, sig))
    out.update(pub + sig + bytes([ok]))
    if hasattr(native, "p521_keypair"):
        kp = run("keypair", lambda: native.p521_keypair(seckey))
        kp_sig = run("sign_kp", lambda: native.p521_sign_keypair(kp, msg, aux))
        same = kp_sig == sig and kp[66:] == pub
        print("#INFO keypair matches:", same)
print("#INFO taskLVGL core %s, outputs %s" % (lvgl_core(), hexlify(out.digest()[:8]).decode()))
'''

board = Board(sys.argv[1])
reps = int(sys.argv[3]) if len(sys.argv) > 3 else 5
for n in range(int(sys.argv[2])):
    board.reset()
    out = board.execute(ON_BOARD.replace("@REPS@", str(reps)), 300)
    print("== boot", n + 1)
    print("\n".join(line.replace("OK#INFO", "#INFO") for line in out.split("\n")
                    if "#INFO" in line or "Error" in line), flush=True)
board.reset()
