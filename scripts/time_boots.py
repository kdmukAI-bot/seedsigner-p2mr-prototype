"""
Times one address derivation (behind the spinner and on a still screen), the wallet's
export (every address in it, behind the spinner), and one SHRINCS signature (with the
progress bar and on a still screen) on each of several boots, and lists the tasks that
used the processor meanwhile. Display work costs a different amount on some boots, so one
boot is not enough to compare two builds.

    .venv/bin/python scripts/time_boots.py PORT BOOTS
"""
import os
import sys

R = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(R, "tests"), R]
from board import Board

ON_BOARD = '''
import esp32, gc, time
import seedsigner.gui.lvgl_screen_runner as runner
from seedsigner.controller import Controller
controller = Controller.get_instance()
runner.ensure_lvgl_runtime()
from p2mr import native
from p2mr.wallet import P2MRWallet, BRANCH__RECEIVE

def tasks():
    try:
        total, rows = esp32.idf_task_info()
        return total, dict((r[0], r) for r in rows)
    except Exception as e:
        return 0, {}

def run(name, progress, func, animate=True):
    gc.collect()
    runner.run_loading_screen("Timing...", progress=progress, animate=animate)
    time.sleep_ms(300)
    total0, before = tasks()
    t = time.ticks_us()
    func()
    ms = time.ticks_diff(time.ticks_us(), t) / 1000
    total1, after = tasks()
    used = []
    for key, row in after.items():
        spent = row[4] - (before[key][4] if key in before else 0)
        if total1 > total0 and spent * 100 > (total1 - total0):
            used.append("%s(prio %s, core %s) %d%%" % (
                row[1], row[3], row[6], spent * 100 // (total1 - total0)))
    print("#INFO %s %.0f ms" % (name, ms), ", ".join(used))

keys = native.shrincs_keygen(bytes(range(48)), 0)
bar = lambda p: runner.set_loading_screen_progress(p // 10)
run("derive", None, lambda: P2MRWallet(bytes(range(64))).get(BRANCH__RECEIVE, 0))
run("derive-still", None, lambda: P2MRWallet(bytes(range(1, 65))).get(BRANCH__RECEIVE, 0), False)
run("export", None, lambda: P2MRWallet(bytes(range(2, 66))).export())
run("bar", 0, lambda: native.shrincs_sign(keys[0], b"m" * 32, b"r" * 16, bar, *keys[2:]))
run("still", 0, lambda: native.shrincs_sign(keys[0], b"m" * 32, b"r" * 16, None, *keys[2:]))
'''

board = Board(sys.argv[1])
for n in range(int(sys.argv[2])):
    board.reset()
    out = board.execute(ON_BOARD, 120)
    print("== boot", n + 1)
    print("\n".join(line.replace("OK#INFO", "#INFO") for line in out.split("\n")
                    if "#INFO" in line or "Error" in line), flush=True)
board.reset()
