"""
Times signing in the app on the Raspberry Pi Zero W, as the ESP32-P4's figures were
taken: the app stopped, this script drawing the same loading screens through the app's own
code, and the signer called as the app calls it. Each case runs several times in each of
several processes, in turn, and the board's temperature is checked between processes.

    .venv/bin/python scripts/pi_timing.py [HOST [PROCESSES [RUNS]]]

The defaults are seedsigner, 3, and 3. Cases: an address derivation under the "Deriving
keys..." spinner; the wallet's export (every address in it) under the same spinner;
SHRINCS with the progress bar, on the GPU and on the ARM (P2MR_GPU=0); SHRINCS on a still
screen, both ways; and P-521 on its still screen. "other threads" is the processor time
that the rest of the process used meanwhile: almost all of it is the display thread
drawing the screen. For the progress bar, it also gives the share of the time gone when
the bar shows 25, 50, and 75%.

Needs scripts/deploy_pi.sh first. The app is started again at the end.
"""
import re
import statistics
import subprocess
import sys

HOST = sys.argv[1] if len(sys.argv) > 1 else "seedsigner"
PROCESSES = int(sys.argv[2]) if len(sys.argv) > 2 else 3
RUNS = int(sys.argv[3]) if len(sys.argv) > 3 else 3
DEST = "/mnt/data/seedsigner/src"
INFO = "/mnt/data/pq-bench/x-gpu/x_gpu_info"

ON_PI = r'''
import gc, os, time
import seedsigner.gui.lvgl_screen_runner as runner
from seedsigner.controller import Controller
controller = Controller.get_instance()
runner.ensure_lvgl_runtime()
from p2mr import native, _native_ctypes
from p2mr.wallet import P2MRWallet, BRANCH__RECEIVE

RUNS = @RUNS@
keys = native.shrincs_keygen(bytes(range(48)), 0)
marks = []

def bar_progress():
    shown = 0
    def show_progress(permille):
        # P2MRSignView's callback
        nonlocal shown
        if permille // 10 > shown:
            shown = permille // 10
            runner.set_loading_screen_progress(shown)
            marks.append((time.perf_counter(), shown))
    return show_progress

def run(name, func, text, gpu=True, progress=None, animate=True):
    if gpu:
        os.environ.pop("P2MR_GPU", None)
    else:
        os.environ["P2MR_GPU"] = "0"
    gc.collect()
    runner.run_loading_screen(text, progress=progress, animate=animate)
    time.sleep(0.3)
    marks.clear()
    start, cpu, mine = time.perf_counter(), time.process_time(), time.thread_time()
    func()
    wall = time.perf_counter() - start
    other = time.process_time() - cpu - (time.thread_time() - mine)
    print("#TIME %s %.1f %.1f gpu=%d" % (name, wall * 1000, other * 1000, _native_ctypes._lib.p2mr_gpu_last()), flush=True)
    if marks:
        # How evenly the bar moves: the share of the time gone when it shows 25, 50, and
        # 75%
        shares = [next(t for t, p in marks if p >= q) - start for q in (25, 50, 75)]
        print("#EVEN %s %s" % (name, " ".join("%.2f" % (s / wall) for s in shares)), flush=True)

def shrincs(callback):
    return lambda: native.shrincs_sign(keys[0], b"m" * 32, b"r" * 16, callback, keys[2])

# The wallet signs with the keypair (p2mr/wallet.py)
keypair = native.p521_keypair(native.p521_seckey(bytes(range(128))))
for i in range(RUNS):
    run("derive", lambda: P2MRWallet(bytes([i]) * 64).get(BRANCH__RECEIVE, 0), "Deriving keys...")
    run("export", lambda: P2MRWallet(bytes([i + 100]) * 64).export(), "Deriving keys...")
    run("shrincs-bar-gpu", shrincs(bar_progress()), "Signing with SHRINCS...", True, 0)
    run("shrincs-bar-arm", shrincs(bar_progress()), "Signing with SHRINCS...", False, 0)
    run("shrincs-still-gpu", shrincs(None), "Signing with SHRINCS...", True, None, False)
    run("shrincs-still-arm", shrincs(None), "Signing with SHRINCS...", False, None, False)
    run("p521-still", lambda: native.p521_sign_keypair(keypair, b"m" * 32, b"a" * 32), "Signing with P-521...", True, None, False)
runner.clear_screen()
'''


def ssh(command, **kwargs):
    return subprocess.run(["ssh", HOST, command], text=True, **kwargs)


def heat():
    line = ssh(INFO, capture_output=True, check=True).stdout.split("\n")[0]
    temp = float(re.search(r"temp ([\d.]+) C", line).group(1))
    throttled = int(re.search(r"throttled (0x[0-9a-f]+)", line).group(1), 16)
    return temp, throttled


def main():
    times = {}
    evenness = {}
    ssh("seedsigner stop", capture_output=True, check=True)
    try:
        for n in range(PROCESSES):
            temp, throttled = heat()
            print("== process %d (%.1f C, throttled 0x%x)" % (n + 1, temp, throttled), flush=True)
            if temp >= 75 or throttled:
                raise SystemExit("too hot or throttled: stopping")
            code = ON_PI.replace("@RUNS@", str(RUNS))
            out = ssh(f"cd {DEST} && python3 -u -", input=code, capture_output=True, check=True).stdout
            for name, wall, other, gpu in re.findall(r"#TIME (\S+) (\S+) (\S+) gpu=(\d)", out):
                print("  %-18s %7s ms   other threads %6s ms   gpu=%s" % (name, wall, other, gpu))
                times.setdefault(name, []).append((float(wall), float(other)))
            for name, shares in re.findall(r"#EVEN (\S+) (.+)", out):
                evenness.setdefault(name, []).append([float(s) for s in shares.split()])
        temp, throttled = heat()
        print("== after (%.1f C, throttled 0x%x)" % (temp, throttled))
    finally:
        ssh("seedsigner start", capture_output=True)
    print("\n%-18s %9s %9s %9s %16s" % ("case", "median", "min", "max", "other threads"))
    for name, rows in times.items():
        walls = [wall for wall, _ in rows]
        others = [other for _, other in rows]
        print("%-18s %6.0f ms %6.0f ms %6.0f ms %13.0f ms" % (
            name, statistics.median(walls), min(walls), max(walls), statistics.median(others)))
    print("\nShare of the time gone when the bar shows 25, 50, and 75% (medians)")
    for name, rows in evenness.items():
        print("%-18s %s" % (name, " ".join("%.2f" % statistics.median(column) for column in zip(*rows))))


if __name__ == "__main__":
    main()
