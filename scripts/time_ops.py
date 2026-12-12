"""
Times SHRINCS key generation and signing on the board, without the display's progress bar,
after one reset. Key generation is almost all WOTS+ chains (286,720 of its 292,351
compressions), so it gives the cost of a chain compression.

    .venv/bin/python scripts/time_ops.py PORT
"""
import os
import sys

R = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(R, "tests"), R]
from board import Board

ON_BOARD = '''
import gc, time
from p2mr import native
def t(name, n, f):
    gc.collect()
    best = None
    for _ in range(n):
        s = time.ticks_us()
        r = f()
        d = time.ticks_diff(time.ticks_us(), s)
        best = d if best is None or d < best else best
    print("#INFO %s %.1f ms" % (name, best / 1000))
    return r
keys = t("keygen", 3, lambda: native.shrincs_keygen(bytes(range(48)), 0))
t("sign", 3, lambda: native.shrincs_sign(keys[0], b"m" * 32, b"r" * 16, None, *keys[2:]))
t("sign_noleaves", 1, lambda: native.shrincs_sign(keys[0], b"m" * 32, b"r" * 16, None))
'''

board = Board(sys.argv[1])
board.reset()
out = board.execute(ON_BOARD, 120)
print("\n".join(line.replace("OK#INFO", "#INFO") for line in out.split("\n")
                if "#INFO" in line or "Error" in line))
board.reset()
