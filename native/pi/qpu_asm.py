# Copied unchanged from pq-sig-bench (MIT, kdmukai),
# harness/linux/x_gpu/qpu_asm.py (2026-12-11).
"""Small assembler and simulator for the VideoCore IV QPU (BCM2835 / BCM2837 V3D).

Covers only what the x_gpu kernels use: integer add-ALU operations, mul-ALU moves,
small immediates, load immediate, relative branches, uniforms, direct TMU reads, VPM
writes, VDW stores, the mutex, the host interrupt, and program end. Encodings follow
Broadcom's "VideoCore IV 3D Architecture Reference Guide" (VideoCoreIV-AG100-R).

Operands are strings:
    ra0..ra31, rb0..rb31   register file A or B
    r0..r3, r4, r5         accumulators (r4 is read-only)
    unif                   next uniform (read through file A or B, whichever is free)
    elem_num, qpu_num      element number (A 38), QPU number (B 38)
    vpm                    VPM read or write (48)
    vw_setup, vr_setup     VPMVCD_WR_SETUP (B 49), VPMVCD_RD_SETUP (A 49)
    vw_addr, vr_addr       VPM_ST_ADDR (B 50), VPM_LD_ADDR (A 50)
    vw_wait, vr_wait       VPM_ST_WAIT (B 50 read), VPM_LD_WAIT (A 50 read)
    mutex                  MUTEX_ACQUIRE (read) or MUTEX_RELEASE (write), 51
    host_int               host interrupt (38, write)
    unif_addr              uniforms base address (40, write)
    tmu0_s                 TMU0 S (56, write)
    -                      no read or write (39)
An int source is a small immediate (-16 to 15).

The simulator checks the rule that an instruction must not read a physical register
written by the instruction before it, on the path actually executed.
"""

ADD_OPS = dict(nop=0, fadd=1, fsub=2, fmin=3, fmax=4, ftoi=7, itof=8, add=12, sub=13,
               shr=14, asr=15, ror=16, shl=17, min=18, max=19, and_=20, or_=21, xor=22,
               not_=23, clz=24, v8adds=30, v8subs=31)
MUL_OPS = dict(nop=0, fmul=1, mul24=2, v8muld=3, v8min=4, v8max=5, v8adds=6, v8subs=7)
COND = dict(never=0, always=1, zs=2, zc=3, ns=4, nc=5, cs=6, cc=7)
BCOND = dict(allz=0, allnz=1, anyz=2, anynz=3, alln=4, allnn=5, anyn=6, anynn=7,
             always=15)
SIG = dict(bkpt=0, none=1, thrsw=2, thrend=3, ldtmu0=10, ldtmu1=11, smallimm=13,
           ldi=14, branch=15)

# Read sources: name -> (file, address); file 'A', 'B', or 'AB' (either).
READ_IO = {
    'unif': ('AB', 32), 'elem_num': ('A', 38), 'qpu_num': ('B', 38),
    'vpm': ('AB', 48), 'vr_busy': ('A', 49), 'vw_busy': ('B', 49),
    'vr_wait': ('A', 50), 'vw_wait': ('B', 50), 'mutex': ('AB', 51),
}
# Write destinations: name -> (file, address); 'AB' means the same in both spaces.
WRITE_IO = {
    '-': ('AB', 39), 'r0': ('AB', 32), 'r1': ('AB', 33), 'r2': ('AB', 34),
    'r3': ('AB', 35), 'r5': ('AB', 37), 'host_int': ('AB', 38), 'unif_addr': ('AB', 40),
    'vpm': ('AB', 48), 'vr_setup': ('A', 49), 'vw_setup': ('B', 49),
    'vr_addr': ('A', 50), 'vw_addr': ('B', 50), 'mutex': ('AB', 51),
    'tmu0_s': ('AB', 56),
}
ACC = {'r0': 0, 'r1': 1, 'r2': 2, 'r3': 3, 'r4': 4, 'r5': 5}


class AsmError(Exception):
    pass


def _reg(name):
    """'ra5' -> ('A', 5); 'rb7' -> ('B', 7); else None."""
    if len(name) > 2 and name[:2] in ('ra', 'rb') and name[2:].isdigit():
        n = int(name[2:])
        if not 0 <= n < 32:
            raise AsmError('register out of range: ' + name)
        return ('A' if name[1] == 'a' else 'B', n)
    return None


def _dest(name):
    r = _reg(name)
    if r:
        return r
    if name in WRITE_IO:
        return WRITE_IO[name]
    raise AsmError('bad destination: %r' % (name,))


class Insn:
    """One decoded instruction, kept symbolic for the simulator."""

    def __init__(self, **kw):
        self.__dict__.update(kw)


class Asm:
    def __init__(self):
        self.insns = []
        self.labels = {}

    # ---- emission -------------------------------------------------------------------
    def label(self, name):
        if name in self.labels:
            raise AsmError('duplicate label ' + name)
        self.labels[name] = len(self.insns)

    def alu(self, add=None, mul=None, sig='none', sf=False, cond_add='always',
            cond_mul='always', comment=''):
        """add = (op, dst, a, b) with op in ADD_OPS (mov = or a, a);
        mul = (op, dst, a, b) with op in MUL_OPS (mov = v8min a, a)."""
        if add and add[0] == 'mov':
            add = ('or_', add[1], add[2], add[2])
        if add and add[0] == 'not_':
            add = ('not_', add[1], add[2], add[2])
        if mul and mul[0] == 'mov':
            mul = ('v8min', mul[1], mul[2], mul[2])
        if add is None:
            add = ('nop', '-', 'r0', 'r0')
            cond_add = 'never'
        if mul is None:
            mul = ('nop', '-', 'r0', 'r0')
            cond_mul = 'never'
        self.insns.append(Insn(kind='alu', add=add, mul=mul, sig=sig, sf=sf,
                               cond_add=cond_add, cond_mul=cond_mul, comment=comment))

    def ldi(self, dst, value, dst_mul='-', comment=''):
        self.insns.append(Insn(kind='ldi', dst=dst, dst_mul=dst_mul,
                               value=value & 0xffffffff, comment=comment))

    def branch(self, cond, target, link='-', comment=''):
        """Relative branch to a label; three delay-slot instructions always follow."""
        self.insns.append(Insn(kind='branch', cond=cond, target=target, link=link,
                               comment=comment))

    def nop(self, sig='none', comment=''):
        self.alu(sig=sig, comment=comment)

    def end(self):
        """Host interrupt, then program end and its two delay slots."""
        self.alu(add=('or_', 'host_int', 1, 1))
        self.nop(sig='thrend')
        self.nop()
        self.nop()

    # ---- encoding -------------------------------------------------------------------
    def _encode_alu(self, i):
        raddr = {'A': None, 'B': None}
        small = None

        def need(file, addr):
            if raddr[file] is not None and raddr[file] != addr:
                raise AsmError('two different %s reads (%d, %d)' % (file, raddr[file], addr))
            raddr[file] = addr

        srcs = []
        for op in (i.add, i.mul):
            srcs.extend([op[2], op[3]])
        # First place sources tied to a file, then those that can go through either.
        flexible = []
        for s in srcs:
            if isinstance(s, int) or s in ACC:
                continue
            r = _reg(s)
            if r:
                need(*r)
            elif s in READ_IO:
                f, a = READ_IO[s]
                if f == 'AB':
                    flexible.append(s)
                else:
                    need(f, a)
            else:
                raise AsmError('bad source: %r' % (s,))
        for s in srcs:
            if isinstance(s, int):
                if not -16 <= s <= 15:
                    raise AsmError('small immediate out of range: %d' % s)
                enc = s & 0x1f
                if small is not None and small != enc:
                    raise AsmError('two different small immediates')
                small = enc
        if small is not None:
            if raddr['B'] is not None:
                raise AsmError('small immediate with a file B read')
        flex_where = {}
        for s in flexible:
            a = READ_IO[s][1]
            if raddr['A'] == a:
                flex_where[s] = 'A'
            elif raddr['B'] == a and small is None:
                flex_where[s] = 'B'
            elif raddr['A'] is None:
                raddr['A'] = a
                flex_where[s] = 'A'
            elif raddr['B'] is None and small is None:
                raddr['B'] = a
                flex_where[s] = 'B'
            else:
                raise AsmError('no read port left for ' + s)

        def mux(s):
            if isinstance(s, int):
                return 7
            if s in ACC:
                return ACC[s]
            r = _reg(s)
            if r:
                return 6 if r[0] == 'A' else 7
            f = READ_IO[s][0]
            if f != 'AB':
                return 6 if f == 'A' else 7
            return 6 if flex_where[s] == 'A' else 7

        # Destinations and write swap.
        da = _dest(i.add[1])
        dm = _dest(i.mul[1])
        if da[0] == 'B' or dm[0] == 'A':
            ws = 1
            if da[0] == 'A' or dm[0] == 'B':
                raise AsmError('add and mul destinations need the same file')
        else:
            ws = 0
        if da[0] == 'AB' and dm[0] == 'AB' and da[1] == dm[1] and da[1] != 39:
            raise AsmError('both ALUs write the same accumulator or I/O register')
        sig = SIG[i.sig]
        if small is not None:
            if sig != SIG['none']:
                raise AsmError('small immediate cannot carry a signal')
            sig = SIG['smallimm']
        ra = raddr['A'] if raddr['A'] is not None else 39
        rb = small if small is not None else (raddr['B'] if raddr['B'] is not None else 39)
        hi = (sig << 28) | (COND[i.cond_add] << 17) | (COND[i.cond_mul] << 14) \
            | (int(i.sf) << 13) | (ws << 12) | (da[1] << 6) | dm[1]
        lo = (MUL_OPS[i.mul[0]] << 29) | (ADD_OPS[i.add[0]] << 24) | (ra << 18) \
            | (rb << 12) | (mux(i.add[2]) << 9) | (mux(i.add[3]) << 6) \
            | (mux(i.mul[2]) << 3) | mux(i.mul[3])
        i.raddr = (ra, rb, small is not None)
        i.ws = ws
        return lo, hi

    def assemble(self):
        """Returns a list of (lo, hi) 32-bit word pairs."""
        out = []
        for pc, i in enumerate(self.insns):
            try:
                if i.kind == 'alu':
                    out.append(self._encode_alu(i))
                elif i.kind == 'ldi':
                    da, dm = _dest(i.dst), _dest(i.dst_mul)
                    ws = 1 if (da[0] == 'B' or dm[0] == 'A') else 0
                    if ws and (da[0] == 'A' or dm[0] == 'B'):
                        raise AsmError('ldi destinations need the same file')
                    cm = 0 if i.dst_mul == '-' else 1
                    hi = (0xE << 28) | (1 << 17) | (cm << 14) | (ws << 12) \
                        | (da[1] << 6) | dm[1]
                    i.ws = ws
                    out.append((i.value, hi))
                elif i.kind == 'branch':
                    if i.target not in self.labels:
                        raise AsmError('unknown label ' + i.target)
                    off = (self.labels[i.target] - (pc + 4)) * 8
                    dl = _dest(i.link)
                    ws = 1 if dl[0] == 'B' else 0
                    hi = (0xF << 28) | (BCOND[i.cond] << 20) | (1 << 19) \
                        | (ws << 12) | (dl[1] << 6) | 39
                    out.append((off & 0xffffffff, hi))
                    i.ws = ws
                else:
                    raise AsmError('unknown kind')
            except AsmError as e:
                raise AsmError('pc %d (%s): %s' % (pc, getattr(i, 'comment', ''), e))
        return out

    def c_array(self, name):
        words = self.assemble()
        lines = ['static const uint32_t %s[%d] = {' % (name, 2 * len(words))]
        for lo, hi in words:
            lines.append('    0x%08x, 0x%08x,' % (lo, hi))
        lines.append('};')
        return '\n'.join(lines) + '\n'


# ---- simulator ------------------------------------------------------------------------
M32 = 0xffffffff


def _ror(x, n):
    n &= 31
    return ((x >> n) | (x << (32 - n))) & M32


def _sext(x):
    return x - (1 << 32) if x & 0x80000000 else x


class Sim:
    """Runs one QPU program for 16 lanes over a word-addressed memory dict."""

    def __init__(self, asm, mem, unif_addr, qpu_num=0, max_steps=10 ** 8):
        asm.assemble()  # sets raddr and ws, and checks encodings
        self.asm = asm
        self.mem = mem          # dict: byte address -> 32-bit word
        self.uptr = unif_addr
        self.qpu_num = qpu_num
        self.ra = [[0] * 16 for _ in range(32)]
        self.rb = [[0] * 16 for _ in range(32)]
        self.acc = [[0] * 16 for _ in range(6)]
        self.z = [False] * 16
        self.n = [False] * 16
        self.c = [False] * 16
        self.vpm = [[0] * 16 for _ in range(64)]
        self.vw = None
        self.vdw = None
        self.vdw_stride = 0
        self.tmu = []
        self.host_int = 0
        self.count = 0
        self.max_steps = max_steps

    def _read(self, s, insn, cache):
        if isinstance(s, int):
            return [s & M32] * 16
        if s in ACC:
            return list(self.acc[ACC[s]])
        r = _reg(s)
        if r:
            return list((self.ra if r[0] == 'A' else self.rb)[r[1]])
        if s in cache:
            return cache[s]
        if s == 'unif':
            v = self.mem.get(self.uptr, 0)
            self.uptr += 4
            val = [v] * 16
        elif s == 'elem_num':
            val = list(range(16))
        elif s == 'qpu_num':
            val = [self.qpu_num] * 16
        elif s in ('vw_wait', 'vr_wait', 'mutex'):
            val = [0] * 16
        else:
            raise AsmError('simulator: cannot read ' + s)
        cache[s] = val
        return val

    def _write(self, dst, val, cond):
        def sel(old):
            return [v if c else o for v, o, c in zip(val, old, cond)]
        r = _reg(dst)
        if r:
            f = self.ra if r[0] == 'A' else self.rb
            f[r[1]] = sel(f[r[1]])
            return r
        if dst in ('r0', 'r1', 'r2', 'r3'):
            self.acc[ACC[dst]] = sel(self.acc[ACC[dst]])
        elif dst == '-':
            pass
        elif dst == 'host_int':
            self.host_int += 1
        elif dst == 'unif_addr':
            self.uptr = val[0]
        elif dst == 'mutex':
            pass
        elif dst == 'vw_setup':
            v = val[0]
            idv = v >> 30
            if idv == 0:
                if not (v >> 11) & 1 or ((v >> 8) & 3) != 2:
                    raise AsmError('simulator: only horizontal 32-bit VPM writes')
                self.vw = [v & 0x3f, ((v >> 12) & 0x3f) or 64]
            elif idv == 2:
                self.vdw = v
            elif idv == 3:
                self.vdw_stride = v & 0x1fff
        elif dst == 'vpm':
            y, stride = self.vw
            self.vpm[y % 64] = list(val)
            self.vw[0] = (y + stride) % 64
        elif dst == 'vw_addr':
            v = self.vdw
            units = ((v >> 23) & 0x7f) or 128
            depth = ((v >> 16) & 0x7f) or 128
            if not (v >> 14) & 1 or v & 7:
                raise AsmError('simulator: only horizontal 32-bit VDW')
            y, x = (v >> 7) & 0x7f, (v >> 3) & 0xf
            addr = val[0]
            for u in range(units):
                for d in range(depth):
                    self.mem[addr] = self.vpm[(y + u) % 64][(x + d) % 16]
                    addr += 4
                addr += self.vdw_stride
        elif dst == 'tmu0_s':
            self.tmu.append([v for v in val])
        else:
            raise AsmError('simulator: cannot write ' + dst)
        return None

    def _cond(self, name):
        if name == 'always':
            return [True] * 16
        if name == 'never':
            return [False] * 16
        f = {'zs': self.z, 'zc': [not v for v in self.z], 'ns': self.n,
             'nc': [not v for v in self.n], 'cs': self.c, 'cc': [not v for v in self.c]}
        return list(f[name])

    @staticmethod
    def _alu_add(op, a, b):
        out, carry = [], []
        for x, y in zip(a, b):
            c = False
            if op == 'add':
                s = x + y
                r, c = s & M32, s > M32
            elif op == 'sub':
                r, c = (x - y) & M32, x < y
            elif op == 'shr':
                r = x >> (y & 31)
            elif op == 'asr':
                r = (_sext(x) >> (y & 31)) & M32
            elif op == 'ror':
                r = _ror(x, y)
            elif op == 'shl':
                r = (x << (y & 31)) & M32
            elif op == 'and_':
                r = x & y
            elif op == 'or_':
                r = x | y
            elif op == 'xor':
                r = x ^ y
            elif op == 'not_':
                r = ~x & M32
            elif op == 'min':
                r = x if _sext(x) < _sext(y) else y
            elif op == 'max':
                r = x if _sext(x) > _sext(y) else y
            elif op == 'nop':
                r = 0
            else:
                raise AsmError('simulator: add op ' + op)
            out.append(r)
            carry.append(c)
        return out, carry

    @staticmethod
    def _alu_mul(op, a, b):
        if op == 'v8min':
            return [sum(min((x >> s) & 255, (y >> s) & 255) << s for s in (0, 8, 16, 24))
                    for x, y in zip(a, b)]
        if op == 'mul24':
            return [((x & 0xffffff) * (y & 0xffffff)) & M32 for x, y in zip(a, b)]
        if op == 'nop':
            return [0] * 16
        raise AsmError('simulator: mul op ' + op)

    def run(self):
        insns = self.asm.insns
        pc = 0
        pending_branch = None  # (target, delay slots left)
        prev_writes = set()
        ending = None
        while True:
            if self.count >= self.max_steps:
                raise AsmError('simulator: step limit')
            i = insns[pc]
            self.count += 1
            writes = set()
            if i.kind == 'alu':
                cache = {}
                srcs = [i.add[2], i.add[3], i.mul[2], i.mul[3]]
                for s in srcs:
                    r = _reg(s) if isinstance(s, str) else None
                    if r and r in prev_writes:
                        raise AsmError('pc %d (%s): reads %s written by the previous '
                                       'instruction' % (pc, i.comment, s))
                if i.sig == 'ldtmu0':
                    self.acc[4] = list(self.mem.get(a, 0) for a in self.tmu.pop(0))
                av = [self._read(s, i, cache) for s in srcs]
                if i.add[0] != 'nop':
                    res, carry = self._alu_add(i.add[0], av[0], av[1])
                else:
                    res, carry = None, None
                mres = self._alu_mul(i.mul[0], av[2], av[3]) if i.mul[0] != 'nop' else None
                if i.sf and res is not None:
                    self.z = [v == 0 for v in res]
                    self.n = [bool(v & 0x80000000) for v in res]
                    self.c = carry
                if res is not None:
                    w = self._write(i.add[1], res, self._cond(i.cond_add))
                    if w:
                        writes.add(w)
                if mres is not None:
                    w = self._write(i.mul[1], mres, self._cond(i.cond_mul))
                    if w:
                        writes.add(w)
                if i.sig == 'thrend':
                    ending = 2
                    pc += 1
                    prev_writes = writes
                    continue
            elif i.kind == 'ldi':
                val = [i.value] * 16
                w = self._write(i.dst, val, [True] * 16)
                if w:
                    writes.add(w)
                if i.dst_mul != '-':
                    w = self._write(i.dst_mul, val, [True] * 16)
                    if w:
                        writes.add(w)
            elif i.kind == 'branch':
                c = i.cond
                taken = {'always': True, 'allz': all(self.z), 'allnz': not any(self.z),
                         'anyz': any(self.z), 'anynz': not all(self.z)}[c]
                if taken:
                    pending_branch = [self.asm.labels[i.target], 4]
            prev_writes = writes
            if ending is not None:
                ending -= 1
                if ending == 0:
                    return
            if pending_branch:
                pending_branch[1] -= 1
                if pending_branch[1] == 0:
                    pc = pending_branch[0]
                    pending_branch = None
                    continue
            pc += 1
