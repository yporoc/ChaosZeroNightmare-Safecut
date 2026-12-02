import ctypes
import ctypes.wintypes as WT
import hashlib
import os
import re
import time
from collections import Counter

from . import pe as _pe

K32 = ctypes.windll.kernel32
NT = ctypes.windll.ntdll
PS = ctypes.windll.psapi


def _P(f, rest, args):
    f.restype = rest
    f.argtypes = args
    return f


OpenProcess = _P(K32.OpenProcess, WT.HANDLE, [WT.DWORD, WT.BOOL, WT.DWORD])
ReadProcessMemory = _P(K32.ReadProcessMemory, WT.BOOL, [WT.HANDLE, ctypes.c_void_p, ctypes.c_void_p,
                                                         ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)])
VirtualQueryEx = _P(K32.VirtualQueryEx, ctypes.c_size_t, [WT.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t])
OpenThread = _P(K32.OpenThread, WT.HANDLE, [WT.DWORD, WT.BOOL, WT.DWORD])
GTD = _P(K32.GetThreadDescription, ctypes.c_long, [WT.HANDLE, ctypes.POINTER(ctypes.c_wchar_p)])
Snap = _P(K32.CreateToolhelp32Snapshot, WT.HANDLE, [WT.DWORD, WT.DWORD])
NtQIT = _P(NT.NtQueryInformationThread, ctypes.c_long, [WT.HANDLE, ctypes.c_int, ctypes.c_void_p,
                                                         WT.DWORD, ctypes.POINTER(WT.DWORD)])
EnumModules = _P(PS.EnumProcessModulesEx, WT.BOOL, [WT.HANDLE, ctypes.c_void_p, WT.DWORD,
                                                    ctypes.POINTER(WT.DWORD), WT.DWORD])
GetModInfo = _P(PS.GetModuleInformation, WT.BOOL, [WT.HANDLE, ctypes.c_void_p, ctypes.c_void_p, WT.DWORD])
GetModName = _P(PS.GetModuleBaseNameW, WT.UINT, [WT.HANDLE, ctypes.c_void_p, WT.LPWSTR, WT.DWORD])
QPath = _P(K32.QueryFullProcessImageNameW, WT.BOOL, [WT.HANDLE, WT.DWORD, WT.LPWSTR, ctypes.POINTER(WT.DWORD)])
GetModName = _P(PS.GetModuleFileNameExW, WT.DWORD, [WT.HANDLE, ctypes.c_void_p, WT.LPWSTR, WT.DWORD])


class MBI(ctypes.Structure):
    _fields_ = [('base', ctypes.c_void_p), ('alloc', ctypes.c_void_p), ('aprot', WT.DWORD),
                ('size', ctypes.c_size_t), ('state', WT.DWORD), ('prot', WT.DWORD), ('type', WT.DWORD)]


class MODI(ctypes.Structure):
    _fields_ = [('base', ctypes.c_void_p), ('size', WT.DWORD), ('entry', ctypes.c_void_p)]


class TE(ctypes.Structure):
    _fields_ = [('sz', WT.DWORD), ('cnt', WT.DWORD), ('tid', WT.DWORD), ('pid', WT.DWORD),
                ('basepri', ctypes.c_long), ('delta', ctypes.c_long), ('flags', WT.DWORD)]


TYPE = {0x20000: 'PRIVATE', 0x1000000: 'IMAGE', 0x40000: 'MAPPED'}


def prot(p):
    s = {1: 'CO', 2: 'RO', 4: 'RW', 8: 'WO', 16: 'X', 32: 'XR', 64: 'XRW', 128: 'XCO'}.get(p & 0xFF, hex(p & 0xFF))
    return s + ('|G' if p & 0x100 else '') + ('|NC' if p & 0x200 else '') + ('|WC' if p & 0x400 else '')


class Live:
    def __init__(self, pid):
        self.pid = pid
        self.h = OpenProcess(0x0410 | 0x0020 | 0x1000, False, pid)
        if not self.h:
            raise RuntimeError('OpenProcess(%d) 失败，错误码 %d' % (pid, ctypes.get_last_error()))
        buf = ctypes.create_unicode_buffer(4096)
        n = WT.DWORD(4096)
        QPath(self.h, 0, buf, ctypes.byref(n))
        self.path = buf.value
        self.mods = self._mods()
        self.base = next((b for b, e, nm in self.mods if nm.lower().endswith('.exe')), 0)

    def read(self, a, n):
        b = ctypes.create_string_buffer(n)
        g = ctypes.c_size_t(0)
        return b.raw[:g.value] if ReadProcessMemory(self.h, a, b, n, ctypes.byref(g)) else None

    def _mods(self):
        arr = (ctypes.c_void_p * 4096)()
        need = WT.DWORD(0)
        EnumModules(self.h, ctypes.byref(arr), ctypes.sizeof(arr), ctypes.byref(need), 0x03)
        nb = ctypes.create_unicode_buffer(260)
        out = []
        for i in range(need.value // 8):
            mi = MODI()
            GetModInfo(self.h, arr[i], ctypes.byref(mi), ctypes.sizeof(mi))
            GetModName(self.h, arr[i], nb, 260)
            out.append((int(mi.base or 0), int(mi.base or 0) + (mi.size or 0), os.path.basename(nb.value)))
        out.sort()
        return out

    def regions(self):
        addr, mbi = 0, MBI()
        while addr < 0x7FFFFFFFFFFF:
            if not VirtualQueryEx(self.h, addr, ctypes.byref(mbi), ctypes.sizeof(mbi)):
                return
            b, s = mbi.base or 0, mbi.size or 0x1000
            yield b, s, mbi.state, mbi.prot, mbi.type, mbi.alloc or 0
            addr = b + s

    def identity(self):
        d = dict(pid=self.pid, path=self.path, base=hex(self.base), modules=len(self.mods))
        if self.path and os.path.exists(self.path):
            fp = open(self.path, 'rb').read()
            d['disk_sha256'] = hashlib.sha256(fp).hexdigest()
            d['disk_size'] = len(fp)
            d['disk_mtime'] = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(os.path.getmtime(self.path)))
        c_ = ctypes.c_ulonglong(0)
        e_ = ctypes.c_ulonglong(0)
        k_ = ctypes.c_ulonglong(0)
        u_ = ctypes.c_ulonglong(0)
        if K32.GetProcessTimes(self.h, ctypes.byref(c_), ctypes.byref(e_), ctypes.byref(k_), ctypes.byref(u_)):
            d['created_utc'] = time.strftime('%Y-%m-%d %H:%M:%S',
                                             time.gmtime(c_.value / 10000000 - 11644473600))
        return d

    def ledger(self, ref, prof=None):
        import numpy as np
        pe = _pe.PE(ref)
        mine = []
        if prof:
            for e in prof['ents']:
                mine.append(('entry:' + e['id'], e['rva'], e['rva'] + e['n']))
            for b in prof['bds']:
                mine.append(('body_fill', b['lo'], b['hi']))
            mine.append(('blob_zero', prof['blob'][0], prof['blob'][1]))
            for z in prof.get('zeros', []):
                mine.append(('zero:' + z['id'], z['lo'], z['hi']))
            for pk in prof.get('pokes', []):
                mine.append(('poke:' + pk['id'], pk['rva'], pk['rva'] + len(pk['bytes'])))
            for s in prof['strs']:
                mine.append(('str_scrub', s, s + 40))
        rl = pe.reloc_targets()
        dirs = {}
        for i in (1, 6, 9, 10, 11, 12, 13):
            rva, sz = pe.dir(i)
            if rva:
                dirs[rva] = (rva, rva + max(sz, 0x4000), _pe.DIR[i])
        tot = Counter()
        unexplained = []
        for x in pe.sections:
            if not x['rs']:
                continue
            ln = min(x['vs'] or x['rs'], x['rs'])
            for c0 in range(0, ln, 4 << 20):
                n = min(4 << 20, ln - c0)
                m = self.read(self.base + x['va'] + c0, n)
                if m is None or len(m) < n:
                    tot['读失败'] += n
                    continue
                k = np.flatnonzero(np.frombuffer(m, np.uint8) !=
                                   np.frombuffer(ref[x['rp'] + c0:x['rp'] + c0 + n], np.uint8))
                if not len(k):
                    continue
                brk = np.flatnonzero(np.diff(k) > 1)
                s0 = 0
                for e in list(brk) + [len(k) - 1]:
                    a = x['va'] + c0 + int(k[s0])
                    b = x['va'] + c0 + int(k[e]) + 1
                    s0 = e + 1
                    cat = None
                    for nm, lo, hi in mine:
                        if a >= lo and b <= hi:
                            cat = nm
                            break
                    if cat is None:
                        for d in range(8):
                            if (a - d) in rl and b - d <= (a - d) + 8:
                                cat = '重定位'
                                break
                    if cat is None:
                        for lo, hi, nm in dirs.values():
                            if lo <= a and b <= hi:
                                cat = '加载器写:' + nm
                                break
                    if cat is None:
                        cat = '未解释@' + x['n'] if x['n'] != '.data' else '运行时数据(.data)'
                        if x['n'] != '.data':
                            unexplained.append((x['n'], a, b))
                    tot[cat] += b - a
        return dict(counts={k: v for k, v in tot.most_common()},
                    unexplained_ranges=len(unexplained),
                    unexplained_sample=[[x[0], hex(x[1]), hex(x[2])] for x in unexplained[:12]])

    def threads(self):
        snap = Snap(4, 0)
        te = TE()
        te.sz = ctypes.sizeof(te)
        tids = []
        if K32.Thread32First(snap, ctypes.byref(te)):
            while True:
                if te.pid == self.pid:
                    tids.append(te.tid)
                if not K32.Thread32Next(snap, ctypes.byref(te)):
                    break
        K32.CloseHandle(snap)
        names = Counter()
        starts = Counter()
        ok_seen = False
        in_blob = 0
        for t in tids:
            th = OpenThread(0x0040 | 0x0800, False, t)
            if not th:
                names['OpenThread失败'] += 1
                continue
            p = ctypes.c_wchar_p()
            GTD(th, ctypes.byref(p))
            names[p.value if p.value else '(未命名)'] += 1
            if p.value:
                ok_seen = True
            v = ctypes.c_void_p()
            g = WT.DWORD(0)
            if NtQIT(th, 9, ctypes.byref(v), 8, ctypes.byref(g)) == 0:
                a = v.value or 0
                nm = next((n for lo, hi, n in self.mods if lo <= a < hi), None)
                starts[nm or hex(a)] += 1
                if nm and nm.lower().endswith('.exe'):
                    in_blob += 1
            K32.CloseHandle(th)
        return dict(threads=len(tids), names=dict(names.most_common(12)),
                    start_modules=dict(starts.most_common(14)),
                    instrument_named_ok=ok_seen, in_main_exe_or_other=in_blob)

    def markers(self, keys):
        hits = Counter()
        where = {}
        addr = 0
        for b, s, st, pr, ty, al in self.regions():
            if st != 0x1000 or (pr & 0x104) == 0x104:
                continue
            for c0 in range(0, s, 4 << 20):
                n = min(4 << 20, s - c0)
                d = self.read(b + c0, n)
                if not d:
                    continue
                for k in keys:
                    for m in re.finditer(re.escape(k.encode()), d):
                        hits[k] += 1
                        where.setdefault(k, []).append('%s@%#x' % (TYPE.get(ty, hex(ty)), b + c0 + m.start()))
            addr = b + s
        return dict(counts=dict(hits.most_common()), sample={k: v[:4] for k, v in list(where.items())[:12]})

    def sysstubs(self):
        nm, lo = next((n, b) for b, e, n in self.mods if n == 'ntdll.dll'), 0
        base = next(b for b, e, n in self.mods if n == 'ntdll.dll')
        exp = open(os.path.join(os.environ.get('WINDIR', r'C:\Windows'), 'System32', 'ntdll.dll'), 'rb').read()
        try:
            pe = _pe.PE(exp)
        except Exception:
            return dict(error='本机 ntdll 解析失败')
                                         
        import pefile
        p = pefile.PE(data=exp, fast_load=True)
        p.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_EXPORT']])
        shapes = Counter()
        odd = []
        for e in p.DIRECTORY_ENTRY_EXPORT.symbols:
            if not e.name:
                continue
            t = e.name.decode('latin1')
            if not (t.startswith('Nt') or t.startswith('Zw')):
                continue
            d = self.read(base + e.address, 8)
            if not d:
                shapes['读不到'] += 1
                continue
            canon = d[:4] in (b'M\xc8\xb8', b'L\xc8\xb9') or (d[0] == 0x4c and d[1] == 0x8b and d[2] in (0xb9, 0xd1))
            shapes['规范' if canon else '非规范'] += 1
            if not canon:
                odd.append([t, d.hex(), '段=%s' % ('.text' if pe.sections and
                                                   pe.sections[0]['va'] <= e.address < pe.sections[0]['va'] + pe.sections[0]['vs'] else '-')])
        return dict(ntdll_base=hex(base), total=sum(shapes.values()), shapes=dict(shapes),
                    non_canonical=odd[:12])

    def execmem(self):
        xr = []
        pe_hdr = 0
        hi = []
        for b, s, st, pr, ty, al in self.regions():
            if st != 0x1000:
                continue
            if ty == 0x20000 and (pr & 0xFF) in (0x40, 0x20, 0x10):
                xr.append([hex(b), hex(s), prot(pr)])
                d = self.read(b, min(s, 0x1000)) or b''
                if d[:2] == b'MZ':
                    pe_hdr += 1
                if _pe.entropy(d) > 7.9:
                    hi.append([hex(b), hex(s), round(_pe.entropy(d), 4), prot(pr)])
        return dict(private_exec_regions=xr[:12], private_exec_count=len(xr),
                    pe_headers_in_private=pe_hdr, high_entropy_private=len(hi))

    def readability(self):
        tot = 0
        fails = Counter()
        b = ctypes.create_string_buffer(1)
        g = ctypes.c_size_t(0)
        for base, s, st, pr, ty, al in self.regions():
            if st != 0x1000:
                continue
            tot += 1
            if not ReadProcessMemory(self.h, base, b, 1, ctypes.byref(g)):
                fails['%s type=%s' % (prot(pr), TYPE.get(ty, hex(ty)))] += 1
        return dict(committed_regions=tot, failures=dict(fails.most_common(8)),
                    failed_total=sum(fails.values()))
