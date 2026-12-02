import ctypes
import ctypes.wintypes as WT
import json
import os
import struct
import subprocess
import sys
import time

K32 = ctypes.windll.kernel32


def _P(f, rest, args):
    f.restype = rest
    f.argtypes = args
    return f


OpenProcess = _P(K32.OpenProcess, WT.HANDLE, [WT.DWORD, WT.BOOL, WT.DWORD])
ReadProcessMemory = _P(K32.ReadProcessMemory, WT.BOOL, [WT.HANDLE, ctypes.c_void_p, ctypes.c_void_p,
                                                         ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)])
WriteProcessMemory = _P(K32.WriteProcessMemory, WT.BOOL, [WT.HANDLE, ctypes.c_void_p, ctypes.c_void_p,
                                                           ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)])
VirtualProtectEx = _P(K32.VirtualProtectEx, WT.BOOL, [WT.HANDLE, ctypes.c_void_p, ctypes.c_size_t,
                                                       WT.DWORD, ctypes.POINTER(WT.DWORD)])
CloseHandle = _P(K32.CloseHandle, WT.BOOL, [WT.HANDLE])
GetLastError = K32.GetLastError

RW = 0x0020 | 0x0008 | 0x0010 | 0x0400 | 0x1000                                                         
RO = 0x0010 | 0x0400 | 0x1000


class Mem:
    def __init__(self, pid, writable=False):
        self.pid = pid
        self.h = OpenProcess(RW if writable else RO, False, pid)
        if not self.h:
            raise RuntimeError('OpenProcess(%d)=%d' % (pid, GetLastError()))

    def read(self, a, n):
        b = ctypes.create_string_buffer(n)
        g = ctypes.c_size_t(0)
        if not ReadProcessMemory(self.h, a, b, n, ctypes.byref(g)):
            return None
        return b.raw[:g.value]

    def write(self, a, data, unlock=False):
        old = None
        if unlock:
            op = WT.DWORD(0)
            if not VirtualProtectEx(self.h, a, len(data), 0x40, ctypes.byref(op)):
                raise RuntimeError('VirtualProtectEx 失败 %d' % GetLastError())
        if not WriteProcessMemory(self.h, a, data, len(data), None):
            raise RuntimeError('WriteProcessMemory(%#x, %d B) 失败 %d' % (a, len(data), GetLastError()))
        back = self.read(a, len(data))
        if back != data:
            raise RuntimeError('写后回读不一致: %s != %s' % ((back or b'').hex(), data.hex()))
        return old

    def close(self):
        CloseHandle(self.h)


CHILD = (r"""
import ctypes, sys, time
buf = ctypes.create_string_buffer(b'BASELINE_MARKER_0123456789abcdef' * 4)
print('%d %#x' % (__import__('os').getpid(), ctypes.addressof(buf)), flush=True)
time.sleep(60)
""")


def selftest(outdir):
    pr = subprocess.Popen([sys.executable, '-c', CHILD], stdout=subprocess.PIPE, text=True,
                          encoding='utf-8', errors='replace')
    line = pr.stdout.readline().strip()
    if not line:
        return False, '子进程没报地址'
    pid_s, addr_s = line.split()
    pid, addr = int(pid_s), int(addr_s, 16)
    m = Mem(pid, writable=True)
    try:
        base = m.read(addr, 32)
        if base is None or b'BASELINE' not in base:
            return False, '读通道没拿到基线: %r' % (base,)
        probe = b'ZZSAFE_' + struct.pack('<Q', int(time.time()))[:6] + b'_END'
        m.write(addr, probe)
        after = m.read(addr, 32)
        m.write(addr, base)
        restored = m.read(addr, 32)
        ok = after[:len(probe)] == probe and restored == base
        os.makedirs(outdir, exist_ok=True)
        json.dump(dict(pid=pid, addr=hex(addr), baseline=base.hex(), wrote=probe.hex(),
                       after=after.hex(), restored_match=(restored == base), ok=ok),
                  open(os.path.join(outdir, 'mem-selftest.json'), 'w', encoding='utf-8'), indent=1)
        return ok, dict(baseline=base[:16].hex(), wrote=probe.hex(), after=after[:len(probe)].hex(),
                        restored=(restored == base))
    finally:
        m.close()
        pr.kill()
        pr.wait()


def write_log(outdir, rec):
    os.makedirs(outdir, exist_ok=True)
    p = os.path.join(outdir, 'writelog-%s.json' % time.strftime('%Y%m%d-%H%M%S'))
    json.dump(rec, open(p, 'w', encoding='utf-8'), indent=1)
    return p
