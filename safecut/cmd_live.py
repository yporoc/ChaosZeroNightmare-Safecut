import json
import os

from . import live as _L
from . import memory as _M
from . import profile as _profile


def register(sp):
    v = sp.add_parser('verify-live', help='活进程只读复核（七路证据）')
    v.add_argument('--pid', type=int, required=True)
    v.add_argument('--out', required=True)
    v.add_argument('--ref', help='逐节对账用的参照文件；不给就用进程自己的盘上文件')
    v.add_argument('--profile', help='给了就把"我的改动"登记区也算进归账')
    v.add_argument('--keys', help='逗号分隔的标记串，做全内存普查')
    v.add_argument('--sysstubs', action='store_true', help='普查 ntdll 的 Nt*/Zw* 桩形状')
    v.add_argument('--readability', action='store_true', help='逐区域首字节读并分箱')
    v.add_argument('--allow-ref-mismatch', dest='allow_ref_mismatch', action='store_true',
                   help='明知参照与进程不是同一颗仍要跑（默认拒绝）')
    v.add_argument('--expect-zero-unexplained', dest='expect_zero_unexplained', action='store_true',
                   help='有任何未解释区段就红退出')
    v.set_defaults(fn=cmd_verify_live)
    m = sp.add_parser('mem', help='内存通道：selftest / read / write / restore')
    m.add_argument('act', choices=['selftest', 'read', 'write', 'restore'])
    m.add_argument('--pid', type=int)
    m.add_argument('--addr', type=lambda x: int(x, 16))
    m.add_argument('--length', type=int, default=64)
    m.add_argument('--bytes', help='十六进制串，或 @文件 取字节')
    m.add_argument('--out', required=True)
    m.add_argument('--allow-live-write', dest='allow_live_write', action='store_true')
    m.add_argument('--unlock', action='store_true', help='写前 VirtualProtectEx 成 RWX（仅写通道）')
    m.add_argument('--log')
    m.set_defaults(fn=cmd_mem)


def cmd_verify_live(a):
    lv = _L.Live(a.pid)
    out = {}
    out['identity'] = lv.identity()
    print('== verify-live ==  pid=%d' % a.pid)
    for k, v in out['identity'].items():
        print('  %-12s %s' % (k, v))
    ref = None
    if a.ref:
        ref = open(a.ref, 'rb').read()
    elif os.path.exists(out['identity'].get('path', '')):
        ref = open(out['identity']['path'], 'rb').read()
    if ref:
        import hashlib
        got = hashlib.sha256(ref).hexdigest()
        want = out['identity'].get('disk_sha256')
        if want and got != want and not a.allow_ref_mismatch:
            raise SystemExit('REFUSE: 参照文件与进程镜像不是同一颗（参照 %s… 进程盘上 %s…）。'
                             '归账前需先核对镜像身份，否则差异分箱会失去约束；跨文件比较须显式加 --allow-ref-mismatch'
                             % (got[:16], want[:16]))
        prof = _profile.load(a.profile) if a.profile else None
        out['ledger'] = lv.ledger(ref, prof)
        print('  逐节归账   %s' % json.dumps(out['ledger']['counts'], ensure_ascii=False))
        print('             未解释区段=%d %s' % (out['ledger']['unexplained_ranges'],
              out['ledger']['unexplained_sample'][:4]))
    out['threads'] = lv.threads()
    print('  线程       %d 条  起点分布=%s' % (out['threads']['threads'],
          json.dumps(out['threads']['start_modules'], ensure_ascii=False)[:180]))
    print('             名字=%s  有名腿走过=%s' % (json.dumps(out['threads']['names'], ensure_ascii=False)[:160],
          out['threads']['instrument_named_ok']))
    keys = a.keys.split(',') if a.keys else []
    if keys:
        out['markers'] = lv.markers(keys)
        print('  标记串     命中=%s' % json.dumps(out['markers']['counts'], ensure_ascii=False))
        print('             样本=%s' % json.dumps(out['markers']['sample'], ensure_ascii=False)[:220])
    if a.sysstubs:
        out['sysstubs'] = lv.sysstubs()
        print('  syscall桩  %s' % json.dumps(out['sysstubs'], ensure_ascii=False)[:300])
    out['execmem'] = lv.execmem()
    print('  可执行内存 私有可执行区=%d 私有内存里的 MZ 头=%d 高熵私有块=%d' % (
        out['execmem']['private_exec_count'], out['execmem']['pe_headers_in_private'],
        out['execmem']['high_entropy_private']))
    print('             明细=%s' % json.dumps(out['execmem']['private_exec_regions'], ensure_ascii=False)[:160])
    if a.readability:
        out['readability'] = lv.readability()
        print('  可读性     已提交区=%d 首字节读失败=%d 分箱=%s' % (
            out['readability']['committed_regions'], out['readability']['failed_total'],
            json.dumps(out['readability']['failures'], ensure_ascii=False)[:200]))
    os.makedirs(os.path.abspath(a.out), exist_ok=True)
    p = os.path.join(a.out, 'live-%d.json' % a.pid)
    json.dump(out, open(p, 'w', encoding='utf-8'), ensure_ascii=False, indent=1)
    print('  报告       %s' % p)
    if a.expect_zero_unexplained and out.get('ledger', {}).get('unexplained_ranges', 0):
        raise SystemExit('REFUSE: 仍有未解释区段 %d 个，不能宣布"全部归账"' %
                         out['ledger']['unexplained_ranges'])


def cmd_mem(a):
    os.makedirs(os.path.abspath(a.out), exist_ok=True)
    if a.act == 'selftest':
        ok, detail = _M.selftest(a.out)
        print('自证腿(自己起的子进程 写→回读→还原): %s  %s' % (
            '通过' if ok else '不通过', json.dumps(detail, ensure_ascii=False, default=str)[:220]))
        if not ok:
            raise SystemExit('REFUSE: 内存写通道自证不通过，工具不许对外使用写能力')
        return
    if a.act == 'read':
        m = _M.Mem(a.pid)
        d = m.read(a.addr, a.length)
        if d is None:
            raise SystemExit('REFUSE: 读不到 %#x（区域不可读或不存在）' % a.addr)
        p = os.path.join(a.out, 'mem-%d-%x.bin' % (a.pid, a.addr))
        open(p, 'wb').write(d)
        print('pid=%d 读到 %d 字节 @%#x → %s  首16=%s' % (a.pid, len(d), a.addr, p, d[:16].hex()))
        m.close()
        return
    if a.act == 'write':
        if not a.allow_live_write:
            raise SystemExit('REFUSE: 写别人的进程必须显式给 --allow-live-write（本轮设计如此）')
        data = open(a.bytes[1:], 'rb').read() if a.bytes.startswith('@') else bytes.fromhex(a.bytes)
        ok, detail = _M.selftest(a.out)
        if not ok:
            raise SystemExit('REFUSE: 自证腿不通过，拒绝对外写: %s' % detail)
        m = _M.Mem(a.pid, writable=True)
        old = m.read(a.addr, len(data))
        if old is None:
            raise SystemExit('REFUSE: 目标地址 %#x 读不到，无法留撤销记录，不写' % a.addr)
        log = _M.write_log(a.out, dict(pid=a.pid, addr=hex(a.addr), old=old.hex(), new=data.hex(),
                                      unlock=bool(a.unlock)))
        m.write(a.addr, data, unlock=bool(a.unlock))
        print('已写 %d 字节 @%#x（先自证通过）；撤销记录=%s；`mem restore --log %s` 可还原' % (
            len(data), a.addr, log, log))
        m.close()
        return
    if a.act == 'restore':
        rec = json.load(open(a.log, encoding='utf-8'))
        ok, detail = _M.selftest(a.out)
        if not ok:
            raise SystemExit('REFUSE: 自证腿不通过: %s' % detail)
        m = _M.Mem(rec['pid'], writable=True)
        m.write(int(rec['addr'], 16), bytes.fromhex(rec['old']))
        print('已按 %s 还原 %d 字节到 %#x' % (os.path.basename(a.log), len(bytes.fromhex(rec['old'])),
                                            int(rec['addr'], 16)))
        m.close()
        return
    raise SystemExit('REFUSE: 未知动作 %s' % a.act)
