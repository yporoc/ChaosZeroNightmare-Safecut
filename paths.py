                       
import os
import sys

REPO = os.path.dirname(os.path.abspath(__file__))
LOCAL = os.path.join(REPO, 'local_paths.txt')
SAMPLES = os.path.join(REPO, 'local_samples.txt')


def app_dir():
    if getattr(sys, 'frozen', False):
        return os.path.dirname(os.path.abspath(sys.executable))
    return REPO


def profiles_dir():
    return os.path.join(app_dir(), 'profiles')


def default_out():
    return os.path.join(app_dir(), 'out') if getattr(sys, 'frozen', False)\
        else os.path.join(app_dir(), 'out', 'gui')


def engine_dir():
    if getattr(sys, 'frozen', False):
        return getattr(sys, '_MEIPASS', os.path.dirname(os.path.abspath(sys.executable)))
    try:
        import importlib.util
        sp = importlib.util.find_spec('safecut')
    except Exception:
        sp = None
    if sp and sp.origin and os.path.exists(sp.origin):
        return os.path.dirname(os.path.dirname(sp.origin))
    d = REPO
    while True:
                                                   
        for cand in (d, os.path.join(d, 'safecut')):
            if os.path.exists(os.path.join(cand, 'safecut', 'pe.py')):
                return cand
        p = os.path.dirname(d)
        if p == d:
            break
        d = p
    raise SystemExit('找不到 safecut 引擎目录（期望其下有 safecut/pe.py）。两条出路：'
                     '在解包根目录跑 python -m pip install . ，或把引擎所在目录加进 PYTHONPATH。')


def candidates():
    out = []
    v = os.environ.get('CZN_GAME_EXE')
    if v:
        out.append(v)
    if os.path.exists(LOCAL):
        for line in open(LOCAL, encoding='utf-8'):
            line = line.strip()
            if line and not line.startswith('#'):
                out.append(line)
    return [p for p in out if p]


def game_exe():
    for p in candidates():
        if os.path.exists(p):
            return p
    return ''


def factory_original():
    g = game_exe()
    if not g:
        return ''
    for suf in ('.1', '.orig', '.bak'):
        if os.path.exists(g + suf):
            return g + suf
    return ''


def write_local(paths):
    with open(LOCAL, 'w', encoding='utf-8') as f:
        f.write('# 本机路径登记，不随包分发\n')
        for p in paths:
            f.write(p + '\n')


def blueprint():
    v = os.environ.get('CZN_BLUEPRINT')
    if v and os.path.exists(v):
        return v
    d = os.path.join(os.path.dirname(REPO), 'ssr-stove-shield.exe.exe')
    return d if os.path.exists(d) else (v or '')


def samples():
    out = []
    if os.path.exists(SAMPLES):
        for line in open(SAMPLES, encoding='utf-8'):
            line = line.strip()
            if line and not line.startswith('#') and os.path.exists(line):
                out.append(line)
    return out
