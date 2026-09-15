# -*- coding: utf-8 -*-
"""
简单鹤外挂 for 豆包输入法 (jd_helper) v7 —— 透传版（回归可用形态）
=====================================================================
豆包一个字节都不动。外挂在键盘上旁听，平时只看不动：

    打任何字：字母原样送给豆包 —— 豆包照常组码、照常弹候选、候选 UI 全程正常
    裁决键（空格 / 1 2 3 / ; / '）落下的瞬间才出手：
        该出固定词 → 吞掉这个键，代你发几个退格清掉豆包的组码，再把固定词打进输入框
        不该出     → 这个键原样放行，豆包爱怎么处理怎么处理

裁决矩阵（n = 已缓冲的字母个数）：
    n       空格          1 / 2 / 3        ;            '
    ----------------------------------------------------------------
    1~2     码表①选      码表①②③选      码表②选      码表③选
    3       码表①选      豆包             豆包          豆包
    4       豆包          豆包             码表②选      码表③选
   >=5      豆包          豆包             豆包          豆包
    （3 键空格出固定词；4 键空格归豆包 —— 豆包自己的 AI 候选更懂上下文）

只在中文态介入：每次裁决实时查前台窗口的真实 IME 转换模式
(ImmGetDefaultIMEWnd + WM_IME_CONTROL/IMC_GETCONVERSIONMODE)，
英文态 100% 透传。查询失败一律按中文处理。没有开关：挂上即生效，想停就退出进程。

上屏方式 COMMIT_MODE：
    'paste'  = 剪贴板 + Ctrl+V（默认）。Chromium/Electron 应用（ZCode、Electron 聊天框）
               在 IME 组合态未结束时会把注入的 Unicode 字符吞掉（先出现再消失），
               粘贴走应用自身的处理管线，不受影响。
    'direct' = SendInput Unicode 直发（部分终端/原生控件上更稳）。

安全：所有 API 显式 64 位原型（历史上漏 argtypes 导致过指针截断 → 全局键盘卡死）；
      回调异常有保险丝，超限自动摘钩退出，输入管线立刻恢复。
"""

import ctypes
import os
import sys
import threading
import time
import traceback
from ctypes import wintypes

# ---------------- 配置 ----------------
# 词表跟着程序走：优先用同目录下的 `简单鹤*.txt`，找不到才回退到安装目录。
# 这样整个文件夹可以拷到任何机器/任何路径直接用。
#   · 源码运行 (.pyw)      -> 脚本所在目录
#   · PyInstaller 打包(exe) -> exe 所在目录
#     ⚠ onefile 模式下 __file__ 指向临时解压目录(_MEIxxxx)，绝不能用它找词表。
if getattr(sys, 'frozen', False):
    _HERE = os.path.dirname(os.path.abspath(sys.executable))
else:
    _HERE = os.path.dirname(os.path.abspath(__file__))


def _resource_dir():
    """打包后 PyInstaller 解出来的资源目录；源码运行就是脚本目录。"""
    return getattr(sys, '_MEIPASS', None) or _HERE


def _scan_dicts(d):
    out = []
    try:
        for fn in sorted(os.listdir(d)):
            if fn.lower().endswith('.txt') and '简单鹤' in fn:
                out.append(os.path.join(d, fn))
    except OSError:
        pass
    return out


def _find_dict():
    """按优先级找词表：

    ① 程序**旁边**放的 `简单鹤*.txt`  —— 用户想换词表就放这儿，优先
    ② exe **内嵌**的那份              —— 打包时塞进去的，所以单发一个 exe 也能用
    ③ 安装目录                        —— 本机开发兜底
    """
    cands = _scan_dicts(_HERE)
    rd = _resource_dir()
    if rd != _HERE:
        cands += _scan_dicts(rd)
    cands.append(r'C:\Program Files\DoubaoIME\简单鹤词库\简单鹤V9.3.0.txt')
    for p in cands:
        if os.path.exists(p):
            return p
    return cands[0] if cands else '简单鹤V9.3.0.txt'


DICT_PATH = _find_dict()
MAX_CODE_LEN = 4           # 简单鹤码最长 4 键
MIN_CODE_LEN = 1           # 空格裁决的最小编码长度
SPACE_MAX_LEN = 3          # 空格只在 1~3 键裁决；4 键空格归豆包
DIGIT_MAX_LEN = 2          # 数字 1/2/3 只在 1~2 键时选码表
SEMI_LEN_OK = (1, 2, 4)    # ; ' 在 1/2/4 键时选码表②③
COMMIT_MODE = 'direct'     # 'direct' 直发（默认，非粘贴）/ 'paste' 剪贴板粘贴
COMMIT_PRE_BS_DELAY = 0.05    # 退格后、粘贴前的间隔（留足时间让输入法彻底收起组合态）
COMMIT_POST_DELAY = 0.03      # 粘贴后的观察间隔
BACKSPACE_GAP = 0.012         # 逐对退格之间的间隙（防止批量退格在应用队列里滞留）

# ★ 剪贴板借用相关的两个时间参数（修"粘出旧剪贴板内容"那个 bug 用的，别乱调小）
# CLIP_SETTLE 只在"两次命中固定词间隔 < 120ms"时才真的生效等待；人手打字一般 200ms+
# 才有一次命中，所以平时零延迟，只在最快的那种连打里才垫一下，换正确性。
CLIP_SETTLE = 0.12            # 两次粘贴最小间隔：保证上一次 Ctrl+V 已被目标读走
CLIP_RESTORE_DELAY = 2.5      # 最后一次粘贴之后过这么久，才把剪贴板还给用户

# ---------------- 设置文件（给用户改的，不用动代码） ----------------
CONFIG_FILE = '设置.txt'      # 放在程序旁边；改完重启外挂生效
CONFIG_FOUND = None           # 实际读到的配置文件路径（None = 没找到，用默认）

_CFG_KEYS = {
    '上屏方式': 'commit_mode',
    '粘贴最小间隔': 'clip_settle',
    '还原延迟': 'clip_restore_delay',
}


def _parse_config(text):
    """把 `键 = 值` 文本解析成 {规范键: 原始值}。`#` 开头和空行忽略。"""
    out = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith('#') or line.startswith(';'):
            continue
        if '=' not in line:
            continue
        k, v = line.split('=', 1)
        k, v = k.strip(), v.strip()
        canon = _CFG_KEYS.get(k)
        if canon:
            out[canon] = v
    return out


def _apply_config(cfg):
    """把解析结果落到全局参数上。非法值一律忽略，保持默认。"""
    global COMMIT_MODE, CLIP_SETTLE, CLIP_RESTORE_DELAY
    v = cfg.get('commit_mode')
    if v in ('paste', 'direct'):
        COMMIT_MODE = v
    for key, cur in (('clip_settle', CLIP_SETTLE),
                     ('clip_restore_delay', CLIP_RESTORE_DELAY)):
        if key not in cfg:
            continue
        try:
            num = float(cfg[key])
        except ValueError:
            continue
        if num < 0:
            continue
        if key == 'clip_settle':
            CLIP_SETTLE = num
        else:
            CLIP_RESTORE_DELAY = num


def _load_config():
    """读程序旁边的 设置.txt。文件不存在就静默用默认值。"""
    global CONFIG_FOUND
    path = os.path.join(_HERE, CONFIG_FILE)
    if not os.path.exists(path):
        return
    try:
        with open(path, 'r', encoding='utf-8-sig') as f:
            _apply_config(_parse_config(f.read()))
        CONFIG_FOUND = path
    except Exception as e:
        try:
            log('设置文件读取失败: %r' % e)
        except Exception:
            pass
RELOAD_SECS = 2            # 词库热重载检查间隔
BUF_TIMEOUT = 4.0          # 缓冲超时（秒）
EXCEPTION_LIMIT = 20       # 回调异常保险丝
DEBUG = False              # True = 逐键诊断日志
LOG_PATH = os.environ.get('TEMP', '') or '.'
if not os.path.isdir(LOG_PATH):
    LOG_PATH = os.path.dirname(os.path.abspath(__file__))
LOG_PATH = os.path.join(LOG_PATH, 'jd_helper.log')

# ---------------- 常量 ----------------
WH_KEYBOARD_LL = 13
WM_KEYDOWN, WM_KEYUP = 0x0100, 0x0101
WM_SYSKEYDOWN = 0x0104
LLKHF_INJECTED = 0x10
VK_BACK, VK_RETURN, VK_SHIFT, VK_CONTROL, VK_MENU, VK_ESCAPE, VK_SPACE = \
    0x08, 0x0D, 0x10, 0x11, 0x12, 0x1B, 0x20
VK_V = 0x56
VK_CAPITAL = 0x14
KEYEVENTF_UNICODE, KEYEVENTF_KEYUP = 0x0004, 0x0002

WM_IME_CONTROL = 0x021
IMC_GETCONVERSIONMODE = 0x001
IME_CMODE_NATIVE = 0x0001
SMTO_ABORTIFHUNG = 0x0002
LANGID_CHS = 0x0804

user32 = ctypes.WinDLL('user32', use_last_error=True)
kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
imm32 = ctypes.WinDLL('imm32', use_last_error=True)

HOOKPROC = ctypes.WINFUNCTYPE(ctypes.c_ssize_t, ctypes.c_int, wintypes.WPARAM, wintypes.LPARAM)
user32.SetWindowsHookExW.restype = ctypes.c_ssize_t
user32.SetWindowsHookExW.argtypes = [ctypes.c_int, HOOKPROC, wintypes.HINSTANCE, wintypes.DWORD]
user32.UnhookWindowsHookEx.restype = wintypes.BOOL
user32.UnhookWindowsHookEx.argtypes = [ctypes.c_ssize_t]
user32.CallNextHookEx.restype = ctypes.c_ssize_t
user32.CallNextHookEx.argtypes = [ctypes.c_ssize_t, ctypes.c_int,
                                  wintypes.WPARAM, wintypes.LPARAM]
user32.GetForegroundWindow.restype = wintypes.HWND
user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
user32.GetWindowThreadProcessId.restype = wintypes.DWORD
user32.GetKeyboardLayout.argtypes = [wintypes.DWORD]
user32.GetKeyboardLayout.restype = ctypes.c_size_t
user32.SendMessageTimeoutW.argtypes = [wintypes.HWND, wintypes.UINT, ctypes.c_size_t,
                                       ctypes.c_ssize_t, wintypes.UINT, wintypes.UINT,
                                       ctypes.POINTER(ctypes.c_ssize_t)]
user32.SendMessageTimeoutW.restype = ctypes.c_ssize_t
user32.SendInput.argtypes = [wintypes.UINT, ctypes.c_void_p, ctypes.c_int]
user32.MapVirtualKeyW.argtypes = [wintypes.UINT, wintypes.UINT]
user32.MapVirtualKeyW.restype = wintypes.UINT
user32.GetAsyncKeyState.argtypes = [ctypes.c_int]
user32.GetAsyncKeyState.restype = ctypes.c_short
kernel32.CreateMutexW.restype = wintypes.HANDLE
imm32.ImmGetDefaultIMEWnd.argtypes = [wintypes.HWND]
imm32.ImmGetDefaultIMEWnd.restype = wintypes.HWND


def log(msg):
    try:
        with open(LOG_PATH, 'a', encoding='utf-8') as f:
            f.write(time.strftime('[%m-%d %H:%M:%S] ') + msg + '\n')
    except Exception:
        pass


# 设置文件在这里生效（要等 log 已定义，失败时才写得出日志）
_load_config()


# ---------------- 真实中英态查询 ----------------
_ime_log_at = 0.0


def _ime_trace(**kw):
    """把一次中英判定的现场节流写日志（1 秒一条），排查"英文态仍介入"用。"""
    global _ime_log_at
    import time as _t
    now = _t.monotonic()
    if now - _ime_log_at < 1.0:
        return
    _ime_log_at = now
    try:
        log('[中英判定] caps=%s shift=%s 结论=%s %s'
            % (kw.get('caps', 0), kw.get('shift', 0),
               '中文(介入)' if kw['verdict'] else '英文(放行)', kw.get('extra', '')))
    except Exception:
        pass


def ime_chinese():
    """前台窗口的 IME 现在是不是中文态。查询失败一律按中文处理（不误伤中文输入）。
    ★ 物理键兜底：豆包这类输入法的 Shift/CapsLock 中英切换未必反映到标准 IME
    转换模式（Imm 查询到的可能一直是中文），所以先在物理层判英文：按住 Shift、
    或 Caps Lock 已锁定 = 英文/大写输入，直接不介入。"""
    caps = user32.GetKeyState(VK_CAPITAL) & 1
    shift = bool(user32.GetAsyncKeyState(VK_SHIFT) & 0x8000)
    if caps:
        _ime_trace(caps=caps, shift=shift, verdict=False, extra='CapsLock 锁定')
        return False
    if shift:
        _ime_trace(caps=caps, shift=shift, verdict=False, extra='Shift 按住')
        return False
    try:
        hwnd = user32.GetForegroundWindow()
        if not hwnd:
            _ime_trace(caps=caps, shift=shift, verdict=True, extra='无前台窗口')
            return True
        pid = wintypes.DWORD()
        tid = user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        hkl = user32.GetKeyboardLayout(tid)
        if (hkl & 0xFFFF) != LANGID_CHS:
            _ime_trace(caps=caps, shift=shift, verdict=False,
                       extra='布局 0x%X 非中文' % (hkl & 0xFFFF))
            return False                       # 键盘布局不是中文 → 不介入
        ime_wnd = imm32.ImmGetDefaultIMEWnd(hwnd)
        if not ime_wnd:
            _ime_trace(caps=caps, shift=shift, verdict=True, extra='取不到 IME 窗口')
            return True
        out = ctypes.c_ssize_t(0)
        r = user32.SendMessageTimeoutW(ime_wnd, WM_IME_CONTROL, IMC_GETCONVERSIONMODE,
                                       0, SMTO_ABORTIFHUNG, 80, ctypes.byref(out))
        if not r:
            _ime_trace(caps=caps, shift=shift, verdict=True, extra='IME 查询无响应')
            return True                        # 查询没答上来 → 当作中文
        cn = bool(out.value & IME_CMODE_NATIVE)
        _ime_trace(caps=caps, shift=shift, verdict=cn,
                   extra='hkl=0x%08X ime=0x%X mode=0x%X' % (hkl, ime_wnd, out.value))
        return cn
    except Exception:
        _ime_trace(caps=caps, shift=shift, verdict=True, extra='异常')
        return True


def _mods_down():
    """Ctrl / Alt / Win 是否按下（低级钩子里左 Ctrl 是 0xA2，不能靠 vk 判断）。"""
    try:
        for v in (VK_CONTROL, VK_MENU, 0x5B, 0x5C):
            if user32.GetAsyncKeyState(v) & 0x8000:
                return True
    except Exception:
        pass
    return False


# ---------------- 词表 ----------------
TABLE_ALL = {}          # code -> [词1, 词2, 词3, ...]（行序=优先级）
TABLE_LOCK = threading.Lock()
TABLE_READY = False


def load_table():
    global TABLE_ALL, TABLE_READY
    t = {}
    try:
        with open(DICT_PATH, 'r', encoding='utf-8') as f:
            for line in f:
                parts = line.rstrip('\r\n').split('\t')
                if len(parts) != 2:
                    continue
                word, code = parts
                if not code:
                    continue
                lst = t.setdefault(code, [])
                if len(lst) < 9:
                    lst.append(word)
    except Exception as e:
        log('词表加载失败: %r' % e)
        _warn_dict_missing()
        return
    with TABLE_LOCK:
        TABLE_ALL = t
        TABLE_READY = True
    log('词表加载完成: %d 码' % len(t))


def watch_reload():
    try:
        mt = os.path.getmtime(DICT_PATH)
    except OSError:
        mt = 0
    while True:
        time.sleep(RELOAD_SECS)
        try:
            m2 = os.path.getmtime(DICT_PATH)
            if m2 != mt:
                mt = m2
                log('检测到词库变更，重载...')
                load_table()
        except OSError:
            pass


def _warn_dict_missing():
    """词表读不到 -> 弹框告诉用户。

    窗口程序没有界面，静默失效是最糟的结果：用户会以为"双击了但没反应"。
    源码运行时不弹（开发时看日志就够了）。
    """
    if not getattr(sys, 'frozen', False):
        return
    if _warn_missing_done[0]:
        return
    _warn_missing_done[0] = True
    try:
        user32.MessageBoxW(None,
                           '找不到词表文件，简单鹤外挂无法工作。\n\n'
                           '请把「简单鹤V9.3.0.txt」和本程序放在同一个文件夹里，\n'
                           '或改用带词表的完整压缩包。\n\n'
                           '当前查找路径：\n%s' % DICT_PATH,
                           '简单鹤外挂', 0x10)      # MB_ICONERROR
    except Exception:
        pass


_warn_missing_done = [False]


def table_get(code):
    with TABLE_LOCK:
        return TABLE_ALL.get(code)


# ---------------- SendInput ----------------
class KEYBDINPUT(ctypes.Structure):
    _fields_ = [('wVk', wintypes.WORD), ('wScan', wintypes.WORD),
                ('dwFlags', wintypes.DWORD), ('time', wintypes.DWORD),
                ('dwExtraInfo', ctypes.POINTER(wintypes.ULONG))]


class INPUTUNION(ctypes.Union):
    _fields_ = [('ki', KEYBDINPUT), ('pad', ctypes.c_ubyte * 32)]


class INPUT(ctypes.Structure):
    _anonymous_ = ('u',)
    _fields_ = [('type', wintypes.DWORD), ('u', INPUTUNION)]


def send_keys_batch(events):
    """events: [(vk, scan, flags), ...] 一次 SendInput 批量发出（原子，无竞态窗口）。"""
    if not events:
        return
    arr = (INPUT * len(events))()
    for i, (vk, scan, fl) in enumerate(events):
        arr[i].type = 1
        if vk is not None:
            arr[i].ki.wVk = vk
        if scan is not None:
            arr[i].ki.wScan = scan
        arr[i].ki.dwFlags = fl
    user32.SendInput(len(arr), ctypes.byref(arr), ctypes.sizeof(INPUT))


def send_backspaces(n, gap=BACKSPACE_GAP):
    """逐对退格（down+up）+ 短间隙：让输入法逐字处理，避免批量退格在
    应用队列里滞留、紧接的粘贴被后来到达的退格误删或吞掉。"""
    for _ in range(n):
        send_keys_batch([(VK_BACK, None, 0), (VK_BACK, None, KEYEVENTF_KEYUP)])
        time.sleep(gap)


def send_text(s):
    """Unicode 直发（只用于固定词与中文标点补发）。"""
    ev = []
    for c in s:
        ev.append((None, ord(c), KEYEVENTF_UNICODE))
        ev.append((None, ord(c), KEYEVENTF_UNICODE | KEYEVENTF_KEYUP))
    send_keys_batch(ev)


# ---------------- 剪贴板 ----------------
CF_UNICODETEXT = 13
GMEM_MOVEABLE = 0x0002

user32.OpenClipboard.argtypes = [wintypes.HWND]
user32.OpenClipboard.restype = wintypes.BOOL
user32.GetClipboardData.argtypes = [wintypes.UINT]
user32.GetClipboardData.restype = wintypes.HANDLE
user32.SetClipboardData.argtypes = [wintypes.UINT, wintypes.HANDLE]
user32.SetClipboardData.restype = wintypes.HANDLE
kernel32.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
kernel32.GlobalAlloc.restype = wintypes.HANDLE
kernel32.GlobalLock.argtypes = [wintypes.HANDLE]
kernel32.GlobalLock.restype = ctypes.c_void_p
kernel32.GlobalUnlock.argtypes = [wintypes.HANDLE]


def clip_get():
    for _ in range(6):
        try:
            if user32.OpenClipboard(None):
                try:
                    h = user32.GetClipboardData(CF_UNICODETEXT)
                    if not h:
                        return None
                    p = kernel32.GlobalLock(h)
                    if not p:
                        return None
                    try:
                        return ctypes.wstring_at(p)
                    finally:
                        kernel32.GlobalUnlock(h)
                finally:
                    user32.CloseClipboard()
        except Exception:
            pass
        time.sleep(0.012)
    return None


def clip_set(s):
    for _ in range(6):
        try:
            if user32.OpenClipboard(None):
                try:
                    user32.EmptyClipboard()
                    raw = s.encode('utf-16-le') + b'\x00\x00'
                    h = kernel32.GlobalAlloc(GMEM_MOVEABLE, len(raw))
                    if not h:
                        return False
                    p = kernel32.GlobalLock(h)
                    ctypes.memmove(p, raw, len(raw))
                    kernel32.GlobalUnlock(h)
                    user32.SetClipboardData(CF_UNICODETEXT, h)
                    return True
                finally:
                    user32.CloseClipboard()
        except Exception:
            pass
        time.sleep(0.012)
    return False


# ---------------- 上屏 ----------------
# ★ 剪贴板借用的三个竞态点（历史 bug：偶尔把剪贴板里的旧内容打上屏）
#   Ctrl+V 只是"把按键排进目标窗口的队列"，目标什么时候真去读剪贴板是不确定的。
#   于是：① 连续快打时**绝不中途还原**剪贴板（一还原就会粘出旧内容）
#         ② 要还原就还原**用户最初的原始内容**，绝不能被中间态污染成"上一个词"
#         ③ 两次粘贴之间留最小间隔，先让上一次 Ctrl+V 被消费掉
_clip_lock = threading.Lock()
_clip_ours = None           # 我们最后写进剪贴板的词；None = 当前没占用
_clip_orig = None           # 占用之前用户自己的剪贴板内容
_clip_orig_valid = False
_clip_restore_at = 0.0      # 计划还原时刻（每次新粘贴都往后推）
_clip_last_paste = 0.0      # 上一次发出 Ctrl+V 的时刻


def _send_ctrl_v():
    send_keys_batch([(VK_CONTROL, None, 0), (VK_V, None, 0),
                     (VK_V, None, KEYEVENTF_KEYUP),
                     (VK_CONTROL, None, KEYEVENTF_KEYUP)])


def _clip_remember_orig():
    """占用剪贴板前记下用户原本的内容。

    判据：当前内容**不等于我们自己写的词**，才认定它是用户的原始内容。
    这样连续快打时，第二次不会把"上一个词"误记成原始内容。
    """
    global _clip_orig, _clip_orig_valid
    cur = clip_get()
    if cur != _clip_ours:
        _clip_orig = cur
        _clip_orig_valid = True


def clip_restore_step():
    """检查一次要不要把剪贴板还给用户。返回 True = 这次真的还原了。

    规则：最后一次粘贴之后满 CLIP_RESTORE_DELAY 秒才还原；期间只要又有新粘贴，
    时刻就往后推 —— 所以连续打字的过程中剪贴板一直是我们占着，不会被还原出旧内容。
    """
    global _clip_ours, _clip_orig_valid
    with _clip_lock:
        if _clip_ours is None or time.time() < _clip_restore_at:
            return False
        cur = clip_get()
        if cur != _clip_ours:
            # 用户在这期间自己复制了东西 -> 别覆盖他
            log('剪贴板已被用户改动，放弃还原')
        elif _clip_orig_valid and _clip_orig is not None:
            clip_set(_clip_orig)
            log('剪贴板已还原')
        _clip_ours = None
        _clip_orig_valid = False
        return True


def clip_restore_loop():
    while True:
        time.sleep(0.25)
        try:
            clip_restore_step()
        except Exception:
            pass


def commit_sync(word, nback):
    """把固定词上屏：先退格 nback 下清掉豆包的组码，再输出 word。

    在低级钩子回调里同步调用；用 _clip_lock 串行化，保证两次 commit 不交叠。
    """
    global _clip_ours, _clip_restore_at, _clip_last_paste
    if COMMIT_MODE == 'paste':
        with _clip_lock:
            # ① 先等上一次粘贴过安全期（此刻剪贴板里还是上一次的词，尚未被改）
            gap = _clip_last_paste + CLIP_SETTLE - time.time()
            if gap > 0:
                time.sleep(gap)

            # ② 记原始内容 + 写入本次的词
            try:
                _clip_remember_orig()
                ok = clip_set(word)
            except Exception:
                ok = False
            if ok:
                _clip_ours = word
                send_backspaces(nback)
                time.sleep(COMMIT_PRE_BS_DELAY)
                _send_ctrl_v()
                _clip_last_paste = time.time()
                time.sleep(COMMIT_POST_DELAY)
                _clip_restore_at = time.time() + CLIP_RESTORE_DELAY   # 不断被推迟
                log('上屏(粘贴): %s (退格%d)' % (word, nback))
                return
            log('剪贴板不可用，降级为直发')
    send_backspaces(nback)
    time.sleep(COMMIT_PRE_BS_DELAY)
    send_text(word)
    log('上屏(直发): %s (退格%d)' % (word, nback))


# ---------------- 状态 ----------------
state_lock = threading.Lock()
buf = []
buf_time = 0.0
last_fg = 0
err_count = 0
HOOK_HANDLE = 0


class KBDLLHOOKSTRUCT(ctypes.Structure):
    _fields_ = [('vkCode', wintypes.DWORD), ('scanCode', wintypes.DWORD),
                ('flags', wintypes.DWORD), ('time', wintypes.DWORD),
                ('dwExtraInfo', ctypes.POINTER(wintypes.ULONG))]


def buf_push(c):
    global buf_time
    with state_lock:
        buf.append(c)
        buf_time = time.time()


def buf_pop():
    with state_lock:
        if buf:
            buf.pop()
            return True
        return False


def buf_get():
    """取缓冲（超时自动清空）。"""
    global buf
    with state_lock:
        if buf and time.time() - buf_time > BUF_TIMEOUT:
            buf = []
        return list(buf)


def buf_clear():
    global buf, buf_time
    with state_lock:
        buf = []
        buf_time = 0.0


def hook_proc(nCode, wParam, lParam):
    global err_count
    try:
        return _hook_inner(nCode, wParam, lParam)
    except Exception:
        err_count += 1
        if err_count == 1 or err_count % 20 == 0:
            try:
                log('钩子异常(%d): %s' % (err_count, traceback.format_exc()[-500:]))
            except Exception:
                pass
        if err_count >= EXCEPTION_LIMIT:
            log('异常超过保险丝阈值，自动摘钩退出，保护键盘')
            try:
                if HOOK_HANDLE:
                    user32.UnhookWindowsHookEx(HOOK_HANDLE)
            except Exception:
                pass
            os._exit(1)
        try:
            return user32.CallNextHookEx(HOOK_HANDLE, nCode, wParam, lParam)
        except Exception:
            return 0


def _hook_inner(nCode, wParam, lParam):
    global last_fg
    kb = ctypes.cast(lParam, ctypes.POINTER(KBDLLHOOKSTRUCT)).contents
    if kb.flags & LLKHF_INJECTED:
        return user32.CallNextHookEx(HOOK_HANDLE, nCode, wParam, lParam)
    if wParam not in (WM_KEYDOWN, WM_SYSKEYDOWN):
        return user32.CallNextHookEx(HOOK_HANDLE, nCode, wParam, lParam)

    vk = kb.vkCode

    fg = user32.GetForegroundWindow()
    if fg != last_fg:
        buf_clear()
    last_fg = fg

    # 修饰键一律透传（Ctrl+C / Alt+Tab / Shift+A … 一律不碰）
    if vk in (VK_CONTROL, VK_MENU, VK_SHIFT, 0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0x5B, 0x5C):
        return user32.CallNextHookEx(HOOK_HANDLE, nCode, wParam, lParam)

    if DEBUG:
        log('key %02X buf=%s' % (vk, ''.join(buf_get())))

    # ================= 字母：只记录，原样透传给豆包（候选 UI 正常的关键） =================
    if 0x41 <= vk <= 0x5A:
        if _mods_down():                 # Ctrl+C / Alt+F4 这类：不算码，清缓冲放行
            buf_clear()
            return user32.CallNextHookEx(HOOK_HANDLE, nCode, wParam, lParam)
        buf_push(chr(vk + 32))
        return user32.CallNextHookEx(HOOK_HANDLE, nCode, wParam, lParam)
    if vk == VK_BACK:
        buf_pop()
        return user32.CallNextHookEx(HOOK_HANDLE, nCode, wParam, lParam)

    # ================= 裁决类按键：先查真实中英态，中文态才介入 =================
    cn = ime_chinese()
    if not cn:
        return user32.CallNextHookEx(HOOK_HANDLE, nCode, wParam, lParam)

    if vk == VK_SPACE:
        b = buf_get()
        code = ''.join(b)
        n = len(b)
        buf_clear()
        word = None
        if TABLE_READY and MIN_CODE_LEN <= n <= SPACE_MAX_LEN:
            cands = table_get(code)
            word = cands[0] if cands else None
        if word:
            log('空格裁决 code=%r -> %s (退格%d)' % (code, word, n))
            commit_sync(word, n)
            return 1                                  # 吞掉空格
        return user32.CallNextHookEx(HOOK_HANDLE, nCode, wParam, lParam)

    if 0x31 <= vk <= 0x33:                            # 1 / 2 / 3
        b = buf_get()
        n = len(b)
        if table_ready_or_false() and MIN_CODE_LEN <= n <= DIGIT_MAX_LEN:
            cands = table_get(''.join(b))
            if cands:
                k = vk - 0x30
                buf_clear()
                if len(cands) >= k:
                    log('数字选位 code=%r -> %s (第%d选, 退格%d)'
                        % (''.join(b), cands[k - 1], k, n))
                    commit_sync(cands[k - 1], n)
                else:
                    log('数字选位 code=%r 无第%d选 -> 忽略' % (''.join(b), k))
                return 1
        return user32.CallNextHookEx(HOOK_HANDLE, nCode, wParam, lParam)

    if vk in (0xBA, 0xDE):                            # ; = ②选   ' = ③选
        b = buf_get()
        n = len(b)
        if table_ready_or_false() and n in SEMI_LEN_OK:
            cands = table_get(''.join(b))
            if cands:
                k = 2 if vk == 0xBA else 3
                buf_clear()
                if len(cands) >= k:
                    log('标点选位 code=%r -> %s (第%d选, 退格%d)'
                        % (''.join(b), cands[k - 1], k, n))
                    commit_sync(cands[k - 1], n)
                else:
                    log('标点选位 code=%r 无第%d选 -> 忽略' % (''.join(b), k))
                return 1
        return user32.CallNextHookEx(HOOK_HANDLE, nCode, wParam, lParam)

    if vk == VK_ESCAPE:
        buf_clear()
        return user32.CallNextHookEx(HOOK_HANDLE, nCode, wParam, lParam)

    # 其他键（回车/符号/方向键/数字@范围外…）：清缓冲，原样透传
    buf_clear()
    return user32.CallNextHookEx(HOOK_HANDLE, nCode, wParam, lParam)


def table_ready_or_false():
    return TABLE_READY


def main():
    global HOOK_HANDLE
    log('===== v7 启动 pid=%d (COMMIT=%s, 空格1~%d, 数字1~%d, 保险丝=%d) =====' %
        (os.getpid(), COMMIT_MODE, SPACE_MAX_LEN, DIGIT_MAX_LEN, EXCEPTION_LIMIT))
    log('运行模式: %s' % ('exe(打包)' if getattr(sys, 'frozen', False) else '源码'))
    log('词表路径: %s' % DICT_PATH)
    log('设置文件: %s' % (CONFIG_FOUND or '未找到（用默认值）'))
    if COMMIT_MODE == 'paste':
        log('上屏方式: paste 剪贴板粘贴（会动剪贴板） | 还原延迟=%.1fs 最小间隔=%.0fms'
            % (CLIP_RESTORE_DELAY, CLIP_SETTLE * 1000))
    else:
        log('上屏方式: direct 直接注入（完全不碰剪贴板）')
    kernel32.CreateMutexW(None, False, 'JDDictHelper_Doubao_Mutex')
    if ctypes.get_last_error() == 183:
        log('已有实例在运行，退出')
        sys.exit(0)
    threading.Thread(target=load_table, daemon=True).start()
    threading.Thread(target=watch_reload, daemon=True).start()
    threading.Thread(target=clip_restore_loop, daemon=True).start()

    proc = HOOKPROC(hook_proc)
    HOOK_HANDLE = user32.SetWindowsHookExW(WH_KEYBOARD_LL, proc, None, 0)
    if not HOOK_HANDLE:
        log('钩子安装失败 err=%d' % ctypes.get_last_error())
        sys.exit(1)
    log('钩子已装；字母全透传，裁决键才介入')

    msg = wintypes.MSG()
    while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
        pass


if __name__ == '__main__':
    main()
