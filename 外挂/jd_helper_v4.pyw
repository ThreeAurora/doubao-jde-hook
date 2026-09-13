# -*- coding: utf-8 -*-
"""
简单鹤外挂 for 豆包输入法 (jd_helper) v4 —— 触发键版（终态设计）
================================================================
豆包完全不动。按 ` (反引号) 进入编码态：
    编码字母被外挂直接接管（不透给豆包，无组合态、无候选闪现）
    空格   → 码表①选直出（命中）；不命中 → 字母原样补发+空格透传，零损失
    1/2/3  → 缓冲 1~2 键时选码表①②③选；缓冲 4 键时透传给豆包选它的②③
    ; / '  → 缓冲 1/2/4 键时选码表②③选
    Esc    → 取消（字母原样补发）
    字母超 4 个 / 切窗口 / 6 秒超时 → 自动解除，字母补发
不按 ` = 豆包 100% 原生。Ctrl+Alt+J = 总开关。
安全：API 显式 64 位原型；回调异常保险丝（超限自动摘钩退出）。
"""

import ctypes
import os
import sys
import threading
import time
import traceback
from ctypes import wintypes

# ---------------- 配置 ----------------
DICT_PATH = r'C:\Program Files\DoubaoIME\简单鹤词库\简单鹤V9.3.0.txt'
TRIGGER_VK = 0xC0          # ` 反引号
MAX_CODE_LEN = 4           # 编码最长 4 键（第 5 键自动解除并补发）
RELOAD_SECS = 2            # 词库热重载检查间隔
ARMED_TIMEOUT = 6.0        # 编码态超时（秒）
EXCEPTION_LIMIT = 20       # 回调异常保险丝
DEBUG = True               # 逐键诊断日志（稳定后改 False）
COMMIT_MODE = 'direct'     # direct=Unicode直发(无组合态，首选) / paste=剪贴板粘贴(备用)
LOG_PATH = os.environ.get('TEMP', '') or '.'
if not os.path.isdir(LOG_PATH):
    LOG_PATH = os.path.dirname(os.path.abspath(__file__))
LOG_PATH = os.path.join(LOG_PATH, 'jd_helper.log')

# ---------------- 常量 ----------------
WH_KEYBOARD_LL = 13
WM_KEYDOWN, WM_KEYUP = 0x0100, 0x0101
WM_SYSKEYDOWN = 0x0104
LLKHF_INJECTED = 0x10
VK_BACK, VK_RETURN, VK_SHIFT, VK_CONTROL, VK_ESCAPE, VK_SPACE = 0x08, 0x0D, 0x10, 0x11, 0x1B, 0x20
VK_J = 0x4A
VK_V = 0x56
KEYEVENTF_UNICODE, KEYEVENTF_KEYUP = 0x0004, 0x0002

user32 = ctypes.WinDLL('user32', use_last_error=True)
kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
HOOKPROC = ctypes.WINFUNCTYPE(ctypes.c_ssize_t, ctypes.c_int, wintypes.WPARAM, wintypes.LPARAM)
user32.SetWindowsHookExW.restype = ctypes.c_ssize_t
user32.SetWindowsHookExW.argtypes = [ctypes.c_int, HOOKPROC, wintypes.HINSTANCE, wintypes.DWORD]
user32.UnhookWindowsHookEx.argtypes = [ctypes.c_ssize_t]
user32.CallNextHookEx.restype = ctypes.c_ssize_t
user32.CallNextHookEx.argtypes = [ctypes.c_ssize_t, ctypes.c_int, wintypes.WPARAM, wintypes.LPARAM]
user32.GetForegroundWindow.restype = wintypes.HWND
kernel32.CreateMutexW.restype = wintypes.HANDLE


def log(msg):
    try:
        with open(LOG_PATH, 'a', encoding='utf-8') as f:
            f.write(time.strftime('[%m-%d %H:%M:%S] ') + msg + '\n')
    except Exception:
        pass


# ---------------- 词表 ----------------
TABLE_ALL = {}          # code -> [词1, 词2, 词3, ...]（行序=选词优先级）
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
                if len(lst) < 9:                # 每码最多 9 选，行序=优先级
                    lst.append(word)
    except Exception as e:
        log('词表加载失败: %r' % e)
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


def try_commit_index(code, k):
    """提交 code 的第 k 选（1 起）。返回:
    True  = 已上屏 / False = 码在表但无第 k 选（吞键忽略）/ None = 码不在表（透传）"""
    with TABLE_LOCK:
        cands = TABLE_ALL.get(code)
    if not cands:
        return None
    if len(cands) >= k:
        commit_sync(cands[k - 1])
        return True
    return False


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


user32.SendInput.argtypes = [wintypes.UINT, ctypes.POINTER(INPUT), ctypes.c_int]


def send_keys_batch(events):
    """events: [(vk, scan, flags), ...] 一次 SendInput 批量发出。"""
    arr = (INPUT * len(events))()
    for i, (vk, scan, fl) in enumerate(events):
        arr[i].type = 1
        if vk is not None:
            arr[i].ki.wVk = vk
        if scan is not None:
            arr[i].ki.wScan = scan
        arr[i].ki.dwFlags = fl
    user32.SendInput(len(arr), arr, ctypes.sizeof(INPUT))


def send_text(s):
    """把字符串以 Unicode 键事件直发（编码态下豆包无组合态，安全）。"""
    ev = []
    for c in s:
        ev.append((None, ord(c), KEYEVENTF_UNICODE))
        ev.append((None, ord(c), KEYEVENTF_UNICODE | KEYEVENTF_KEYUP))
    if ev:
        send_keys_batch(ev)


def release_buf_text():
    """把缓冲中的字母原样补发（延迟回显），并清空缓冲。返回补发的字符串。"""
    global buf
    with state_lock:
        s = ''.join(buf)
        buf = []
    if s:
        send_text(s)
    return s


# ---------------- 剪贴板（paste 模式备用） ----------------
CF_UNICODETEXT = 13
GMEM_MOVEABLE = 0x0002


def clip_get():
    for _ in range(5):
        try:
            if user32.OpenClipboard(0):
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
        time.sleep(0.015)
    return None


def clip_set(s):
    for _ in range(5):
        try:
            if user32.OpenClipboard(0):
                try:
                    user32.EmptyClipboard()
                    raw = s.encode('utf-16-le') + b'\x00\x00'
                    h = kernel32.GlobalAlloc(GMEM_MOVEABLE, len(raw))
                    p = kernel32.GlobalLock(h)
                    ctypes.memmove(p, raw, len(raw))
                    kernel32.GlobalUnlock(h)
                    user32.SetClipboardData(CF_UNICODETEXT, h)
                    return True
                finally:
                    user32.CloseClipboard()
        except Exception:
            pass
        time.sleep(0.015)
    return False


def commit_sync(word):
    """上屏固定词。direct=Unicode 直发（编码态无组合态，首选）；paste=剪贴板粘贴。"""
    if COMMIT_MODE == 'paste':
        prev = None
        ok = False
        try:
            prev = clip_get()
            ok = clip_set(word)
        except Exception:
            ok = False
        if ok:
            send_keys_batch([(VK_CONTROL, None, 0), (VK_V, None, 0),
                             (VK_V, None, KEYEVENTF_KEYUP), (VK_CONTROL, None, KEYEVENTF_KEYUP)])
            log('上屏(粘贴): %s' % word)
            if prev is not None:
                threading.Timer(1.0, lambda: clip_set(prev)).start()
            return
    send_text(word)
    log('上屏(直发): %s' % word)


# ---------------- 键盘钩子 + 编码态状态机 ----------------
state_lock = threading.Lock()
buf = []                # 编码缓冲
buf_time = 0.0
armed = False           # 编码态（` 触发）
ctrl_down = False
enabled = True          # Ctrl+Alt+J 总开关
last_fg = 0
err_count = 0
HOOK_HANDLE = 0


class KBDLLHOOKSTRUCT(ctypes.Structure):
    _fields_ = [('vkCode', wintypes.DWORD), ('scanCode', wintypes.DWORD),
                ('flags', wintypes.DWORD), ('time', wintypes.DWORD),
                ('dwExtraInfo', ctypes.POINTER(wintypes.ULONG))]


def buf_push(c):
    global buf, buf_time
    with state_lock:
        buf.append(c)
        buf_time = time.time()


def buf_pop():
    global buf
    with state_lock:
        if buf:
            buf.pop()


def buf_get():
    global buf
    with state_lock:
        if buf and time.time() - buf_time > ARMED_TIMEOUT:
            buf = []
        return list(buf)


def disarm():
    global armed, buf
    with state_lock:
        armed = False
        buf = []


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
    global armed, ctrl_down, enabled, last_fg
    kb = ctypes.cast(lParam, ctypes.POINTER(KBDLLHOOKSTRUCT)).contents
    if kb.flags & LLKHF_INJECTED:
        return user32.CallNextHookEx(HOOK_HANDLE, nCode, wParam, lParam)
    if wParam not in (WM_KEYDOWN, WM_SYSKEYDOWN):
        return user32.CallNextHookEx(HOOK_HANDLE, nCode, wParam, lParam)

    vk = kb.vkCode

    if DEBUG:
        with state_lock:
            log('key %02X armed=%s buf=%s en=%s' % (vk, armed, ''.join(buf), enabled))

    fg = user32.GetForegroundWindow()
    if fg != last_fg:
        if armed:
            disarm()
    last_fg = fg

    # Ctrl+Alt+J 总开关
    if vk == VK_CONTROL:
        ctrl_down = True
    elif vk == VK_J and ctrl_down:
        enabled = not enabled
        if armed:
            disarm()
        log('总开关 -> %s' % ('开' if enabled else '关'))
        return user32.CallNextHookEx(HOOK_HANDLE, nCode, wParam, lParam)
    elif vk != VK_CONTROL:
        ctrl_down = False

    # 触发键
    if vk == TRIGGER_VK:
        if not enabled:
            return user32.CallNextHookEx(HOOK_HANDLE, nCode, wParam, lParam)
        if armed and not buf_get():
            # 编码态下再按一次 ` → 补发反引号本身
            disarm()
            send_text('`')
            return 1
        armed = True
        with state_lock:
            buf = []
            buf_time = time.time()
        return 1                                 # 吞掉触发键

    if not (armed and enabled):
        return user32.CallNextHookEx(HOOK_HANDLE, nCode, wParam, lParam)

    # ---- 以下为编码态 ----
    if 0x41 <= vk <= 0x5A:                       # 字母：接管进缓冲
        if len(buf_get()) >= MAX_CODE_LEN:
            s = release_buf_text()
            send_text(chr(vk + 32))
            armed = False
            return 1
        buf_push(chr(vk + 32))
        return 1                                 # 吞掉，不透给豆包
    if vk == VK_SPACE:                           # 空格 = ①选裁决
        b = buf_get()
        code = ''.join(b)
        word = None
        if TABLE_READY and b:
            with TABLE_LOCK:
                cands = TABLE_ALL.get(code)
                word = cands[0] if cands else None
        armed = False
        if word:
            commit_sync(word)                    # 无需退格：豆包从未见过这些字母
            return 1
        s = release_buf_text()                  # 不命中：字母原样补发
        send_text(' ')                          # 空格也补发，保持原意
        return 1
    if 0x31 <= vk <= 0x33 and len(buf_get()) in (1, 2):   # 1/2 键时数字选码表
        r = try_commit_index(''.join(buf_get()), vk - 0x30)
        armed = False
        if r is True:
            return 1
        release_buf_text()
        send_text(chr(vk))                       # 数字原样补发
        return 1
    if vk in (0xBA, 0xDE) and len(buf_get()) in (1, 2, 4):  # ;=②选 '=③选
        k = 2 if vk == 0xBA else 3
        r = try_commit_index(''.join(buf_get()), k)
        armed = False
        if r is True:
            return 1
        release_buf_text()
        send_text('；' if vk == 0xBA else '’')   # 无该选位：按中文标点补发
        return 1
    if vk == VK_BACK:                            # 退格：回退缓冲
        if buf_get():
            buf_pop()
            return 1
        armed = False
        return user32.CallNextHookEx(HOOK_HANDLE, nCode, wParam, lParam)
    if vk == VK_ESCAPE:                          # Esc：取消，字母补发
        s = release_buf_text()
        armed = False
        return 1
    # 其他键（回车/符号/数字@4键外/方向键/Shift...）：字母补发 + 按键透传 + 解除
    release_buf_text()
    armed = False
    return user32.CallNextHookEx(HOOK_HANDLE, nCode, wParam, lParam)


def main():
    global HOOK_HANDLE
    log('===== v4 启动 pid=%d (触发键=%02X, COMMIT=%s, 保险丝=%d) =====' %
        (os.getpid(), TRIGGER_VK, COMMIT_MODE, EXCEPTION_LIMIT))
    mutex = kernel32.CreateMutexW(None, False, 'JDDictHelper_Doubao_Mutex')
    if ctypes.get_last_error() == 183:
        log('已有实例在运行，退出')
        sys.exit(0)
    threading.Thread(target=load_table, daemon=True).start()
    threading.Thread(target=watch_reload, daemon=True).start()

    proc = HOOKPROC(hook_proc)
    HOOK_HANDLE = user32.SetWindowsHookExW(WH_KEYBOARD_LL, proc, None, 0)
    if not HOOK_HANDLE:
        log('钩子安装失败 err=%d' % ctypes.get_last_error())
        sys.exit(1)

    msg = wintypes.MSG()
    while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
        pass


if __name__ == '__main__':
    main()
