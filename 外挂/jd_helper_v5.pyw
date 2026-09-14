# -*- coding: utf-8 -*-
"""
简单鹤外挂 for 豆包输入法 (jd_helper) v5
================================================================
v4 -> v5 变更
  1) 触发键可配置，默认由 ` 反引号改为 Menu 菜单键（0x5D）——反引号还给截图
  2) 触发键"再按一次"改为发送该键的原生按键（不再硬编码反引号字符）
  3) 触发键与 Ctrl/Alt/Win 同按时不触发，避免误吞系统快捷键
  4) 修饰键改为完整跟踪（keydown/keyup 都处理），v4 只用 keydown 推断
  5) 修超时丢字：v4 里 buf_get() 超时会静默清空缓冲（违反"零损失"），
     现改为后台心跳线程「超时 -> 原样补发 + 解除」
  6) 数字选键范围注释与代码对齐
  7) 新增按键探测模式：jd_helper_v5.pyw --probe，用来挑触发键

行为（按一下触发键进入编码态后）
    敲码表编码(1~4键) + 空格 = ①选固定词直出（字母不透给豆包，无候选闪现）
    编码后按 2 / 3（缓冲 1~2 键）= ②选 / ③选
    编码后按 ; / '（缓冲 1/2/4 键）= ②选 / ③选
    编码敲错按 Esc = 取消，字母原样补发
    编码不在码表 + 空格 = 字母和空格原样补发，零损失
    再按一次触发键 = 输出该键本身（Menu 键则弹出右键菜单）
    不按触发键 = 豆包 100% 原生
Ctrl+Alt+J = 总开关
"""
import ctypes
import os
import sys
import threading
import time
import traceback
from ctypes import wintypes

# ================== 配置区 ==================
DICT_PATH = r'C:\Program Files\DoubaoIME\简单鹤词库\简单鹤V9.3.0.txt'

# 触发键：改成任意键的 VK 码即可（用 --probe 模式按键看码）
#   0x5D = Menu 菜单键   ← 默认（右 Ctrl 与右 Win 之间，打字几乎不用）
#   0xC0 = ` 反引号      （与截图键冲突，已弃用）
#   0xDE = ' 单引号       0xDB = [ 左中括号   0xDD = ] 右中括号
#   0xA3 = 右 Ctrl       0x14 = CapsLock
TRIGGER_VK = 0x5D
TRIGGER_EXT = True         # 扩展键（Menu/右Ctrl/方向键等）置 True，影响补发

MAX_CODE_LEN = 4           # 编码最长 4 键（第 5 键自动解除并补发）
RELOAD_SECS = 2            # 词库热重载检查间隔
ARMED_TIMEOUT = 6.0        # 编码态超时（秒）
EXCEPTION_LIMIT = 20       # 回调异常保险丝
DEBUG = False              # True = 逐键写日志（排查用）
COMMIT_MODE = 'direct'     # direct=Unicode直发(无组合态，首选) / paste=剪贴板粘贴
LOG_PATH = os.environ.get('TEMP', '') or '.'
if not os.path.isdir(LOG_PATH):
    LOG_PATH = os.path.dirname(os.path.abspath(__file__))
LOG_PATH = os.path.join(LOG_PATH, 'jd_helper.log')

# ================== 常量 ==================
WH_KEYBOARD_LL = 13
WM_KEYDOWN, WM_KEYUP = 0x0100, 0x0101
WM_SYSKEYDOWN, WM_SYSKEYUP = 0x0104, 0x0105
LLKHF_INJECTED = 0x10
KEYEVENTF_EXTENDEDKEY = 0x0001
KEYEVENTF_KEYUP = 0x0002
KEYEVENTF_UNICODE = 0x0004
MAPVK_VK_TO_VSC = 0
VK_BACK, VK_RETURN, VK_SHIFT, VK_CONTROL, VK_MENU, VK_ESCAPE, VK_SPACE = \
    0x08, 0x0D, 0x10, 0x11, 0x12, 0x1B, 0x20
VK_J = 0x4A
VK_V = 0x56
VK_CTRL_L, VK_CTRL_R = 0xA2, 0xA3
VK_ALT_L, VK_ALT_R = 0xA4, 0xA5
VK_WIN_L, VK_WIN_R = 0x5B, 0x5C
VK_SHIFT_L, VK_SHIFT_R = 0xA0, 0xA1
MOD_VKS = (VK_CTRL_L, VK_CTRL_R, VK_ALT_L, VK_ALT_R, VK_WIN_L, VK_WIN_R,
           VK_SHIFT_L, VK_SHIFT_R)

user32 = ctypes.WinDLL('user32', use_last_error=True)
kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
HOOKPROC = ctypes.WINFUNCTYPE(ctypes.c_ssize_t, ctypes.c_int, wintypes.WPARAM, wintypes.LPARAM)
user32.SetWindowsHookExW.restype = ctypes.c_ssize_t
user32.SetWindowsHookExW.argtypes = [ctypes.c_int, HOOKPROC, wintypes.HINSTANCE, wintypes.DWORD]
user32.UnhookWindowsHookEx.argtypes = [ctypes.c_ssize_t]
user32.CallNextHookEx.restype = ctypes.c_ssize_t
user32.CallNextHookEx.argtypes = [ctypes.c_ssize_t, ctypes.c_int, wintypes.WPARAM, wintypes.LPARAM]
user32.GetForegroundWindow.restype = wintypes.HWND
user32.MapVirtualKeyW.argtypes = [wintypes.UINT, wintypes.UINT]
user32.MapVirtualKeyW.restype = wintypes.UINT
kernel32.CreateMutexW.restype = wintypes.HANDLE

PROBE = '--probe' in sys.argv


def log(msg):
    try:
        with open(LOG_PATH, 'a', encoding='utf-8') as f:
            f.write(time.strftime('[%m-%d %H:%M:%S] ') + msg + '\n')
    except Exception:
        pass


# ================== 词表 ==================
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


# ================== SendInput ==================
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


def send_trigger_native():
    """补发触发键本身（按系统原生行为，如 Menu 键会弹出右键菜单）。"""
    sc = user32.MapVirtualKeyW(TRIGGER_VK, MAPVK_VK_TO_VSC)
    fl = KEYEVENTF_EXTENDEDKEY if TRIGGER_EXT else 0
    send_keys_batch([(TRIGGER_VK, sc, fl), (TRIGGER_VK, sc, fl | KEYEVENTF_KEYUP)])


def release_buf_text():
    """把缓冲中的字母原样补发（延迟回显），并清空缓冲。返回补发的字符串。"""
    global buf, buf_time, armed
    with state_lock:
        s = ''.join(buf)
        buf = []
        armed = False
        buf_time = 0.0
    if s:
        send_text(s)
    return s


# ================== 剪贴板（paste 模式备用） ==================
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


# ================== 状态 ==================
state_lock = threading.Lock()
buf = []                # 编码缓冲
buf_time = 0.0
armed = False           # 编码态（触发键进入）
mods = set()            # 当前按下的修饰键 VK
enabled = True          # Ctrl+Alt+J 总开关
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


def buf_len():
    with state_lock:
        return len(buf)


def disarm():
    global armed, buf, buf_time
    with state_lock:
        armed = False
        buf = []
        buf_time = 0.0


def watchdog():
    """编码态超时：v4 直接丢弃缓冲（丢字），这里补发。"""
    global armed, buf, buf_time
    while True:
        time.sleep(0.3)
        s = ''
        with state_lock:
            if armed and buf and buf_time and (time.time() - buf_time) > ARMED_TIMEOUT:
                s = ''.join(buf)
                buf = []
                armed = False
                buf_time = 0.0
        if s:
            send_text(s)
            log('超时补发: %s' % s)


# ================== 按键探测模式 ==================
def key_probe():
    """打印按下的键（VK/扫描码），用于挑触发键。8 秒后自动结束。"""
    t0 = time.time()
    lines = []
    proc_holder = []

    def cb(nCode, wParam, lParam):
        kb = ctypes.cast(lParam, ctypes.POINTER(KBDLLHOOKSTRUCT)).contents
        if wParam in (WM_KEYDOWN, WM_SYSKEYDOWN):
            lines.append('[%5.2fs] VK=0x%02X scan=0x%02X flags=0x%X' %
                         (time.time() - t0, kb.vkCode, kb.scanCode, kb.flags))
        return user32.CallNextHookEx(HOOK_HANDLE, nCode, wParam, lParam)

    p = HOOKPROC(cb)
    proc_holder.append(p)
    global HOOK_HANDLE
    HOOK_HANDLE = user32.SetWindowsHookExW(WH_KEYBOARD_LL, p, None, 0)
    out = os.path.join(os.path.dirname(LOG_PATH), 'jd_keyprobe.txt')
    if not HOOK_HANDLE:
        with open(out, 'w', encoding='utf-8') as f:
            f.write('钩子安装失败 err=%d\n' % ctypes.get_last_error())
        return
    msg = wintypes.MSG()
    user32.PeekMessageW.argtypes = [ctypes.POINTER(wintypes.MSG), wintypes.HWND,
                                    wintypes.UINT, wintypes.UINT, wintypes.UINT]
    while time.time() - t0 < 8:
        if user32.PeekMessageW(ctypes.byref(msg), None, 0, 0, 1):   # PM_REMOVE
            user32.TranslateMessage(ctypes.byref(msg))
            user32.DispatchMessageW(ctypes.byref(msg))
        else:
            time.sleep(0.02)
    text = '按键探测结果（8 秒内按下的键）:\n' + '\n'.join(lines) + '\n'
    text += '当前配置的触发键 VK=0x%02X\n' % TRIGGER_VK
    try:
        with open(out, 'w', encoding='utf-8') as f:
            f.write(text)
    except Exception:
        pass
    try:
        print(text)                       # 有控制台才打印（pythonw 下 stdout 为 None）
    except Exception:
        pass


# ================== 钩子 ==================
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
    global armed, enabled, last_fg, buf, buf_time
    kb = ctypes.cast(lParam, ctypes.POINTER(KBDLLHOOKSTRUCT)).contents
    if kb.flags & LLKHF_INJECTED:
        return user32.CallNextHookEx(HOOK_HANDLE, nCode, wParam, lParam)

    vk = kb.vkCode
    is_down = wParam in (WM_KEYDOWN, WM_SYSKEYDOWN)
    is_up = wParam in (WM_KEYUP, WM_SYSKEYUP)
    if not (is_down or is_up):
        return user32.CallNextHookEx(HOOK_HANDLE, nCode, wParam, lParam)

    # 修饰键状态完整跟踪（v4 只看 keydown，会残留）
    if vk in MOD_VKS:
        if is_down:
            mods.add(vk)
        else:
            mods.discard(vk)

    if is_up:                                   # 抬键一律放行
        return user32.CallNextHookEx(HOOK_HANDLE, nCode, wParam, lParam)

    if DEBUG:
        with state_lock:
            log('key %02X armed=%s buf=%s en=%s' % (vk, armed, ''.join(buf), enabled))

    fg = user32.GetForegroundWindow()
    if fg != last_fg:
        if armed:
            with state_lock:
                lost = ''.join(buf)
            disarm()
            if lost:
                log('切窗口丢缓冲: %s' % lost)
        last_fg = fg

    # Ctrl+Alt+J 总开关
    if vk == VK_J and (VK_CTRL_L in mods or VK_CTRL_R in mods) and \
            (VK_ALT_L in mods or VK_ALT_R in mods):
        enabled = not enabled
        if armed:
            disarm()
        log('总开关 -> %s' % ('开' if enabled else '关'))
        return user32.CallNextHookEx(HOOK_HANDLE, nCode, wParam, lParam)

    # 触发键（带修饰键按下时不触发，避免误吞系统快捷键）
    if vk == TRIGGER_VK:
        if not enabled or mods:
            return user32.CallNextHookEx(HOOK_HANDLE, nCode, wParam, lParam)
        if armed and buf_len() == 0:
            disarm()
            send_trigger_native()               # 再按一次 = 该键本身（Menu 弹菜单）
            return 1
        armed = True
        with state_lock:
            buf = []
            buf_time = time.time()
        return 1                                # 吞掉触发键

    if not (armed and enabled):
        return user32.CallNextHookEx(HOOK_HANDLE, nCode, wParam, lParam)

    # ---- 以下为编码态 ----
    if 0x41 <= vk <= 0x5A:                       # 字母：接管进缓冲
        if buf_len() >= MAX_CODE_LEN:
            release_buf_text()
            send_text(chr(vk + 32))
            return 1
        buf_push(chr(vk + 32))
        return 1                                 # 吞掉，不透给豆包
    if vk == VK_SPACE:                           # 空格 = ①选裁决
        code = ''.join(_snapshot())
        word = None
        if TABLE_READY and code:
            with TABLE_LOCK:
                cands = TABLE_ALL.get(code)
                word = cands[0] if cands else None
        if word:
            disarm()                             # 命中：缓冲丢弃即可（豆包从未见过这些字母）
            commit_sync(word)
            return 1
        release_buf_text()                       # 不命中：字母原样补发
        send_text(' ')                           # 空格也补发，保持原意
        return 1
    if 0x31 <= vk <= 0x33 and buf_len() in (1, 2):   # 1/2/3 键（缓冲 1~2 键）= 码表①②③选
        r = try_commit_index(''.join(_snapshot()), vk - 0x30)
        if r is True:
            disarm()
            return 1
        release_buf_text()                       # 注意：必须在 disarm() 之前决定补发
        send_text(chr(vk))                       # 数字原样补发
        return 1
    if vk in (0xBA, 0xDE) and buf_len() in (1, 2, 4):  # ;=②选 '=③选
        k = 2 if vk == 0xBA else 3
        r = try_commit_index(''.join(_snapshot()), k)
        if r is True:
            disarm()
            return 1
        release_buf_text()
        send_text('；' if vk == 0xBA else '’')   # 无该选位：按中文标点补发
        return 1
    if vk == VK_BACK:                            # 退格：回退缓冲
        if buf_pop():
            return 1
        armed = False
        return user32.CallNextHookEx(HOOK_HANDLE, nCode, wParam, lParam)
    if vk == VK_ESCAPE:                          # Esc：取消，字母补发
        release_buf_text()
        return 1
    # 其他键（回车/符号/方向键...）：字母补发 + 按键透传 + 解除
    release_buf_text()
    return user32.CallNextHookEx(HOOK_HANDLE, nCode, wParam, lParam)


def _snapshot():
    with state_lock:
        return list(buf)


def main():
    global HOOK_HANDLE
    log('===== v5 启动 pid=%d (触发键=%02X ext=%s, COMMIT=%s, 保险丝=%d) =====' %
        (os.getpid(), TRIGGER_VK, TRIGGER_EXT, COMMIT_MODE, EXCEPTION_LIMIT))
    mutex = kernel32.CreateMutexW(None, False, 'JDDictHelper_Doubao_Mutex')
    if ctypes.get_last_error() == 183:
        log('已有实例在运行，退出')
        sys.exit(0)
    threading.Thread(target=load_table, daemon=True).start()
    threading.Thread(target=watch_reload, daemon=True).start()
    threading.Thread(target=watchdog, daemon=True).start()

    proc = HOOKPROC(hook_proc)
    HOOK_HANDLE = user32.SetWindowsHookExW(WH_KEYBOARD_LL, proc, None, 0)
    if not HOOK_HANDLE:
        log('钩子安装失败 err=%d' % ctypes.get_last_error())
        sys.exit(1)
    log('钩子已装; 探测模式=%s' % PROBE)

    msg = wintypes.MSG()
    while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
        pass


if __name__ == '__main__':
    if PROBE:
        key_probe()
    else:
        main()
