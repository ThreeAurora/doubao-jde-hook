# -*- coding: utf-8 -*-
r"""
简单鹤外挂 for 豆包输入法 (jd_helper) v6 —— 无触发键版
======================================================
主人要求：不要任何触发键。

思路：外挂自己维护「豆包现在处于中文态还是英文态」，靠旁听两个切换手势（不拦截、不改变行为）：
    · Shift 单击（豆包/系统切中英的标准手势）
    · Ctrl+Space 单击
中文态 -> 接管字母，打简单鹤码；英文态 -> 100% 放行、完全原生。
状态按前台窗口分别记（同一应用切走再切回来，状态还在）。
首次见到的窗口默认按中文态处理。

失步补救：按一次 Shift（或 Ctrl+Space）即同步。每次切换都写日志 %TEMP%\jd_helper.log。

【为什么不能直接读豆包的状态】
2026-09-13 实测四条路全堵：TSF 全局 compartment 是 per-application（读到空）、
HKL 不随中英切换变、VK_KANA 恒 0、IMM 兼容层返回 NULL。
详见 外挂/触发键实测结论_2026-09-13.md。所以只能靠手势旁听。

【零按键的代价（务必知道）】
中文态下所有字母都会被外挂接管（不透给豆包），于是：
    · 打简单鹤码：干净直出，无候选闪现（与 v5 按下触发键后的行为完全一致）
    · 打拼音 / 打英文：请先按 Shift 切到英文态；否则字母会被吞到空格才补发（有迟滞）
    · 中文态下按数字键 1/2/3 会被当作码表的 ②③ 选位（不是豆包候选的选位）

【其他】
Ctrl+Alt+J = 总开关；词库热重载 2 秒；日志 %TEMP%\jd_helper.log；停止 = stop.bat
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

AUTO_MODE = True           # True = 无触发键（v6 默认）；False = 回到 v5 触发键模式
TRIGGER_VK = 0x5D          # 仅 AUTO_MODE=False 时生效
TRIGGER_EXT = True
AUTO_DEFAULT_ZH = True     # 首次见到的窗口默认按中文态（主人常态）
SHIFT_TAP_MS = 0           # 0 = 不限时长（与豆包判定一致：按住-松开之间没打别的键就算单击）
                           # 若发现与豆包不同步，可设成具体毫秒数（如 450）再试
LOG_STATE = True           # 记录每次中英态切换

MAX_CODE_LEN = 4
OVERFLOW_PASS_SECS = 2.0   # 输入超过码长（= 不可能是简单鹤码）后，放行这么多秒：
                           # 期间所有按键原样透传给豆包（拼音/英文正常组字、正常选词）
RELOAD_SECS = 2
ARMED_TIMEOUT = 6.0
EXCEPTION_LIMIT = 20
DEBUG = False
COMMIT_MODE = 'direct'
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
VK_J, VK_V = 0x4A, 0x56
VK_CTRL_L, VK_CTRL_R = 0xA2, 0xA3
VK_ALT_L, VK_ALT_R = 0xA4, 0xA5
VK_WIN_L, VK_WIN_R = 0x5B, 0x5C
VK_SHIFT_L, VK_SHIFT_R = 0xA0, 0xA1
SHIFT_VKS = (VK_SHIFT, VK_SHIFT_L, VK_SHIFT_R)
MOD_VKS = (VK_CTRL_L, VK_CTRL_R, VK_ALT_L, VK_ALT_R, VK_WIN_L, VK_WIN_R,
           VK_SHIFT_L, VK_SHIFT_R, VK_SHIFT)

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
TABLE_ALL = {}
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
    """Unicode 直发。只用于「上屏固定词」和「中文标点补发」——内容不是键盘能打出来的字符。"""
    ev = []
    for c in s:
        ev.append((None, ord(c), KEYEVENTF_UNICODE))
        ev.append((None, ord(c), KEYEVENTF_UNICODE | KEYEVENTF_KEYUP))
    if ev:
        send_keys_batch(ev)


def send_vk_tap(vk, ext=False):
    """补发单个按键（真实按键事件）"""
    sc = user32.MapVirtualKeyW(vk, MAPVK_VK_TO_VSC)
    fl = KEYEVENTF_EXTENDEDKEY if ext else 0
    send_keys_batch([(vk, sc, fl), (vk, sc, fl | KEYEVENTF_KEYUP)])


def send_vk_letters(s):
    """按「真实按键」补发一串字母/空格。
    ★ 不能用 Unicode 直发：豆包收到凭空出现的字符会当英文直接入稿，
      不会组拼音、不弹候选。必须发 VK 事件才等同于你亲手敲。"""
    ev = []
    for c in s:
        if 'a' <= c <= 'z':
            vk = ord(c) - 32
        elif c == ' ':
            vk = VK_SPACE
        elif '0' <= c <= '9':
            vk = ord(c)
        else:
            continue
        sc = user32.MapVirtualKeyW(vk, MAPVK_VK_TO_VSC)
        ev.append((vk, sc, 0))
        ev.append((vk, sc, KEYEVENTF_KEYUP))
    if ev:
        send_keys_batch(ev)


def send_trigger_native():
    sc = user32.MapVirtualKeyW(TRIGGER_VK, MAPVK_VK_TO_VSC)
    fl = KEYEVENTF_EXTENDEDKEY if TRIGGER_EXT else 0
    send_keys_batch([(TRIGGER_VK, sc, fl), (TRIGGER_VK, sc, fl | KEYEVENTF_KEYUP)])


# ================== 状态 ==================
state_lock = threading.Lock()
buf = []
buf_time = 0.0
mods = set()
enabled = True
last_fg = 0
err_count = 0
HOOK_HANDLE = 0

zh_map = {}            # hwnd -> bool（中文态=接管）
shift_held = set()
shift_tap = False
shift_t0 = 0.0
trigger_armed = False  # 仅 AUTO_MODE=False 时使用
pass_until = 0.0       # "溢出放行"截止时间（超过码长后把键盘还给豆包）


class KBDLLHOOKSTRUCT(ctypes.Structure):
    _fields_ = [('vkCode', wintypes.DWORD), ('scanCode', wintypes.DWORD),
                ('flags', wintypes.DWORD), ('time', wintypes.DWORD),
                ('dwExtraInfo', ctypes.POINTER(wintypes.ULONG))]


def fg_zh(fg):
    return zh_map.get(fg, AUTO_DEFAULT_ZH)


def set_zh(fg, v, why):
    zh_map[fg] = v
    if LOG_STATE:
        log('中英态 -> %s（%s）hwnd=%s' % ('中文·接管' if v else '英文·放行', why, hex(fg or 0)))
    if not v:
        release_buf_text()


def toggle_zh(fg, why):
    set_zh(fg, not fg_zh(fg), why)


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


def snapshot():
    with state_lock:
        return list(buf)


def clear_buf():
    global buf, buf_time
    with state_lock:
        buf = []
        buf_time = 0.0


def release_buf_text():
    """把缓冲里的字母原样补发（用真实按键，见 send_vk_letters 说明）"""
    global buf, buf_time
    with state_lock:
        s = ''.join(buf)
        buf = []
        buf_time = 0.0
    if s:
        send_vk_letters(s)
    return s


def disarm():
    global trigger_armed
    trigger_armed = False
    clear_buf()


def watchdog():
    global buf, buf_time
    while True:
        time.sleep(0.3)
        s = ''
        with state_lock:
            if buf and buf_time and (time.time() - buf_time) > ARMED_TIMEOUT:
                s = ''.join(buf)
                buf = []
                buf_time = 0.0
        if s:
            send_vk_letters(s)
            log('超时补发: %s' % s)


# ================== 剪贴板（paste 备用） ==================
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


# ================== 按键探测 ==================
def key_probe():
    t0 = time.time()
    lines = []
    holder = []

    def cb(nCode, wParam, lParam):
        kb = ctypes.cast(lParam, ctypes.POINTER(KBDLLHOOKSTRUCT)).contents
        if wParam in (WM_KEYDOWN, WM_SYSKEYDOWN):
            lines.append('[%5.2fs] VK=0x%02X scan=0x%02X flags=0x%X' %
                         (time.time() - t0, kb.vkCode, kb.scanCode, kb.flags))
        return user32.CallNextHookEx(HOOK_HANDLE, nCode, wParam, lParam)

    p = HOOKPROC(cb)
    holder.append(p)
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
        if user32.PeekMessageW(ctypes.byref(msg), None, 0, 0, 1):
            user32.TranslateMessage(ctypes.byref(msg))
            user32.DispatchMessageW(ctypes.byref(msg))
        else:
            time.sleep(0.02)
    text = '按键探测结果（8 秒内按下的键）:\n' + '\n'.join(lines) + '\n'
    try:
        with open(out, 'w', encoding='utf-8') as f:
            f.write(text)
    except Exception:
        pass
    try:
        print(text)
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
    global enabled, last_fg, shift_tap, shift_t0, trigger_armed, pass_until
    kb = ctypes.cast(lParam, ctypes.POINTER(KBDLLHOOKSTRUCT)).contents
    if kb.flags & LLKHF_INJECTED:
        return user32.CallNextHookEx(HOOK_HANDLE, nCode, wParam, lParam)

    vk = kb.vkCode
    is_down = wParam in (WM_KEYDOWN, WM_SYSKEYDOWN)
    is_up = wParam in (WM_KEYUP, WM_SYSKEYUP)
    if not (is_down or is_up):
        return user32.CallNextHookEx(HOOK_HANDLE, nCode, wParam, lParam)

    fg = user32.GetForegroundWindow()
    if fg != last_fg:
        if last_fg and buf_len():
            lost = ''.join(snapshot())
            clear_buf()
            log('切窗口丢弃缓冲: %s' % lost)
        last_fg = fg

    if DEBUG:
        log('key %02X down=%s mods=%s zh=%s buf=%s' %
            (vk, is_down, sorted(hex(m) for m in mods), fg_zh(fg), ''.join(snapshot())))

    # 修饰键状态
    if vk in MOD_VKS:
        if is_down:
            mods.add(vk)
        else:
            mods.discard(vk)

    # ---- Shift 单击手势：旁听，不拦截 ----
    if vk in SHIFT_VKS:
        if is_down:
            if not shift_held:
                shift_tap = True
                shift_t0 = time.time()
            shift_held.add(vk)
        else:
            shift_held.discard(vk)
            if not shift_held:
                within = (SHIFT_TAP_MS <= 0 or
                          (time.time() - shift_t0) * 1000.0 <= SHIFT_TAP_MS)
                if shift_tap and within:
                    toggle_zh(fg, 'Shift 单击')
                shift_tap = False
        return user32.CallNextHookEx(HOOK_HANDLE, nCode, wParam, lParam)

    if is_up:
        return user32.CallNextHookEx(HOOK_HANDLE, nCode, wParam, lParam)

    # 其他键按下 -> 取消 Shift 单击判定（Shift+字母 不算单击）
    shift_tap = False

    # ---- Ctrl+Space 手势：旁听，不拦截 ----
    if vk == VK_SPACE and (VK_CTRL_L in mods or VK_CTRL_R in mods):
        toggle_zh(fg, 'Ctrl+Space')
        return user32.CallNextHookEx(HOOK_HANDLE, nCode, wParam, lParam)

    # ---- 总开关 Ctrl+Alt+J ----
    if vk == VK_J and (VK_CTRL_L in mods or VK_CTRL_R in mods) and \
            (VK_ALT_L in mods or VK_ALT_R in mods):
        enabled = not enabled
        disarm()
        log('总开关 -> %s' % ('开' if enabled else '关'))
        return user32.CallNextHookEx(HOOK_HANDLE, nCode, wParam, lParam)

    # ---- 是否处于"接管态" ----
    if AUTO_MODE:
        if not (enabled and fg_zh(fg)):
            return user32.CallNextHookEx(HOOK_HANDLE, nCode, wParam, lParam)
    else:
        if vk == TRIGGER_VK:
            if not enabled or mods:
                return user32.CallNextHookEx(HOOK_HANDLE, nCode, wParam, lParam)
            if trigger_armed and buf_len() == 0:
                disarm()
                send_trigger_native()
                return 1
            trigger_armed = True
            clear_buf()
            return 1
        if not (enabled and trigger_armed):
            return user32.CallNextHookEx(HOOK_HANDLE, nCode, wParam, lParam)

    # ---- 带修饰键：一律透传（Ctrl+C / Alt+Tab / Shift+A 等不能被吞） ----
    if mods:
        release_buf_text()
        pass_until = 0.0
        return user32.CallNextHookEx(HOOK_HANDLE, nCode, wParam, lParam)

    # 非字母键 = 一轮输入结束 -> 退出"溢出放行"
    if not (0x41 <= vk <= 0x5A):
        pass_until = 0.0

    # ================== 以下为编码态 ==================
    if 0x41 <= vk <= 0x5A:                        # 字母
        if time.time() < pass_until:
            return user32.CallNextHookEx(HOOK_HANDLE, nCode, wParam, lParam)
        if buf_len() >= MAX_CODE_LEN:
            # 已经打了 4 个还要打第 5 个 -> 不可能是简单鹤码（码最长 4 键）
            # 把整串按真实按键还给豆包，并放行后续输入，让拼音/英文正常走完
            release_buf_text()
            send_vk_letters(chr(vk + 32))
            pass_until = time.time() + OVERFLOW_PASS_SECS
            log('超出码长 -> 交还豆包并放行 %.1fs' % OVERFLOW_PASS_SECS)
            return 1
        buf_push(chr(vk + 32))
        return 1
    if vk == VK_SPACE:                            # 空格 = ①选裁决
        code = ''.join(snapshot())
        if not code:
            # ★ 缓冲区为空：空格必须原样透传。
            #   绝不能吞掉再注入空格字符 —— 那样豆包收不到"空格键"，候选就上不了屏。
            return user32.CallNextHookEx(HOOK_HANDLE, nCode, wParam, lParam)
        word = None
        if TABLE_READY:
            with TABLE_LOCK:
                cands = TABLE_ALL.get(code)
                word = cands[0] if cands else None
        if word:
            clear_buf()
            commit_sync(word)
            return 1
        release_buf_text()                        # 不命中：字母原样还回去
        send_vk_tap(VK_SPACE)                     # 空格也用真实按键补发
        return 1
    if 0x31 <= vk <= 0x33 and buf_len() in (1, 2, 3, 4):   # 1/2/3 = 码表①②③选
        r = try_commit_index(''.join(snapshot()), vk - 0x30)
        if r is True:
            clear_buf()
            return 1
        release_buf_text()
        send_vk_tap(vk)                           # 数字原样补发
        return 1
    if vk in (0xBA, 0xDE) and buf_len() in (1, 2, 3, 4):   # ; = ②选  ' = ③选
        k = 2 if vk == 0xBA else 3
        r = try_commit_index(''.join(snapshot()), k)
        if r is True:
            clear_buf()
            return 1
        release_buf_text()
        send_text('；' if vk == 0xBA else '’')      # 无该选位：按中文标点补发
        return 1
    if vk == VK_BACK:                             # 退格：回退缓冲
        if buf_pop():
            return 1
        return user32.CallNextHookEx(HOOK_HANDLE, nCode, wParam, lParam)
    if vk == VK_ESCAPE:                           # Esc：丢弃缓冲，保持接管态
        if buf_len() == 0:
            return user32.CallNextHookEx(HOOK_HANDLE, nCode, wParam, lParam)
        release_buf_text()
        return 1
    # 其他键（回车/方向键/符号...）：字母补发 + 按键透传 + **保持接管态**
    release_buf_text()
    return user32.CallNextHookEx(HOOK_HANDLE, nCode, wParam, lParam)


def main():
    global HOOK_HANDLE
    log('===== v6 启动 pid=%d (AUTO_MODE=%s, 默认=%s, 保险丝=%d) =====' %
        (os.getpid(), AUTO_MODE, '中文·接管' if AUTO_DEFAULT_ZH else '英文·放行',
         EXCEPTION_LIMIT))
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
    log('钩子已装；Shift 单击 / Ctrl+Space 切中英，未按={}'.format('接管' if AUTO_DEFAULT_ZH else '放行'))

    msg = wintypes.MSG()
    while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
        pass


if __name__ == '__main__':
    if PROBE:
        key_probe()
    else:
        main()
