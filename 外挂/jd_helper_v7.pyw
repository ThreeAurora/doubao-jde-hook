# -*- coding: utf-8 -*-
r"""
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
        'direct' = SendInput Unicode 直发（默认，不碰剪贴板，Ditto 这类剪贴板
               历史工具不会记任何东西）。
        'paste'  = 剪贴板 + Ctrl+V。Chromium/Electron 应用（ZCode、Electron 聊
               天框）在 IME 组合态未结束时会把注入的 Unicode 字符吞掉（先出现
               再消失），粘贴走应用自身的处理管线，不受影响。
        ★ 两者可运行时切换：右键任务栏右下角的托盘图标（深青底白「鹤」字），
          点「上屏方式」菜单即切。切换的选择会记到系统配置目录
          %APPDATA%\豆包简单鹤\config.txt，下次启动保持（记忆优先于旁边的设置.txt）。

    托盘：自身不建可见窗口，但会在系统托盘区常驻一个图标（双击看运行状态）；
          右键菜单 = 切换上屏方式 / 关闭服务。无窗口不慌，这就是它全部的外挂界面。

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


def _memory_file():
    r"""上屏方式记忆文件：进系统配置文件夹（一般路径
    C:\Users\<你>\AppData\Roaming\豆包简单鹤\config.txt）。
    用户要求切换的记忆不落在程序旁边/别处新生文件，统一放这个文件夹。"""
    base = os.environ.get('APPDATA', '') or os.path.expanduser('~')
    return os.path.join(base, '豆包简单鹤', 'config.txt')


MEMORY_FILE = None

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


def _load_memory_mode():
    """读 AppData 里的上屏方式记忆（上次托盘切换的选择，优先级最高）。"""
    global COMMIT_MODE, MEMORY_FILE
    MEMORY_FILE = _memory_file()
    try:
        with open(MEMORY_FILE, 'r', encoding='utf-8-sig') as f:
            v = f.read().strip().lower()
    except (OSError, IOError):
        return
    if v in ('paste', 'direct'):
        COMMIT_MODE = v


def _load_config():
    """启动读配置：旁边的 设置.txt 打底，AppData 的记忆（上次切换）覆盖优先。"""
    global CONFIG_FOUND
    path = os.path.join(_HERE, CONFIG_FILE)
    if os.path.exists(path):
        try:
            with open(path, 'r', encoding='utf-8-sig') as f:
                _apply_config(_parse_config(f.read()))
            CONFIG_FOUND = path
        except Exception as e:
            try:
                log('设置文件读取失败: %r' % e)
            except Exception:
                pass
    _load_memory_mode()          # 记忆 > 设置.txt > 默认(direct)
RELOAD_SECS = 2            # 词库热重载检查间隔
BUF_TIMEOUT = 4.0          # 缓冲超时（秒）
EXCEPTION_LIMIT = 20       # 回调异常保险丝
DEBUG = False              # True = 逐键诊断日志
LOG_PATH = os.environ.get('TEMP', '') or '.'
if not os.path.isdir(LOG_PATH):
    LOG_PATH = os.path.dirname(os.path.abspath(__file__))
LOG_PATH = os.path.join(LOG_PATH, 'jd_helper.log')

# ---------------- 托盘图标区 ----------------
ICON_FILE = 'icon.ico'                      # 打包后内嵌在 exe 里；源码运行时放脚本旁边
TRAY_WM = 0x800 + 30                        # 托盘回调消息号（WM_APP + 30）
MENU_PASTE, MENU_DIRECT, MENU_QUIT = 1001, 1002, 1004
TRAY_HWND = None                            # 隐藏窗口句柄
TRAY_ICON = None                            # 已加载的图标句柄
TRAY_ADDED = False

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
WM_SYSKEYUP = 0x0105

# 光标移动类键（PowerToys 把 Alt+WASD 重映射成它们的注入目标）：
# 只有这类注入才刷新"组合窗口"，外挂自己上屏注入的退格/字符绝不刷新（防误伤连续打字）。
CURSOR_KEYS = (0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28)   # PgUp PgDn End Home ← ↑ → ↓

user32 = ctypes.WinDLL('user32', use_last_error=True)
kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
imm32 = ctypes.WinDLL('imm32', use_last_error=True)
shell32 = ctypes.WinDLL('shell32', use_last_error=True)

# ---------------- 托盘：NOTIFYICONDATAW / 菜单 / WNDCLASSEXW ----------
NIM_ADD, NIM_MODIFY, NIM_DELETE = 0, 1, 2
NIF_MESSAGE, NIF_ICON, NIF_TIP, NIF_INFO = 1, 2, 4, 0x10
NIIF_INFO = 1
WM_RBUTTONUP, WM_LBUTTONDBLCLK, WM_NULL, WM_DESTROY = 0x0205, 0x0203, 0, 0x0002
WM_APP_BASE = 0x800
MF_STRING, MF_SEPARATOR, MF_CHECKED, MF_GRAYED = 0x0, 0x800, 0x8, 0x1
TPM_RIGHTBUTTON, TPM_RETURNCMD, TPM_NONOTIFY = 0x2, 0x100, 0x80
IMAGE_ICON, LR_LOADFROMFILE, LR_DEFAULTSIZE = 1, 0x10, 0x40
CW_USEDEFAULT = 0x80000000
MB_OK, MB_ICONINFORMATION = 0x0, 0x40


class NOTIFYICONDATAW(ctypes.Structure):
    """右键托盘通知结构（Vista 及以上布局）。"""
    _fields_ = [
        ('cbSize', wintypes.DWORD),
        ('hWnd', wintypes.HWND),
        ('uID', wintypes.UINT),
        ('uFlags', wintypes.UINT),
        ('uCallbackMessage', wintypes.UINT),
        ('hIcon', wintypes.HICON),
        ('szTip', ctypes.c_wchar * 128),
        ('dwState', wintypes.DWORD),
        ('dwStateMask', wintypes.DWORD),
        ('szInfo', ctypes.c_wchar * 256),
        ('uTimeoutOrVersion', wintypes.UINT),
        ('szInfoTitle', ctypes.c_wchar * 64),
        ('dwInfoFlags', wintypes.DWORD),
        ('guidItem', ctypes.c_byte * 16),
        ('hBalloonIcon', wintypes.HICON),
    ]


def tray_nid(hwnd, hicon, tip, info='', title=''):
    nid = NOTIFYICONDATAW()
    nid.cbSize = ctypes.sizeof(NOTIFYICONDATAW)
    nid.hWnd = hwnd
    nid.uID = 1
    if hicon:
        nid.uFlags |= NIF_ICON
        nid.hIcon = hicon
    if tip:
        nid.uFlags |= NIF_TIP
        nid.szTip = tip
    if info:
        nid.uFlags |= NIF_INFO
        nid.szInfo = info
        nid.szInfoTitle = title
        nid.dwInfoFlags = NIIF_INFO
    nid.uCallbackMessage = TRAY_WM
    nid.uFlags |= NIF_MESSAGE
    return nid


shell32.Shell_NotifyIconW.argtypes = [wintypes.DWORD, ctypes.POINTER(NOTIFYICONDATAW)]
shell32.Shell_NotifyIconW.restype = wintypes.BOOL
user32.LoadImageW.argtypes = [wintypes.HINSTANCE, wintypes.LPCWSTR, wintypes.UINT,
                              ctypes.c_int, ctypes.c_int, wintypes.UINT]
user32.LoadImageW.restype = wintypes.HANDLE
user32.DestroyIcon.argtypes = [wintypes.HICON]
user32.CreatePopupMenu.restype = wintypes.HMENU
user32.CreatePopupMenu.argtypes = []
user32.AppendMenuW.argtypes = [wintypes.HMENU, wintypes.UINT, ctypes.c_size_t,
                              wintypes.LPCWSTR]
user32.AppendMenuW.restype = wintypes.BOOL
user32.TrackPopupMenu.argtypes = [wintypes.HMENU, wintypes.UINT, ctypes.c_int,
                                  ctypes.c_int, ctypes.c_int, wintypes.HWND,
                                  ctypes.c_void_p]
user32.TrackPopupMenu.restype = wintypes.BOOL
user32.DestroyMenu.argtypes = [wintypes.HMENU]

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
    ★ 物理键兜底：按住 Shift、或 Caps Lock 已锁定 = 英文/大写输入，直接不介入。
    ★ 自维护兜底（ENG_SELF）：豆包这类输入法单击 Shift 切中英，但标准 Imm 转换模式
    查询常年谎报中文——所以只要自维护标志认为"现在是英文"，就直接放行，不再查询。
    """
    caps = user32.GetKeyState(VK_CAPITAL) & 1
    shift = bool(user32.GetAsyncKeyState(VK_SHIFT) & 0x8000)
    if caps:
        _ime_trace(caps=caps, shift=shift, verdict=False, extra='CapsLock 锁定')
        return False
    if shift:
        _ime_trace(caps=caps, shift=shift, verdict=False, extra='Shift 按住')
        return False
    hwnd = user32.GetForegroundWindow()
    if _eng_for(hwnd):
        _ime_trace(caps=caps, shift=shift, verdict=False,
                   extra='自维护英文(窗口=%08X)' % (hwnd or 0))
        return False
    try:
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


def _query_cn_state():
    """纯查询：前台窗口 IME 现在是不是中文态（启动校准用，不含 ENG_SELF 兜底）。

    与 ime_chinese() 的区别：ime_chinese 一上来就查"自维护标志 ENG_SELF"，标志说
    英文就直接放行——但启动时 ENG_SELF 还是硬编码的 False（中文），豆包真实在
    英文态时查询会被带偏。这里只做原始探测，返回值：
        True  = 中文态（键盘布局是中文 && IME 转换模式带 NATIVE）
        False = 英文态（布局非中文，或转换模式不带 NATIVE）
        None  = 探测失败（无前台窗口 / 取不到 IME 窗口 / 查询无响应 / 异常）
    """
    try:
        hwnd = user32.GetForegroundWindow()
        if not hwnd:
            return None
        pid = wintypes.DWORD()
        tid = user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        hkl = user32.GetKeyboardLayout(tid)
        if (hkl & 0xFFFF) != LANGID_CHS:
            return False                      # 键盘布局不是中文 → 一定是英文态
        ime_wnd = imm32.ImmGetDefaultIMEWnd(hwnd)
        if not ime_wnd:
            return None
        out = ctypes.c_ssize_t(0)
        r = user32.SendMessageTimeoutW(ime_wnd, WM_IME_CONTROL, IMC_GETCONVERSIONMODE,
                                       0, SMTO_ABORTIFHUNG, 120, ctypes.byref(out))
        if not r:
            return None
        return bool(out.value & IME_CMODE_NATIVE)
    except Exception:
        return None


def sync_eng_self_start():
    """启动时把自维护标志 ENG_SELF 校准到豆包真实状态（用户报的"必须是中文态下双击打开"）。

    问题：双击启动时豆包可能正停在英文态（上次单击 Shift 切走后没切回来），而
    ENG_SELF 启动固定 False（中文）→ 外挂以为中文、豆包实际英文，之后打的字母全
    进码缓冲，空格一裁决就吐固定词。必须开工前校准一次。

    校准依据 _query_cn_state() 的原始探测：
        探测到英文 → ENG_SELF=开：外挂完全透传，不打任何固定词，也不动豆包状态
        （用户给的两条路里选不打扰这条：不强行把豆包切回中文，它想停在英文就停着）
        探测到中文 / 探测失败 → ENG_SELF 保持关：该介入介入，不误伤中文输入
    """
    global ENG_SELF
    st = _query_cn_state()
    hwnd = user32.GetForegroundWindow()
    if st is False:
        ENG_SELF = True
        ENG_BY_WINDOW[hwnd] = True if hwnd else ENG_SELF
        log('启动对齐: 探测到豆包英文态 → 窗口=%08X 英文态=开(英文全透传，不再误裁决)'
            % (hwnd or 0))
    elif st is True:
        ENG_SELF = False
        ENG_BY_WINDOW[hwnd] = False if hwnd else ENG_SELF
        log('启动对齐: 探测到豆包中文态 → 窗口=%08X 英文态=关(正常介入)' % (hwnd or 0))
    else:
        ENG_SELF = False
        log('启动对齐: 探测失败 → ENG_SELF=关(按中文兜底，不误伤中文输入)')


def _mods_down():
    """Ctrl / Alt / Win 是否按下（低级钩子里左 Ctrl 是 0xA2，不能靠 vk 判断）。"""
    try:
        for v in (VK_CONTROL, VK_MENU, 0x5B, 0x5C):
            if user32.GetAsyncKeyState(v) & 0x8000:
                return True
    except Exception:
        pass
    return False


def _combo_recent():
    """最近是否刚发生过"组合键活动"（Alt+字母 / 系统组合 / 注入键）。

    为什么需要它：PowerToys 把 Alt+WASD 重映射成方向键时，先吞掉物理 Alt+字母、
    改发注入的方向键（INJECTED 事件）。残留/紧跟的字母到达时，Alt 异步状态可能
    已被清除，_mods_down() 拦不住，字母就会混进组码缓冲（用户报的：Alt+两次 A
    移动光标后按 j+空格，上屏了"aj=安静"）。所以凡在组合窗口（COMBO_QZ_MS）内的
    字母，一律不当码。
    """
    return (time.monotonic() - _combo_t) <= COMBO_QZ_MS / 1000.0


def _track_shift_event(wParam, vk):
    """盯 Shift 按下/抬起，识别「切换中英」并写入自维护标志 ENG_SELF。

    为什么需要它：豆包这类输入法单击 Shift 切中英，但标准 Imm 转换模式查询
    （IMC_GETCONVERSIONMODE）常年谎报中文。若只靠查询判断，英文态下打的字母
    会被当成中文组码，空格一裁决就上屏固定词（用户报的"切英后 s+空格打出三"）。

    ★★ 判定要点（2026-09-15 第三次返修后）：
    切换信号 = **单颗** Shift 落下又抬起，期间**没按任何别的键**（包括另一颗 Shift）：
      旧版只排除"非修饰键杂键"，左右 Shift 同时按下时第二颗 Shift（vk 0xA1）被当成
      "修饰键"放行 → 第一颗抬起被误判成"单击切换"把 ENG_SELF 翻反（用户报的
      "同时按左右 Shift 出现和之前一样的 bug"）。现用 _shift_down 集合按 vk 区分
      左右两颗，长按重发事件（同一 vk 已在集合里）不重复计数：

        1. 第一颗 Shift 落下 → 记录按下时刻；
        2. 第二颗 Shift 落下（左右同时按）→ 标记"按过别的键"，不算单击；
        3. 任一颗抬起但另一颗还按着 → 不判切换；
        4. 最后一颗抬起时若期间无杂键 → 才翻转 ENG_SELF。

      长按不会误翻转（重发按下被忽略），慢单击照常切（不再按时长卡判定）。
      ★ 与 Ctrl/Alt/Win 无关是**错的**（2026-09-16 返修）：旧版支持"Ctrl+Shift / Alt+Shift
      按一次切一次"（当时假设用户用它们切中英），结果 Windows 默认的"Alt+Shift 切输入语言 /
      Ctrl+Shift 切布局"被误判成"Shift 单击切换"，把 ENG_SELF 翻反 → 用户报"按 Alt 后外挂
      明显失效、状态错乱"。现按用户铁律收紧：只有**纯单个 Shift** 单击才切换，Shift 与任何
      修饰键（另一颗 Shift / Ctrl / Alt / Win）组合一律不触发。临时大写 / Shift+Enter /
      Shift+方向键 由 _shift_with_key 排除。
    """
    global _shift_down_t, _shift_with_key, _shift_down, ENG_SELF
    try:
        if wParam in (WM_KEYDOWN, WM_SYSKEYDOWN):
            if vk in _shift_down:
                return                    # 同一颗长按的重发事件，忽略（不重复计数）
            if _shift_down or _mods_now:
                # 另一颗 Shift 已按着（左右同时按），或 Ctrl/Alt/Win 已按着
                # （Alt+Shift / Ctrl+Shift 组合）→ 算"按过别的键"，抬起时不切换
                _shift_with_key = True
            else:
                _shift_down_t = time.monotonic()
                _shift_with_key = False
            _shift_down.add(vk)
            return
        if wParam not in (WM_KEYUP, WM_SYSKEYUP):
            return
        if vk in _shift_down:
            _shift_down.discard(vk)
        if _shift_down:
            return                        # 另一颗 Shift 还按着 → 本次抬起不算"单击抬起"
        if not _shift_down_t:
            return
        _shift_down_t = 0.0
        if _shift_with_key:
            return                        # 期间按过别的键（第二颗 Shift / 临时大写 / 快捷键）≠ 切换
        # ★ 按窗口翻转（2026-09-16）：豆包按焦点窗口记忆中英态，所以只翻当前窗口这份，
        # 别的窗口（早已记住的交由它们自己的记忆）不受影响；新窗口用 ENG_SELF 兜底。
        hwnd = user32.GetForegroundWindow()
        _set_eng(hwnd, not _eng_for(hwnd))
        buf_clear()
        log('Shift 单击/Ctrl|Alt+Shift 切中英: 窗口=%08X 英文态=%s'
            % (hwnd or 0, '开' if _eng_for(hwnd) else '关'))
    except Exception:
        pass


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

# ★ 自维护语言状态：豆包/输入法的 Shift 单击中英切换未必反映到标准 Imm 查询
#（ImmGetConversionStatus 常谎报中文），所以由外挂自己盯 Shift 键单击事件来记住"现在是英文"。
# 原则：单击（短按抬起、期间没按别的键）= 切换中/英，其余情况（按住打大写、组合键）不算。
#
# ★★ 按窗口记忆（2026-09-16 用户报"A窗口英文/B窗口中文"场景）：
# 豆包的中英状态是**按输入焦点窗口**记忆的——在 A 窗切到英文、切到 B 窗豆包自己
# 就回中文，再切回 A 又自动回英文。若外挂只有一个全局标志，切窗口后外挂状态和豆包
# 就不一致（用户报的"点 A 输入框豆包变英文、外挂还是中文，失挂接"）。所以每个
# 前台窗口（hwnd）各记一份英文态，ENG_SELF 只当"从没见过的窗口"的兜底。
ENG_SELF = False            # 兜底英文态（新窗口没记忆时用它；也是"最近一次"的状态）
ENG_BY_WINDOW = {}          # hwnd -> 该窗口的自维护英文态（豆包按窗口记忆，外挂跟窗记）
_shift_down_t = 0.0         # 当前 Shift 按下的时刻（0=没按着）
_shift_with_key = False     # 这次按住 Shift 期间是否按过别的键（临时大写 / 第二颗 Shift ≠ 切换）
_shift_down = set()         # 当前按着的 Shift 键集合（0xA0 左 / 0xA1 右，按 vk 区分）：
                            #   左右同时按 = 第二颗落下时算"按过别的键"，不再误判成单击切换

# ★ 修饰键(Ctrl/Alt/Win)活动跟踪（2026-09-16 修"按 Alt 后外挂失效"的根因）：
# 用户铁律：中英切换仅在「只按下单个 Shift 键且未按其他任何键」时触发；同时按下左右
# Shift、或 Shift 与 Ctrl/Alt/Win 组合时**不**触发。旧版把 Ctrl/Alt/Win 排除在杂键之外，
# 且 Shift 落下时只查"另一颗 Shift"，导致先按 Alt/Ctrl 再按 Shift（Alt+Shift 切输入法、
# Ctrl+Shift 切布局——Windows 默认快捷键）时，Shift 抬起被误判成"单击切换"把英文态翻反：
# 用户在某窗口本想切输入法，外挂却以为切了中英 → 中文态输入被全透传 → "不定时失效"。
# 用 _mods_now 记住当前按着的修饰键：Shift 落下时若已有修饰键按着 = 组合键，不算单击。
_MOD_KEYS = (VK_CONTROL, 0xA2, 0xA3, VK_MENU, 0xA4, 0xA5, 0x5B, 0x5C)
_mods_now = set()           # 当前按着的 Ctrl/Alt/Win 键集合（归一化存 VK_CONTROL/VK_MENU/0x5B/0x5C）


def _eng_for(hwnd):
    """取某窗口的英文态：先看窗口记忆，没记忆用全局兜底（最近一次状态）。"""
    if hwnd:
        return ENG_BY_WINDOW.get(hwnd, ENG_SELF)
    return ENG_SELF


def _set_eng(hwnd, eng):
    """写某窗口的英文态：记进窗口字典 + 同步全局兜底。

    窗口句柄会被系统重用，字典只当最近状态缓存：超过 64 个窗口就整体清掉
    （丢的全落回 ENG_SELF 兜底，不致命）。
    """
    global ENG_SELF
    ENG_SELF = eng
    if hwnd:
        ENG_BY_WINDOW[hwnd] = eng
        if len(ENG_BY_WINDOW) > 64:
            ENG_BY_WINDOW.clear()

# ★ 组合键窗口：Alt+字母（PowerToys 重映射 Alt+WASD→方向键）这类组合尾巴的字母不当码。
# PowerToys 吞掉物理 Alt+字母后注入方向键，残留/紧跟的字母可能已是普通 WM_KEYDOWN 且
# Alt 异步状态被清除，_mods_down() 拦不住 → 记"组合键活动时刻"，窗口内的字母一律放行。
_combo_t = 0.0              # 最近一次组合键活动时刻（0=从未：窗口必过期）
COMBO_QZ_MS = 250.0         # 组合窗口：此刻起 250ms 内的字母不当码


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
    # ★ global 必须有 _shift_with_key：下方"Shift 窗口内杂键"标记要在模块级生效，
    # 否则赋值会被 Python 当成函数局部变量，永远写不进模块标志——旧版就是这样
    # （GetAsyncKeyState 段同样失效），导致 Shift+Enter/Shift+字母"临时大写不翻"
    # 一直没真正工作，快速连按就被误判成"单击切换"把 ENG_SELF 翻反。
    global last_fg, _combo_t, _shift_with_key
    kb = ctypes.cast(lParam, ctypes.POINTER(KBDLLHOOKSTRUCT)).contents
    vk = kb.vkCode

    # ★ 修饰键(Ctrl/Alt/Win)按下/抬起跟踪（放最前，任何返回分支都先登记）：
    # Shift 落下时 _track_shift_event 要查"此刻已有修饰键按着"来识别 Alt+Shift / Ctrl+Shift
    # 这类组合键。0xA2/A3 是左/右 Ctrl、0xA4/A5 是左/右 Alt，归一化存 VK_CONTROL/VK_MENU。
    if vk in _MOD_KEYS:
        if wParam in (WM_KEYUP, WM_SYSKEYUP):
            _mods_now.discard(VK_CONTROL if vk in (VK_CONTROL, 0xA2, 0xA3)
                              else VK_MENU if vk in (VK_MENU, 0xA4, 0xA5) else vk)
        elif wParam in (WM_KEYDOWN, WM_SYSKEYDOWN):
            _mods_now.add(VK_CONTROL if vk in (VK_CONTROL, 0xA2, 0xA3)
                          else VK_MENU if vk in (VK_MENU, 0xA4, 0xA5) else vk)

    # ★★ Shift 按住窗口内的"杂键"标记（放最前，事件驱动，不依赖 GetAsyncKeyState）：
    # 只要正处于"Shift 按下→抬起"窗口内，进来的键**不是 Shift 本身**，就算 Shift 期间的
    # 杂键（临时大写、Shift+Enter 换行、Shift+方向键、以及 Shift 期间按下的 Ctrl/Alt/Win
    # 组成快捷键…）→ Shift 抬起时**不算**"单击切换"。
    # 为什么不再用 GetAsyncKeyState(VK_SHIFT)：Shift+Enter 这类快速连续按键时异步键状态
    # 经常读不到/被输入法吞（用户实测：Shift+Enter 换行会把 ENG_SELF 翻反 → 必须把豆包
    # 切到英文才打得动中文固定词）。事件驱动用"Shift 确实按下过且没抬起"这条自维护线索，
    # 任何事件（含注入、含 keyup、含 SYSKEYDOWN）都逃不过标记。
    if _shift_down_t and vk not in (VK_SHIFT, 0xA0, 0xA1):
        _shift_with_key = True

    if kb.flags & LLKHF_INJECTED:
        # 注入的键：不介入。只对"光标移动类"刷新组合窗口——PowerToys 把 Alt+WASD
        # 吃掉后注入方向键，紧跟的残留字母靠 _combo_recent() 兜底不当码。
        # 外挂自己上屏注入的退格/字符**不**刷新窗口，否则命中固定词后的 250ms 内
        # 用户继续打的组码会被误清（"反应迟钝 / 偶发打豆包默认码 / ;'失灵"的根因）。
        if vk in CURSOR_KEYS:
            _combo_t = time.monotonic()
        return user32.CallNextHookEx(HOOK_HANDLE, nCode, wParam, lParam)

    # ★ Shift 键（按下/抬起都盯）：单击切换中英。一律透传不介入，只更新自维护语言标志
    if vk in (VK_SHIFT, 0xA0, 0xA1):
        _track_shift_event(wParam, vk)
        return user32.CallNextHookEx(HOOK_HANDLE, nCode, wParam, lParam)

    # ★ Alt/F10 类系统组合键（WM_SYSKEYDOWN）：内部的字母绝不是"组码"，清缓冲放行。
    # Alt+字母 在低级钩子里是 SYSKEYDOWN；PowerToys 吃掉 Alt+WASD 后残留的物理字母
    # 可能变成普通 WM_KEYDOWN，靠下面的 _combo_recent() 窗口兜底。
    if wParam == WM_SYSKEYDOWN:
        _combo_t = time.monotonic()
        buf_clear()
        return user32.CallNextHookEx(HOOK_HANDLE, nCode, wParam, lParam)

    if wParam not in (WM_KEYDOWN,):
        return user32.CallNextHookEx(HOOK_HANDLE, nCode, wParam, lParam)

    fg = user32.GetForegroundWindow()
    if fg != last_fg:
        buf_clear()
        # ★ 切窗口 = 豆包可能自动换中英态（豆包按窗口记忆中英）→ 若这窗口外挂还从没见过
        # （无记忆），就探测一次作为它的初始记忆，别让外挂停在旧窗口的状态上
        # （用户报的"A窗口英文/B窗口中文，切回A外挂还当中文，失挂接"）。
        # 已有记忆的窗口**不**覆盖——Imm 探测对豆包并不可靠，用户 Shift 积累的记忆更可信，
        # 不信探测去洗掉它。探测失败(None)或窗口有记忆 → 跳过，落回兜底/已有记忆。
        if fg not in ENG_BY_WINDOW:
            st = _query_cn_state()
            if st is not None:
                _set_eng(fg, not st)
                log('切窗口 %08X: 首次见到，探测豆包%s态 → 记忆英文态=%s'
                    % (fg, '英文' if st is False else '中文', '开' if _eng_for(fg) else '关'))
    last_fg = fg

    # 修饰键一律透传（Ctrl+C / Alt+Tab / Shift+A … 一律不碰）
    if vk in (VK_CONTROL, VK_MENU, 0xA2, 0xA3, 0xA4, 0xA5, 0x5B, 0x5C):
        return user32.CallNextHookEx(HOOK_HANDLE, nCode, wParam, lParam)

    if DEBUG:
        log('key %02X buf=%s' % (vk, ''.join(buf_get())))

    # ================= 英文态：清掉组码候选，一律放行不介入 =================
    # 英文态打进的字母是"普通文本"而不是中文组码（豆包不会拿它组码）。
    # 若仍记进 buf，就会出现"英文态输入 df → 切回中文 → 按空格被误替换成固定词"。
    # 所以英文态的每个按键都先清空候选缓冲再透传（中文态不受影响）。
    if not ime_chinese():
        buf_clear()
        return user32.CallNextHookEx(HOOK_HANDLE, nCode, wParam, lParam)

    # ================= 字母：只记录，原样透传给豆包（候选 UI 正常的关键） =================
    if 0x41 <= vk <= 0x5A:
        # ★ 修饰键组合（Ctrl+C / Alt+F4）里的字母不当码；再加组合窗口兜底：
        # PowerToys 把 Alt+WASD→方向键 后，残留/紧跟的字母（可能 Alt 状态已被清除）
        # 也不当码——避免 Alt+两次 A 之后打 j+空格 上屏"aj=安静"这种掺入残留 a。
        if _mods_down() or _combo_recent():
            buf_clear()
            return user32.CallNextHookEx(HOOK_HANDLE, nCode, wParam, lParam)
        buf_push(chr(vk + 32))
        return user32.CallNextHookEx(HOOK_HANDLE, nCode, wParam, lParam)
    if vk == VK_BACK:
        buf_pop()
        return user32.CallNextHookEx(HOOK_HANDLE, nCode, wParam, lParam)

    # ================= 裁决类按键（已在入口统一判定过英文态，走到这里必是中文态） =================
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


# ---------------- 托盘图标（常驻界面） ----------------
WNDPROC = ctypes.WINFUNCTYPE(ctypes.c_ssize_t, wintypes.HWND, wintypes.UINT,
                             wintypes.WPARAM, wintypes.LPARAM)


class WNDCLASSEXW(ctypes.Structure):
    _fields_ = [
        ('cbSize', wintypes.UINT),
        ('style', wintypes.UINT),
        ('lpfnWndProc', WNDPROC),
        ('cbClsExtra', ctypes.c_int),
        ('cbWndExtra', ctypes.c_int),
        ('hInstance', wintypes.HINSTANCE),
        ('hIcon', wintypes.HICON),
        ('hCursor', wintypes.HANDLE),
        ('hbrBackground', wintypes.HBRUSH),
        ('lpszMenuName', wintypes.LPCWSTR),
        ('lpszClassName', wintypes.LPCWSTR),
        ('hIconSm', wintypes.HICON),
    ]


class POINT(ctypes.Structure):
    _fields_ = [('x', ctypes.c_long), ('y', ctypes.c_long)]


user32.RegisterClassExW.argtypes = [ctypes.POINTER(WNDCLASSEXW)]
user32.RegisterClassExW.restype = wintypes.ATOM
user32.CreateWindowExW.argtypes = [wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR,
                                   wintypes.DWORD, ctypes.c_int, ctypes.c_int,
                                   ctypes.c_int, ctypes.c_int, wintypes.HWND,
                                   ctypes.c_void_p, wintypes.HINSTANCE, ctypes.c_void_p]
user32.CreateWindowExW.restype = wintypes.HWND
user32.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT,
                                  wintypes.WPARAM, wintypes.LPARAM]
user32.DefWindowProcW.restype = ctypes.c_ssize_t
kernel32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
kernel32.GetModuleHandleW.restype = wintypes.HINSTANCE
user32.GetCursorPos.argtypes = [ctypes.POINTER(POINT)]
user32.GetCursorPos.restype = wintypes.BOOL
user32.SetForegroundWindow.argtypes = [wintypes.HWND]
user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT,
                                wintypes.WPARAM, wintypes.LPARAM]
user32.PostMessageW.restype = wintypes.BOOL
# 托盘消息循环：不声明 argtypes 时 64 位 MSG* 指针会被截断成 32 位直接访问冲突秒退
user32.GetMessageW.argtypes = [ctypes.POINTER(wintypes.MSG), wintypes.HWND,
                               wintypes.UINT, wintypes.UINT]
user32.GetMessageW.restype = ctypes.c_int
user32.TranslateMessage.argtypes = [ctypes.POINTER(wintypes.MSG)]
user32.TranslateMessage.restype = wintypes.BOOL
user32.DispatchMessageW.argtypes = [ctypes.POINTER(wintypes.MSG)]
user32.DispatchMessageW.restype = ctypes.c_ssize_t
user32.PostQuitMessage.argtypes = [ctypes.c_int]
user32.PostQuitMessage.restype = None
user32.MessageBoxW.argtypes = [wintypes.HWND, wintypes.LPCWSTR, wintypes.LPCWSTR,
                               wintypes.UINT]
user32.MessageBoxW.restype = ctypes.c_int


def tray_tip():
    mode = '直发' if COMMIT_MODE == 'direct' else '粘贴'
    return '简单鹤外挂 v7 · %s上屏（右键切换）' % mode


def _tray_icon_path():
    p = os.path.join(_resource_dir(), ICON_FILE)
    return p if os.path.exists(p) else None


def _tray_load_icon():
    global TRAY_ICON
    path = _tray_icon_path()
    if not path:
        return None
    h = user32.LoadImageW(None, path, IMAGE_ICON, 0, 0,
                          LR_LOADFROMFILE | LR_DEFAULTSIZE)
    if h:
        TRAY_ICON = h
    else:
        log('托盘图标加载失败')
    return h


def _tray_add():
    """注册隐藏窗口 + 向系统托盘加图标。失败只记日志，不影响外挂本体。"""
    global TRAY_HWND, TRAY_ADDED, _tray_wndproc
    try:
        hicon = _tray_load_icon()
        if not hicon:
            return False
        hinst = kernel32.GetModuleHandleW(None)
        wc = WNDCLASSEXW()
        wc.cbSize = ctypes.sizeof(WNDCLASSEXW)
        # ★ 回调对象必须挂在模块级变量上防垃圾回收：只放局部变量的话函数一返回
        #   回调包装就被销毁，Windows 里只剩悬空函数指针，explorer 一发托盘消息
        #   （如气泡提示）就访问冲突 → 进程秒退、无任何日志。
        _tray_wndproc = WNDPROC(_wnd_proc)
        wc.lpfnWndProc = _tray_wndproc
        wc.hInstance = hinst
        wc.lpszClassName = 'JDDictHelperTrayCls'
        if not user32.RegisterClassExW(ctypes.byref(wc)):
            return False
        hwnd = user32.CreateWindowExW(0, 'JDDictHelperTrayCls', None, 0,
                                      0, 0, 0, 0, None, None, hinst, None)
        if not hwnd:
            return False
        TRAY_HWND = hwnd
        ok = shell32.Shell_NotifyIconW(NIM_ADD, ctypes.byref(tray_nid(hwnd, hicon, tray_tip())))
        if ok:
            TRAY_ADDED = True
            log('托盘图标已加入（%s 上屏）' % ('直发' if COMMIT_MODE == 'direct' else '粘贴'))
            _tray_balloon('简单鹤外挂已在运行',
                          '已常驻右下角托盘。右键图标可切换上屏方式或关闭。')
        else:
            log('托盘图标加入失败 err=%d' % ctypes.get_last_error())
        return ok
    except Exception as e:
        log('托盘启动异常: %r' % e)
        return False


def _tray_update():
    """切换上屏方式后刷新悬浮提示。"""
    if TRAY_HWND and TRAY_ADDED:
        shell32.Shell_NotifyIconW(NIM_MODIFY,
                                  ctypes.byref(tray_nid(TRAY_HWND, TRAY_ICON, tray_tip())))


def _tray_balloon(title, msg):
    if not TRAY_HWND or not TRAY_ADDED:
        return
    shell32.Shell_NotifyIconW(NIM_MODIFY, ctypes.byref(
        tray_nid(TRAY_HWND, TRAY_ICON, tray_tip(), msg, title)))


def _tray_remove():
    global TRAY_ADDED
    if TRAY_HWND and TRAY_ADDED:
        shell32.Shell_NotifyIconW(NIM_DELETE, ctypes.byref(tray_nid(TRAY_HWND, None, '')))
        TRAY_ADDED = False
    if TRAY_ICON:
        user32.DestroyIcon(TRAY_ICON)


def _save_config_mode(mode):
    r"""把上屏方式记到 AppData 记忆文件（%APPDATA%\豆包简单鹤\config.txt）。
    不碰旁边的 设置.txt：切换的记忆统一放系统配置目录，程序旁不新生文件。"""
    try:
        os.makedirs(os.path.dirname(MEMORY_FILE), exist_ok=True)
        with open(MEMORY_FILE, 'w', encoding='utf-8') as f:
            f.write(mode)
        return True
    except Exception as e:
        try:
            log('上屏方式记忆写入失败: %r' % e)
        except Exception:
            pass
        return False            # 写失败不致命：本次切换依然生效，只是重启后不保持


def set_commit_mode(mode):
    """运行时切换上屏方式（粘贴/直发），并记到 AppData 保持。"""
    global COMMIT_MODE
    if mode not in ('paste', 'direct'):
        return COMMIT_MODE
    if mode != COMMIT_MODE:
        COMMIT_MODE = mode
        _save_config_mode(mode)
        log('上屏方式切换为 %s' % mode)
    _tray_update()
    return COMMIT_MODE


def _tray_status():
    txt = ('当前上屏方式：%s\n'
           '词表：%d 码\n'
           '模式：%s\n'
           '日志：%s\n\n'
           '右键图标可切换上屏方式或关闭服务。'
           % ('直发（不碰剪贴板）' if COMMIT_MODE == 'direct' else '粘贴（用剪贴板）',
              len(TABLE_ALL),
              'exe 打包' if getattr(sys, 'frozen', False) else '源码',
              LOG_PATH))
    user32.MessageBoxW(None, txt, '简单鹤外挂', MB_OK | MB_ICONINFORMATION)


def _tray_menu():
    """右键弹菜单；返回是否请求退出。"""
    global _want_quit
    pt = POINT()
    user32.GetCursorPos(ctypes.byref(pt))
    menu = user32.CreatePopupMenu()
    cur = COMMIT_MODE
    user32.AppendMenuW(menu, MF_STRING | (MF_CHECKED if cur == 'paste' else 0),
                       MENU_PASTE, '上屏方式：粘贴上屏（用剪贴板，兼容最好）')
    user32.AppendMenuW(menu, MF_STRING | (MF_CHECKED if cur == 'direct' else 0),
                       MENU_DIRECT, '上屏方式：直发上屏（不碰剪贴板，Ditto 不记录）')
    user32.AppendMenuW(menu, MF_SEPARATOR, 0, None)
    user32.AppendMenuW(menu, MF_STRING, MENU_QUIT, '关闭服务（退出，豆包恢复原生）')
    user32.SetForegroundWindow(TRAY_HWND)
    cmd = user32.TrackPopupMenu(menu, TPM_RIGHTBUTTON | TPM_RETURNCMD | TPM_NONOTIFY,
                                pt.x, pt.y, 0, TRAY_HWND, None)
    user32.PostMessageW(TRAY_HWND, WM_NULL, 0, 0)
    user32.DestroyMenu(menu)
    if cmd == MENU_PASTE:
        set_commit_mode('paste')
    elif cmd == MENU_DIRECT:
        set_commit_mode('direct')
    elif cmd == MENU_QUIT:
        _want_quit = True


_want_quit = False
_tray_wndproc = None          # 窗口过程回调的全局持有引用（防 GC 导致悬空指针）


def _wnd_proc(hwnd, msg, wp, lp):
    if msg == TRAY_WM:
        ev = lp & 0xFFFF
        if ev == WM_RBUTTONUP:
            _tray_menu()
        elif ev == WM_LBUTTONDBLCLK:
            _tray_status()
        return 0
    if msg == WM_DESTROY:
        user32.PostQuitMessage(0)
        return 0
    return user32.DefWindowProcW(hwnd, msg, wp, lp)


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
    sync_eng_self_start()              # 启动校准：ENG_SELF 跟随豆包真实中英态（英文态双击启动不再误裁决）
    threading.Thread(target=load_table, daemon=True).start()
    threading.Thread(target=watch_reload, daemon=True).start()
    threading.Thread(target=clip_restore_loop, daemon=True).start()

    proc = HOOKPROC(hook_proc)
    HOOK_HANDLE = user32.SetWindowsHookExW(WH_KEYBOARD_LL, proc, None, 0)
    if not HOOK_HANDLE:
        log('钩子安装失败 err=%d' % ctypes.get_last_error())
        sys.exit(1)
    log('钩子已装；字母全透传，裁决键才介入')

    _tray_add()                      # 常驻托盘图标（失败不影响外挂本体）

    # 托盘消息循环：GetMessage 取到消息后必须 Translate + Dispatch，
    # 否则托盘窗口过程（右键菜单/双击状态窗）永远收不到消息。
    msg = wintypes.MSG()
    while not _want_quit:
        ret = user32.GetMessageW(ctypes.byref(msg), None, 0, 0)
        if ret <= 0:                 # 0 = 收到 WM_QUIT；-1 = 出错
            break
        user32.TranslateMessage(ctypes.byref(msg))
        user32.DispatchMessageW(ctypes.byref(msg))
    _tray_remove()
    log('外挂已退出')


if __name__ == '__main__':
    main()
